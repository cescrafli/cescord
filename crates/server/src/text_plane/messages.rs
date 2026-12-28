use super::{BUCKET_CAP, BUCKET_REFILL, check_cost, check_cost_with_error};
use crate::rate_limit::TokenBucket;
use crate::rooms::{OutboundTx, SharedState};
use cescord_proto::{
    ActionErrorScope, ChannelId, ControlClientFrame, ControlServerFrame, UserProfile,
};
use std::collections::BTreeSet;
use std::sync::Arc;

const MAX_HISTORY_MESSAGES_BYTES: usize = 1_536 * 1024;
const MAX_HISTORY_EPOCHS_BYTES: usize = 2 * 1024 * 1024;

fn bound_messages_for_wire(
    messages: &mut Vec<cescord_proto::EncryptedChatMessage>,
    max_bytes: usize,
) {
    if messages.len() <= 1 {
        return;
    }
    let mut total = 0usize;
    let mut keep_from = messages.len();
    for (idx, m) in messages.iter().enumerate().rev() {
        let est = match &m.payload {
            cescord_proto::MessageBody::E2ee(e) => 3648 + e.ciphertext.len(),
            cescord_proto::MessageBody::SystemNotice(s) => 224 + s.len(),
        };
        if idx < messages.len() - 1 && total.saturating_add(est) > max_bytes {
            break;
        }
        total = total.saturating_add(est);
        keep_from = idx;
    }
    if keep_from > 0 {
        messages.drain(..keep_from);
    }
}

fn load_bounded_history_with_epochs(
    storage: &crate::storage::ServerStorage,
    channel_id: ChannelId,
    before_message_id: Option<u64>,
    limit: usize,
) -> Result<
    (
        Vec<cescord_proto::SignedGroupEpoch>,
        Vec<cescord_proto::EncryptedChatMessage>,
    ),
    crate::storage::StorageError,
> {
    let mut messages = storage
        .messages()
        .load_messages(channel_id, before_message_id, limit)?;
    bound_messages_for_wire(&mut messages, MAX_HISTORY_MESSAGES_BYTES);
    let mut needed_epochs: BTreeSet<u64> = messages
        .iter()
        .filter_map(|m| match &m.payload {
            cescord_proto::MessageBody::E2ee(env) => Some(env.epoch),
            cescord_proto::MessageBody::SystemNotice(_) => None,
        })
        .collect();
    if before_message_id.is_none()
        && let Some(latest) = storage.epochs().latest_channel_epoch(channel_id)?
    {
        needed_epochs.insert(latest.proposal.new_epoch);
    }
    let epochs = storage.epochs().load_specific_epochs_byte_bounded(
        channel_id,
        &needed_epochs,
        MAX_HISTORY_EPOCHS_BYTES,
    )?;
    Ok((epochs, messages))
}

pub(super) async fn handle_message_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
    bucket: &mut TokenBucket,
) {
    match frame {
        ControlClientFrame::SendMessage {
            channel_id,
            envelope,
            blob_hashes,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "send message", out_tx).await {
                return;
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage.messages().add_encrypted_message(
                    channel_id,
                    &prof,
                    envelope,
                    blob_hashes,
                )
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok((ch, msg))) => {
                    state
                        .broadcast_for_channel(&ch, ControlServerFrame::MessageAdded(msg))
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            e.user_message().to_string(),
                        ))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
        }
        ControlClientFrame::EditMessage {
            channel_id,
            message_id,
            envelope,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "edit message", out_tx).await {
                return;
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let env_clone = envelope.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .edit_encrypted_message(channel_id, message_id, &prof, env_clone)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok((ch, edited_at_ms))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessageEdited {
                                channel_id,
                                message_id,
                                edited_at_ms,
                                envelope,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            e.user_message().to_string(),
                        ))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
        }
        ControlClientFrame::TogglePinMessage {
            channel_id,
            message_id,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "pin message", out_tx).await {
                return;
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .toggle_pin_message(channel_id, message_id, &prof)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok((ch, pinned))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessagePinned {
                                channel_id,
                                message_id,
                                pinned,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            e.user_message().to_string(),
                        ))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
        }
        ControlClientFrame::DeleteMessage {
            channel_id,
            message_id,
        } => {
            if !check_cost(
                bucket,
                1.0,
                state,
                user_profile.id,
                "delete message",
                out_tx,
            )
            .await
            {
                return;
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                let (ch, deleted_blobs) = st
                    .storage
                    .messages()
                    .delete_message(channel_id, message_id, &prof)?;
                let _ = st.storage.blobs().delete_if_unreferenced(&deleted_blobs);
                Ok::<_, crate::storage::StorageError>(ch)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok(ch)) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessageDeleted {
                                channel_id,
                                message_id,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            e.user_message().to_string(),
                        ))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
        }
        ControlClientFrame::ToggleReaction {
            channel_id,
            message_id,
            kind,
        } => {
            if !check_cost(bucket, 0.5, state, user_profile.id, "reaction", out_tx).await {
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .toggle_reaction(channel_id, message_id, uid, kind)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok((ch, reactions))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::ReactionUpdated {
                                channel_id,
                                message_id,
                                reactions,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            e.user_message().to_string(),
                        ))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
        }
        ControlClientFrame::TypingStart { channel_id } => {
            if !bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, 0.5) {
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let ch_opt =
                tokio::task::spawn_blocking(move || st.storage.topology().get_channel(channel_id))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten();
            if let Some(ch) = ch_opt
                && ch.allows_user(uid)
            {
                state
                    .broadcast_for_channel(
                        &ch,
                        ControlServerFrame::UserTyping {
                            channel_id,
                            user_id: uid,
                            display_name: user_profile.display_name.clone(),
                        },
                    )
                    .await;
            }
        }
        ControlClientFrame::OpenDm { peer_user_id } => {
            if !check_cost_with_error(
                bucket,
                2.0,
                state,
                user_profile.id,
                "open DM",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::OpenDm,
                    message,
                },
            )
            .await
            {
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let res = tokio::task::spawn_blocking(move || {
                let (channel, newly_created) =
                    st.storage.topology().open_or_create_dm(uid, peer_user_id)?;
                let (epochs, messages) =
                    load_bounded_history_with_epochs(&st.storage, channel.id, None, 50)?;
                Ok::<_, crate::storage::StorageError>((channel, newly_created, epochs, messages))
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok((channel, newly_created, epochs, messages))) => {
                    state
                        .send_to_user(
                            user_profile.id,
                            ControlServerFrame::DmOpened {
                                channel: channel.clone(),
                                epochs,
                                messages,
                            },
                        )
                        .await;
                    if newly_created && peer_user_id != user_profile.id {
                        state
                            .send_to_user(
                                peer_user_id,
                                ControlServerFrame::DmOpened {
                                    channel,
                                    epochs: Vec::new(),
                                    messages: Vec::new(),
                                },
                            )
                            .await;
                    }
                }
                Ok(Err(err)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::OpenDm,
                            message: err.user_message().to_string(),
                        })
                        .await;
                }
                Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::OpenDm,
                            message,
                        })
                        .await;
                }
            }
        }
        ControlClientFrame::LoadOlderMessages {
            channel_id,
            before_message_id,
            limit,
        } => {
            if !check_cost_with_error(
                bucket,
                1.5,
                state,
                user_profile.id,
                "load history",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::HistoryLoad(channel_id),
                    message,
                },
            )
            .await
            {
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let loaded = tokio::task::spawn_blocking(move || {
                let ch = st
                    .storage
                    .topology()
                    .get_channel(channel_id)?
                    .ok_or_else(|| {
                        crate::storage::StorageError::ChannelNotFound("Channel not found.".into())
                    })?;
                if !ch.allows_user(uid) {
                    return Err(crate::storage::StorageError::Unauthorized(
                        "Not authorized to read messages in this channel.".into(),
                    ));
                }
                let bounded = (limit as usize).clamp(1, 100);
                load_bounded_history_with_epochs(
                    &st.storage,
                    channel_id,
                    Some(before_message_id),
                    bounded,
                )
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match loaded {
                Ok(Ok((epochs, messages))) => {
                    let _ = out_tx
                        .send(ControlServerFrame::OlderMessages {
                            channel_id,
                            epochs,
                            messages,
                        })
                        .await;
                }
                Ok(Err(e)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::HistoryLoad(channel_id),
                            message: e.user_message().to_string(),
                        })
                        .await;
                }
                Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::HistoryLoad(channel_id),
                            message,
                        })
                        .await;
                }
            }
        }
        _ => {}
    }
}
