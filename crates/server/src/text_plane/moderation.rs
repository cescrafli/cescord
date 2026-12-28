use crate::audit::SecurityEventKind;
use crate::rooms::{OutboundTx, SharedState};
use cescord_proto::{ActionErrorScope, ControlClientFrame, ControlServerFrame, Role, UserProfile};
use std::sync::Arc;

pub async fn handle_moderation_frame(
    frame: ControlClientFrame,
    user_profile: &mut UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
) -> Result<(), Box<ControlClientFrame>> {
    match frame {
        ControlClientFrame::GetInviteCode => {
            if user_profile.role != Role::Owner {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Only the Owner can view the invite code.".into(),
                    ))
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || st.storage.users().get_invite_code())
                .await
                .map_err(|_| "Internal server worker error.".to_string());
            match res {
                Ok(Ok(code)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::InviteCodeInfo {
                            invite_code: code.into(),
                        })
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
            Ok(())
        }
        ControlClientFrame::RotateInviteCode => {
            if user_profile.role != Role::Owner {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Only the Owner can rotate the invite code.".into(),
                    ))
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || st.storage.users().rotate_invite_code())
                .await
                .map_err(|_| "Internal server worker error.".to_string());
            match res {
                Ok(Ok(code)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::InviteCodeInfo {
                            invite_code: code.into(),
                        })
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
            Ok(())
        }
        ControlClientFrame::CreateGuild { name, motto } => {
            if !user_profile.role.can_manage_channels() {
                let _ = out_tx
                    .send(ControlServerFrame::ScopedActionError {
                        scope: ActionErrorScope::CreateGuild,
                        message: "Only Owner or Moderator can create servers.".into(),
                    })
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                st.storage.topology().create_guild(&name, &motto)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok(g)) => state.broadcast(ControlServerFrame::GuildCreated(g)).await,
                Ok(Err(err)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateGuild,
                            message: err.user_message().to_string(),
                        })
                        .await;
                }
                Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateGuild,
                            message,
                        })
                        .await;
                }
            }
            Ok(())
        }
        ControlClientFrame::CreateChannel {
            guild_id,
            category,
            name,
            kind,
            topic,
        } => {
            if !user_profile.role.can_manage_channels() {
                let _ = out_tx
                    .send(ControlServerFrame::ScopedActionError {
                        scope: ActionErrorScope::CreateChannel,
                        message: "Only Owner or Moderator can create channels.".into(),
                    })
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .topology()
                    .create_channel(guild_id, &category, &name, kind, &topic)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok(ch)) => {
                    if ch.kind == cescord_proto::ChannelKind::Voice {
                        state.voice_channels.write().await.insert(ch.id);
                    }
                    state
                        .broadcast(ControlServerFrame::ChannelCreated(ch))
                        .await;
                }
                Ok(Err(err)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateChannel,
                            message: err.user_message().to_string(),
                        })
                        .await;
                }
                Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateChannel,
                            message,
                        })
                        .await;
                }
            }
            Ok(())
        }
        ControlClientFrame::DeleteChannel { channel_id } => {
            if !user_profile.role.can_manage_channels() {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Not authorized to delete channels.".into(),
                    ))
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                let blobs = st.storage.topology().delete_channel(channel_id)?;
                let _ = st.storage.blobs().delete_if_unreferenced(&blobs);
                Ok::<_, crate::storage::StorageError>(())
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok(())) => {
                    if user_profile.voice_channel == Some(channel_id) {
                        user_profile.voice_channel = None;
                    }
                    state
                        .evict_users_from_deleted_voice_channel(channel_id)
                        .await;
                    state
                        .broadcast(ControlServerFrame::ChannelDeleted(channel_id))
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
            Ok(())
        }
        ControlClientFrame::KickUser { user_id, reason } => {
            if !user_profile.role.can_moderate_messages() || user_id == user_profile.id {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Not authorized to kick this user.".into(),
                    ))
                    .await;
                return Ok(());
            }
            if let Err(err) = state
                .kick_and_ban_user(
                    user_id,
                    user_profile.role,
                    &user_profile.display_name,
                    &reason,
                )
                .await
            {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        err.user_message().to_string(),
                    ))
                    .await;
                return Ok(());
            }
            let st_b = Arc::clone(state);
            if let Ok(Ok(banned)) =
                tokio::task::spawn_blocking(move || st_b.storage.users().list_banned_users()).await
            {
                state
                    .broadcast_to_moderators(ControlServerFrame::BannedUsersUpdated(banned))
                    .await;
            }
            Ok(())
        }
        ControlClientFrame::UnbanUser { user_id } => {
            if user_profile.role != Role::Owner {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Only the Owner can unban users.".into(),
                    ))
                    .await;
                return Ok(());
            }
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || st.storage.users().unban_user(user_id))
                .await
                .map_err(|_| "Internal server worker error.".to_string());
            match res {
                Ok(Ok(())) => {
                    state.audit.record(
                        SecurityEventKind::UserUnbanned,
                        format!("UID {user_id} unbanned by {}", user_profile.display_name),
                    );
                    state.broadcast_presence_delta(user_id).await;
                    let st_b = Arc::clone(state);
                    if let Ok(Ok(banned)) = tokio::task::spawn_blocking(move || {
                        st_b.storage.users().list_banned_users()
                    })
                    .await
                    {
                        state
                            .broadcast_to_moderators(ControlServerFrame::BannedUsersUpdated(banned))
                            .await;
                    }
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
            Ok(())
        }
        ControlClientFrame::SetUserRole { user_id, role } => {
            if user_profile.role != Role::Owner || user_id == user_profile.id || role == Role::Owner
            {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Only the Owner can assign Moderator or Member roles.".into(),
                    ))
                    .await;
                return Ok(());
            }
            let _login_guard = state.acquire_user_login_guard(user_id).await;
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                st.storage.users().set_user_role(user_id, role)
            })
            .await
            .map_err(|_| "Internal server worker error.".to_string());

            match res {
                Ok(Ok(updated)) => {
                    {
                        let mut clients = state.clients.write().await;
                        for c in clients.values_mut() {
                            if c.profile.id == user_id {
                                c.profile.role = updated.role;
                            }
                        }
                    }
                    state.audit.record(
                        SecurityEventKind::RoleUpdated,
                        format!(
                            "UID {user_id} role set to {:?} by {}",
                            updated.role, user_profile.display_name
                        ),
                    );
                    state.broadcast_presence_delta(user_id).await;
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
            Ok(())
        }
        other => Err(Box::new(other)),
    }
}
