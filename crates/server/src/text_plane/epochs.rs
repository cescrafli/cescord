use super::{check_cost, check_cost_with_error};
use crate::audit::SecurityEventKind;
use crate::rate_limit::TokenBucket;
use crate::rooms::{OutboundTx, SharedState};
use crate::storage::repo::epochs::EpochCasOutcome;
use cescord_proto::{ActionErrorScope, ControlClientFrame, ControlServerFrame, UserProfile};
use std::sync::Arc;

pub(super) async fn handle_epoch_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
    bucket: &mut TokenBucket,
) {
    match frame {
        ControlClientFrame::ProposeGroupEpoch(mut prop) => {
            let channel_id = prop.channel_id;
            if !check_cost_with_error(
                bucket,
                3.0,
                state,
                user_profile.id,
                "epoch rotation",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::EpochProposal(channel_id),
                    message,
                },
            )
            .await
            {
                return;
            }
            prop.proposer_id = user_profile.id;
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                let outcome = st.storage.epochs().propose_epoch_cas(prop)?;
                let ch = st.storage.topology().get_channel(channel_id)?;
                Ok::<_, String>((outcome, ch))
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((EpochCasOutcome::Confirmed(signed), Some(ch)))) => {
                    state
                        .broadcast_for_channel(&ch, ControlServerFrame::GroupEpochConfirmed(signed))
                        .await;
                }
                Ok(Ok((EpochCasOutcome::Confirmed(_), None))) => {}
                Ok(Ok((EpochCasOutcome::Collision(active_epoch), _))) => {
                    state.audit.record(
                        SecurityEventKind::EpochCollision,
                        format!(
                            "Channel {channel_id} CAS collision by UID {}",
                            user_profile.id
                        ),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::EpochCollision {
                            channel_id,
                            active_epoch,
                        })
                        .await;
                }
                Ok(Ok((EpochCasOutcome::ChainMismatch(msg), _))) => {
                    state.audit.record(
                        SecurityEventKind::EquivocationRejected,
                        format!(
                            "Channel {channel_id} chain mismatch by UID {}: {msg}",
                            user_profile.id
                        ),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::EpochProposal(channel_id),
                            message: msg,
                        })
                        .await;
                }
                Ok(Err(message)) | Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::EpochProposal(channel_id),
                            message,
                        })
                        .await;
                }
            }
        }
        ControlClientFrame::RequestChannelEpochs {
            channel_id,
            from_epoch,
        } => {
            if !check_cost(bucket, 1.5, state, user_profile.id, "epoch sync", out_tx).await {
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let epochs_opt = tokio::task::spawn_blocking(move || {
                let ch = st
                    .storage
                    .topology()
                    .get_channel(channel_id)
                    .ok()
                    .flatten()?;
                if !ch.allows_user(uid) {
                    return None;
                }
                st.storage
                    .epochs()
                    .load_channel_epochs_byte_bounded(channel_id, from_epoch, 2 * 1024 * 1024, 64)
                    .ok()
            })
            .await
            .ok()
            .flatten();

            if let Some(epochs) = epochs_opt {
                let _ = out_tx
                    .send(ControlServerFrame::ChannelEpochs { channel_id, epochs })
                    .await;
            }
        }
        _ => {}
    }
}
