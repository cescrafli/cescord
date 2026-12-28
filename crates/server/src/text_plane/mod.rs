mod epochs;
mod messages;
mod moderation;
mod transfers;

pub use moderation::handle_moderation_frame;
pub use transfers::{
    MAX_CHUNKS_PER_UPLOAD, PendingUpload, UploadMemoryLease, append_upload_chunk_step,
    start_upload_reassembly_step,
};

use crate::audit::SecurityEventKind;
use crate::rate_limit::TokenBucket;
use crate::rooms::{OutboundTx, SharedState};
use cescord_proto::{ControlClientFrame, ControlServerFrame, UserProfile};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const BUCKET_CAP: f64 = 40.0;
const BUCKET_REFILL: f64 = 15.0;

pub(super) async fn check_cost_with_error<F>(
    bucket: &mut TokenBucket,
    cost: f64,
    state: &SharedState,
    user_id: u64,
    action: &str,
    out_tx: &OutboundTx,
    make_frame: F,
) -> bool
where
    F: FnOnce(String) -> ControlServerFrame,
{
    if bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, cost) {
        return true;
    }
    state.audit.record(
        SecurityEventKind::ActionRateLimited,
        format!("Rate limited UID {user_id} on {action}"),
    );
    let _ = out_tx
        .send(make_frame(format!(
            "Request '{action}' is too fast; please wait a moment."
        )))
        .await;
    false
}

pub(super) async fn check_cost(
    bucket: &mut TokenBucket,
    cost: f64,
    state: &SharedState,
    user_id: u64,
    action: &str,
    out_tx: &OutboundTx,
) -> bool {
    check_cost_with_error(
        bucket,
        cost,
        state,
        user_id,
        action,
        out_tx,
        ControlServerFrame::ActionError,
    )
    .await
}

/// Shared classifier keeping `session_loop` and `fuzz_server_framing` aligned on text-plane routing.
pub fn is_text_plane_client_frame(frame: &ControlClientFrame) -> bool {
    matches!(
        frame,
        ControlClientFrame::SendMessage { .. }
            | ControlClientFrame::EditMessage { .. }
            | ControlClientFrame::TogglePinMessage { .. }
            | ControlClientFrame::DeleteMessage { .. }
            | ControlClientFrame::ToggleReaction { .. }
            | ControlClientFrame::TypingStart { .. }
            | ControlClientFrame::OpenDm { .. }
            | ControlClientFrame::LoadOlderMessages { .. }
            | ControlClientFrame::ProposeGroupEpoch(_)
            | ControlClientFrame::RequestChannelEpochs { .. }
            | ControlClientFrame::UploadAttachmentStart { .. }
            | ControlClientFrame::UploadAttachmentChunk { .. }
            | ControlClientFrame::DownloadAttachment { .. }
    )
}

/// Handles Text Plane, Hash-Chained Group Epochs, & Channel-Scoped Encrypted Attachment Blobs.
#[allow(clippy::too_many_arguments)]
pub async fn handle_text_plane_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
    pending_uploads: &mut HashMap<u64, PendingUpload>,
    bucket: &mut TokenBucket,
    download_tasks: &mut JoinSet<()>,
    download_semaphore: &Arc<Semaphore>,
) -> Result<(), Box<ControlClientFrame>> {
    pending_uploads.retain(|_, u| !u.is_expired());

    match frame {
        f @ (ControlClientFrame::SendMessage { .. }
        | ControlClientFrame::EditMessage { .. }
        | ControlClientFrame::TogglePinMessage { .. }
        | ControlClientFrame::DeleteMessage { .. }
        | ControlClientFrame::ToggleReaction { .. }
        | ControlClientFrame::TypingStart { .. }
        | ControlClientFrame::OpenDm { .. }
        | ControlClientFrame::LoadOlderMessages { .. }) => {
            messages::handle_message_frame(f, user_profile, state, out_tx, bucket).await;
            Ok(())
        }
        f @ (ControlClientFrame::ProposeGroupEpoch(_)
        | ControlClientFrame::RequestChannelEpochs { .. }) => {
            epochs::handle_epoch_frame(f, user_profile, state, out_tx, bucket).await;
            Ok(())
        }
        f @ (ControlClientFrame::UploadAttachmentStart { .. }
        | ControlClientFrame::UploadAttachmentChunk { .. }
        | ControlClientFrame::DownloadAttachment { .. }) => {
            transfers::handle_transfer_frame(
                f,
                user_profile,
                state,
                out_tx,
                pending_uploads,
                bucket,
                download_tasks,
                download_semaphore,
            )
            .await;
            Ok(())
        }
        other => Err(Box::new(other)),
    }
}
