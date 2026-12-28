use super::handshake_auth::AuthedConnection;
use crate::audit::SecurityEventKind;
use crate::rate_limit::TokenBucket;
use crate::rooms::SharedState;
use crate::text_plane::{
    PendingUpload, handle_moderation_frame, handle_text_plane_frame, is_text_plane_client_frame,
};
use cescord_crypto::transport::DirectionalStreamState;
use cescord_proto::codec::decode_client_frame;
use cescord_proto::{ControlClientFrame, ControlServerFrame};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

pub enum PostAuthStepOutcome {
    TextPlane(Box<ControlClientFrame>),
    Frame(Box<ControlClientFrame>),
    RekeyAck,
    RekeyLimitExceeded,
    RateLimited,
    DecodeError,
}

/// Shared non-text control frame gate called identically by `run_authenticated_session` and fuzzing.
pub fn gate_non_text_control_frame<F>(
    frame: ControlClientFrame,
    ratchet_rx: F,
    bucket: &mut TokenBucket,
    rekey_bucket: &mut TokenBucket,
) -> Result<PostAuthStepOutcome, String>
where
    F: FnOnce() -> Result<(), cescord_crypto::CryptoError>,
{
    // Never drop `RekeyNotice` under `bucket`: sender already ratcheted `tcp_tx`.
    if let ControlClientFrame::RekeyNotice = frame {
        ratchet_rx().map_err(|e| e.to_string())?;
        return if rekey_bucket.allow(8.0, 0.5) {
            Ok(PostAuthStepOutcome::RekeyAck)
        } else {
            Ok(PostAuthStepOutcome::RekeyLimitExceeded)
        };
    }
    if !matches!(frame, ControlClientFrame::Ping(_)) && !bucket.allow(40.0, 15.0) {
        return Ok(PostAuthStepOutcome::RateLimited);
    }
    Ok(PostAuthStepOutcome::Frame(Box::new(frame)))
}

/// Synchronous post-auth frame decryption and control gating aligned with `run_authenticated_session`.
pub fn process_postauth_frame_step(
    raw_ct: &[u8],
    tcp_rx: &mut DirectionalStreamState,
    bucket: &mut TokenBucket,
    rekey_bucket: &mut TokenBucket,
) -> Result<PostAuthStepOutcome, String> {
    let plain = tcp_rx.open_bytes(raw_ct).map_err(|e| e.to_string())?;
    let Ok(frame) = decode_client_frame(&plain) else {
        return Ok(PostAuthStepOutcome::DecodeError);
    };
    if is_text_plane_client_frame(&frame) {
        return Ok(PostAuthStepOutcome::TextPlane(Box::new(frame)));
    }
    gate_non_text_control_frame(frame, || tcp_rx.ratchet(), bucket, rekey_bucket)
}

pub(super) async fn run_authenticated_session(
    authed: AuthedConnection,
    conn_id: u64,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let AuthedConnection {
        mut user_profile,
        mut tcp_rx,
        out_tx,
        evict,
        writer_task,
        udp_session_id,
        udp_peer,
    } = authed;

    let mut bucket = TokenBucket::new(40.0);
    let mut rekey_bucket = TokenBucket::new(8.0);
    let mut pending_uploads: HashMap<u64, PendingUpload> = HashMap::new();
    let mut download_tasks: JoinSet<()> = JoinSet::new();
    let download_semaphore = Arc::new(Semaphore::new(2));
    let idle_dur = Duration::from_secs(state.limits.idle_timeout_secs);
    let mut upload_gc_ticker = tokio::time::interval(Duration::from_secs(30));
    upload_gc_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let raw = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            _ = evict.notified() => break,
            _ = upload_gc_ticker.tick() => {
                pending_uploads.retain(|_, u| !u.is_expired());
                continue;
            }
            Some(_) = download_tasks.join_next(), if !download_tasks.is_empty() => continue,
            res = tokio::time::timeout(idle_dur, tcp_rx.recv_raw()) => match res {
                Ok(Ok(r)) => r,
                Ok(Err(_)) | Err(_) => break,
            }
        };

        let Ok(frame) = decode_client_frame(&raw) else {
            let _ = out_tx
                .send(ControlServerFrame::ActionError(
                    "Command frame failed wire validation bounds.".into(),
                ))
                .await;
            continue;
        };

        if let Some(c) = state.clients.read().await.get(&user_profile.id)
            && c.conn_id == conn_id
        {
            user_profile.role = c.profile.role;
        }

        let control_frame = match handle_text_plane_frame(
            frame,
            &user_profile,
            &state,
            &out_tx,
            &mut pending_uploads,
            &mut bucket,
            &mut download_tasks,
            &download_semaphore,
        )
        .await
        {
            Ok(()) => continue,
            Err(ctrl) => *ctrl,
        };

        let control_frame = match gate_non_text_control_frame(
            control_frame,
            || tcp_rx.ratchet(),
            &mut bucket,
            &mut rekey_bucket,
        ) {
            Err(_) => break,
            Ok(PostAuthStepOutcome::RekeyAck) => {
                if out_tx.send(ControlServerFrame::RekeyAck).await.is_err() {
                    break;
                }
                continue;
            }
            Ok(PostAuthStepOutcome::RekeyLimitExceeded) => {
                let _ = out_tx.send(ControlServerFrame::RekeyAck).await;
                state.audit.record(
                    SecurityEventKind::ActionRateLimited,
                    format!("Rekey flood disconnect UID {}", user_profile.id),
                );
                break;
            }
            Ok(PostAuthStepOutcome::RateLimited) => {
                state.audit.record(
                    SecurityEventKind::ActionRateLimited,
                    format!("Rate limited control command UID {}", user_profile.id),
                );
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Slow down, sending commands too fast.".into(),
                    ))
                    .await;
                continue;
            }
            Ok(PostAuthStepOutcome::Frame(f)) => *f,
            Ok(PostAuthStepOutcome::TextPlane(_) | PostAuthStepOutcome::DecodeError) => continue,
        };

        let remaining = match handle_moderation_frame(
            control_frame,
            &mut user_profile,
            &state,
            &out_tx,
        )
        .await
        {
            Ok(()) => continue,
            Err(other) => *other,
        };

        match remaining {
            ControlClientFrame::Ping(ts) => {
                let _ = out_tx.send(ControlServerFrame::Pong(ts)).await;
            }
            ControlClientFrame::PublishSignedPrekey(spk) => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let res = tokio::task::spawn_blocking(move || {
                    st.storage.users().update_signed_prekey(uid, spk)
                })
                .await
                .map_err(|_| "Internal server worker error.".to_string());
                match res {
                    Ok(Ok(bundle)) => {
                        state
                            .broadcast(ControlServerFrame::PeerBundleUpdated(bundle))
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
            ControlClientFrame::UpdateStatus { status_line } => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let updated = tokio::task::spawn_blocking(move || {
                    st.storage.users().update_status(uid, &status_line)
                })
                .await
                .ok()
                .and_then(Result::ok);

                if let Some(updated) = updated {
                    user_profile.status_line = updated.status_line;
                    if let Some(c) = state.clients.write().await.get_mut(&user_profile.id)
                        && c.conn_id == conn_id
                    {
                        c.profile.status_line = user_profile.status_line.clone();
                    }
                    state.broadcast_presence_delta(user_profile.id).await;
                }
            }
            ControlClientFrame::SetPresenceStatus { status } => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let updated = tokio::task::spawn_blocking(move || {
                    st.storage.users().set_presence_status(uid, status)
                })
                .await
                .ok()
                .and_then(Result::ok);

                if let Some(updated) = updated {
                    user_profile.presence = updated.presence;
                    if let Some(c) = state.clients.write().await.get_mut(&user_profile.id)
                        && c.conn_id == conn_id
                    {
                        c.profile.presence = updated.presence;
                    }
                    state.broadcast_presence_delta(user_profile.id).await;
                }
            }
            ControlClientFrame::JoinVoice { channel_id } => {
                // Pure in-memory check against `voice_channels` (zero `redb` I/O under `udp_rooms` lock).
                let prev_ch = udp_peer.voice_channel();
                let valid = state.voice_channels.read().await.contains(&channel_id);
                if !valid {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Invalid or deleted voice channel.".into(),
                        ))
                        .await;
                    continue;
                }
                {
                    let mut rooms = state.udp_rooms.write().await;
                    if !state.voice_channels.read().await.contains(&channel_id) {
                        drop(rooms);
                        let _ = out_tx
                            .send(ControlServerFrame::ActionError(
                                "Invalid or deleted voice channel.".into(),
                            ))
                            .await;
                        continue;
                    }
                    if let Some(old_cid) = prev_ch
                        && old_cid != channel_id
                        && let Some(list) = rooms.get_mut(&old_cid)
                    {
                        list.retain(|&id| id != udp_session_id);
                        if list.is_empty() {
                            rooms.remove(&old_cid);
                        }
                    }
                    udp_peer.set_voice_channel(Some(channel_id));
                    let list = rooms.entry(channel_id).or_default();
                    if !list.contains(&udp_session_id) {
                        list.push(udp_session_id);
                    }
                    user_profile.voice_channel = Some(channel_id);
                    if let Some(c) = state.clients.write().await.get_mut(&user_profile.id)
                        && c.conn_id == conn_id
                    {
                        c.profile.voice_channel = Some(channel_id);
                    }
                }
                state.broadcast_presence_delta(user_profile.id).await;
            }
            ControlClientFrame::LeaveVoice => {
                user_profile.voice_channel = None;
                if let Some(c) = state.clients.write().await.get_mut(&user_profile.id)
                    && c.conn_id == conn_id
                {
                    c.profile.voice_channel = None;
                }
                state
                    .set_peer_voice_channel(udp_session_id, &udp_peer, None)
                    .await;
                state.broadcast_presence_delta(user_profile.id).await;
            }
            ControlClientFrame::SetVoiceFlags { muted, deafened } => {
                user_profile.muted = muted;
                user_profile.deafened = deafened;
                if let Some(c) = state.clients.write().await.get_mut(&user_profile.id)
                    && c.conn_id == conn_id
                {
                    c.profile.muted = muted;
                    c.profile.deafened = deafened;
                }
                udp_peer.deafened.store(deafened, Ordering::Relaxed);
                state.broadcast_presence_delta(user_profile.id).await;
            }
            ControlClientFrame::Register { .. }
            | ControlClientFrame::Login { .. }
            | ControlClientFrame::LoginWithToken { .. } => {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Already authenticated.".into(),
                    ))
                    .await;
            }
            _ => {}
        }
    }

    download_tasks.abort_all();
    {
        let mut clients = state.clients.write().await;
        if clients
            .get(&user_profile.id)
            .is_some_and(|c| c.conn_id == conn_id)
        {
            clients.remove(&user_profile.id);
        }
    }
    state.remove_udp_peer(udp_session_id).await;
    state.broadcast_presence_delta(user_profile.id).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    Ok(())
}
