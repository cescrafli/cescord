use crate::core::chat_ctrl::{
    decrypt_edit_into_message, flush_pending_messages, insert_or_buffer_message, update_reactions,
};
use crate::core::e2ee_ctrl::{
    apply_signed_epoch, check_kick_rotation_after_sync, drain_pending_epochs, ensure_channel_epoch,
    ingest_bundles_into_directory, ingest_epoch_batch_smart, request_next_epoch_page_if_needed,
    rotate_channels_excluding_user,
};
use crate::core::history_ctrl::{
    ingest_history_batch, retry_pending_decrypts, retry_pending_history, retry_pending_history_all,
};
use crate::core::state::{ActiveSession, AppController, SessionMode, ViewMode};
use crate::core::transfer_ctrl::{
    fail_pending_outgoing_for_channel, handle_attachment_uploaded, handle_download_chunk,
    handle_download_end, handle_download_failed, handle_download_start,
};
use crate::core::voice_ctrl::leave_voice_channel;
use cescord_proto::{ActionErrorScope, ChannelId, ChannelKind, ControlServerFrame};
use std::sync::Arc;
use std::time::Instant;

pub fn handle_server_frame(ctrl: &mut AppController, frame: ControlServerFrame) {
    match frame {
        ControlServerFrame::AuthOk { .. } => unreachable!("handled cleanly in dispatch"),
        ControlServerFrame::AuthError(err) => {
            if matches!(
                ctrl.pending_auth,
                Some(crate::net::AuthRequest::LoginWithToken { .. })
            ) {
                ctrl.saved_session = None;
                if let Some(ref store) = ctrl.trust_store {
                    let _ = store.clear_last_session();
                }
            }
            ctrl.manual_disconnect = true;
            ctrl.reconnect_attempts = 0;
            ctrl.next_reconnect_at = None;
            ctrl.pending_auth = None;
            ctrl.tofu_conflict = None;
            ctrl.banner_message = Some((err, true));
            ctrl.pending_connect_task = None;
            ctrl.session = SessionMode::Disconnected;
        }
        ControlServerFrame::ActionError(err) => {
            ctrl.banner_message = Some((err, true));
        }
        ControlServerFrame::ScopedActionError { scope, message } => {
            ctrl.banner_message = Some((message, true));
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                match scope {
                    ActionErrorScope::General => {}
                    ActionErrorScope::EpochProposal(cid) => {
                        sess.e2ee.epoch_proposal_inflight.remove(&cid);
                        let cur_ep = sess.e2ee.keyring.active_epoch(cid);
                        let waiting_blocked = cur_ep == 0
                            || !sess.e2ee.keyring.has_live_sender_chain(cid, cur_ep)
                            || !sess.e2ee.keyring.is_epoch_allowed_live(cid, cur_ep)
                            || sess.e2ee.keyring.is_text_ratchet_exhausted(cid, cur_ep)
                            || sess.e2ee.pending_kick_rotations.contains_key(&cid)
                            || sess
                                .e2ee
                                .queued_kick_rotations
                                .iter()
                                .any(|&(c, _)| c == cid);
                        if waiting_blocked {
                            fail_pending_outgoing_for_channel(sess, cid);
                        }
                    }
                    ActionErrorScope::HistoryLoad(cid) => {
                        sess.history.history_load_inflight.remove(&cid);
                        sess.history.loaded_history_channels.remove(&cid);
                    }
                    ActionErrorScope::CreateGuild => {
                        sess.self_pending_create_guild = false;
                    }
                    ActionErrorScope::CreateChannel => {
                        sess.self_pending_create_channel = false;
                    }
                    ActionErrorScope::OpenDm => {
                        sess.self_initiated_dm = None;
                    }
                }
            }
        }
        ControlServerFrame::InviteCodeInfo { invite_code } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                sess.moderation.invite_code = Some(invite_code.as_str().to_string());
            }
        }
        ControlServerFrame::BannedUsersUpdated(list) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                sess.moderation.banned_users = list;
            }
        }
        ControlServerFrame::Kicked(reason) => {
            ctrl.manual_disconnect = true;
            ctrl.reconnect_attempts = 0;
            ctrl.next_reconnect_at = None;
            ctrl.pending_auth = None;
            ctrl.tofu_conflict = None;
            ctrl.saved_session = None;
            if let Some(ref store) = ctrl.trust_store {
                let _ = store.clear_last_session();
            }
            let is_err = !reason.starts_with("Session replaced");
            ctrl.banner_message = Some((reason, is_err));
            ctrl.pending_connect_task = None;
            ctrl.session = SessionMode::Disconnected;
        }
        ControlServerFrame::PeerBundleUpdated(bundle) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                if bundle.user_id == sess.me.id
                    && let Some(ref spk) = bundle.signed_prekey
                    && sess
                        .e2ee
                        .active_prekey
                        .as_ref()
                        .is_some_and(|local| local.prekey_id == spk.prekey_id)
                {
                    sess.e2ee.prekey_publish_confirmed = true;
                    sess.e2ee.last_prekey_publish_attempt = None;
                }
                sess.e2ee.stalled_epoch_bridges.clear();
                let store = sess.trust_store.clone();
                let scope = sess.server_scope.clone();
                let rt_handle = sess.rt_handle.clone();
                let vc = Arc::clone(&sess.conn.voice_crypto);
                ingest_bundles_into_directory(
                    &[bundle],
                    &mut sess.e2ee.peer_trust,
                    &mut sess.e2ee.verified_safety_peers,
                    &scope,
                    store.as_ref(),
                    Some(&rt_handle),
                    Some(&vc),
                );
                let transient = drain_pending_epochs(sess);
                retry_pending_history_all(sess, &transient);
                let retry_chs: Vec<ChannelId> = sess
                    .history
                    .pending_decrypt_raw
                    .iter()
                    .map(|m| m.channel_id)
                    .collect();
                for cid in retry_chs {
                    retry_pending_decrypts(sess, cid);
                }
            }
        }
        ControlServerFrame::GroupEpochConfirmed(epoch) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                let cid = epoch.proposal.channel_id;
                sess.e2ee.stalled_epoch_bridges.remove(&cid);
                let ep_num = epoch.proposal.new_epoch;
                sess.e2ee.epoch_proposal_inflight.remove(&cid);
                sess.e2ee
                    .known_server_epochs
                    .entry(cid)
                    .and_modify(|e| *e = (*e).max(ep_num))
                    .or_insert(ep_num);
                let transient = apply_signed_epoch(sess, &epoch, true);
                if let Some(force) = sess.e2ee.pending_epoch_rechecks.remove(&cid) {
                    let _ = ensure_channel_epoch(sess, cid, force);
                }
                flush_pending_messages(sess, cid);
                retry_pending_history(sess, cid, &transient);
                retry_pending_decrypts(sess, cid);
            }
        }
        ControlServerFrame::EpochCollision {
            channel_id,
            active_epoch,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                sess.e2ee.epoch_proposal_inflight.remove(&channel_id);
                sess.e2ee.stalled_epoch_bridges.remove(&channel_id);
                let ep_num = active_epoch.proposal.new_epoch;
                sess.e2ee
                    .known_server_epochs
                    .entry(channel_id)
                    .and_modify(|e| *e = (*e).max(ep_num))
                    .or_insert(ep_num);
                let transient = apply_signed_epoch(sess, &active_epoch, false);
                retry_pending_history(sess, channel_id, &transient);
                retry_pending_decrypts(sess, channel_id);
                let force = sess
                    .e2ee
                    .pending_epoch_rechecks
                    .remove(&channel_id)
                    .unwrap_or(false);
                if ensure_channel_epoch(sess, channel_id, force) {
                    flush_pending_messages(sess, channel_id);
                }
            }
        }
        ControlServerFrame::ChannelEpochs { channel_id, epochs } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                let non_empty = !epochs.is_empty();
                let req_start = sess
                    .e2ee
                    .last_epoch_sync_req
                    .get(&channel_id)
                    .map(|&(ep, _)| ep);
                if let Some(max_ep) = epochs.iter().map(|e| e.proposal.new_epoch).max() {
                    sess.e2ee
                        .known_server_epochs
                        .entry(channel_id)
                        .and_modify(|e| *e = (*e).max(max_ep))
                        .or_insert(max_ep);
                }
                let allow_initial_anchor =
                    sess.e2ee.epoch_hashes.keys().all(|(c, _)| *c != channel_id);
                let transient = ingest_epoch_batch_smart(
                    sess,
                    channel_id,
                    &epochs,
                    allow_initial_anchor,
                    req_start,
                );
                request_next_epoch_page_if_needed(sess, channel_id, non_empty);
                check_kick_rotation_after_sync(sess, channel_id);
                retry_pending_history(sess, channel_id, &transient);
                retry_pending_decrypts(sess, channel_id);
                flush_pending_messages(sess, channel_id);
            }
        }
        ControlServerFrame::MemberKicked { user_id, .. } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session
                && user_id != sess.me.id
            {
                sess.moderation.kicked_users.insert(user_id);
                rotate_channels_excluding_user(sess, user_id);
            }
        }
        ControlServerFrame::MessageAdded(raw_msg) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                let cid = raw_msg.channel_id;
                let sender_id = raw_msg.sender_id;
                let is_current = sess.selected_channel == cid && !sess.ui.show_voice_stage;
                if !is_current && sender_id != sess.me.id {
                    *sess.unread_counts.entry(cid).or_insert(0) += 1;
                }
                sess.typing_users.remove(&(sender_id, cid));
                insert_or_buffer_message(sess, raw_msg, true);
            }
        }
        ControlServerFrame::MessageEdited {
            channel_id,
            message_id,
            edited_at_ms,
            envelope,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                decrypt_edit_into_message(sess, channel_id, message_id, edited_at_ms, envelope);
            }
        }
        ControlServerFrame::MessagePinned {
            channel_id,
            message_id,
            pinned,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session
                && let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
            {
                msg.pinned = pinned;
            }
        }
        ControlServerFrame::MessageDeleted {
            channel_id,
            message_id,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session
                && let Some(list) = sess.messages.get_mut(&channel_id)
            {
                list.retain(|m| m.id != message_id);
            }
        }
        ControlServerFrame::ReactionUpdated {
            channel_id,
            message_id,
            reactions,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                update_reactions(sess, channel_id, message_id, reactions);
            }
        }
        ControlServerFrame::UserTyping {
            channel_id,
            user_id,
            display_name,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session
                && user_id != sess.me.id
            {
                sess.typing_users
                    .insert((user_id, channel_id), (display_name, Instant::now()));
            }
        }
        ControlServerFrame::DmOpened {
            channel,
            epochs,
            messages,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_dm_opened(sess, channel, epochs, messages);
            }
        }
        ControlServerFrame::GuildCreated(g) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                if sess.self_pending_create_guild {
                    sess.self_pending_create_guild = false;
                    sess.selected_guild = g.id;
                    sess.view_mode = ViewMode::Guild(g.id);
                }
                if !sess.guilds.iter().any(|existing| existing.id == g.id) {
                    sess.guilds.push(g);
                }
            }
        }
        ControlServerFrame::ChannelCreated(ch) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                let cid = ch.id;
                let created_by_me =
                    sess.self_pending_create_channel && ch.guild_id == sess.selected_guild;
                if created_by_me {
                    sess.self_pending_create_channel = false;
                    if ch.kind == ChannelKind::Text {
                        sess.selected_channel = cid;
                        sess.ui.show_voice_stage = false;
                    }
                }
                if !sess.channels.iter().any(|existing| existing.id == cid) {
                    sess.channels.push(ch);
                }
                // Only the creator seeds Genesis Epoch 1 to prevent 50-peer proposal storms.
                if created_by_me {
                    ensure_channel_epoch(sess, cid, false);
                }
            }
        }
        ControlServerFrame::ChannelDeleted(cid) => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_channel_deleted(sess, cid);
            }
        }
        ControlServerFrame::PresenceDelta { user } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                if user.online {
                    sess.moderation.kicked_users.remove(&user.id);
                }
                if user.id == sess.me.id {
                    sess.me = user.clone();
                }
                if let Some(existing) = sess.users.iter_mut().find(|u| u.id == user.id) {
                    *existing = user;
                } else {
                    sess.users.push(user);
                }
            }
        }
        ControlServerFrame::OlderMessages {
            channel_id,
            epochs,
            messages,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                sess.history.history_load_inflight.remove(&channel_id);
                if messages.is_empty() {
                    sess.history.history_exhausted_channels.insert(channel_id);
                }
                if !epochs.is_empty() || !messages.is_empty() {
                    sess.e2ee.stalled_epoch_bridges.remove(&channel_id);
                }
                let transient = ingest_epoch_batch_smart(sess, channel_id, &epochs, false, None);
                ingest_history_batch(sess, channel_id, messages, &transient);
                request_next_epoch_page_if_needed(sess, channel_id, true);
            }
        }
        ControlServerFrame::AttachmentUploadReady { .. }
        | ControlServerFrame::Pong(_)
        | ControlServerFrame::RekeyAck => {}
        ControlServerFrame::AttachmentUploaded { transfer_id, meta } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_attachment_uploaded(sess, transfer_id, meta);
            }
        }
        ControlServerFrame::AttachmentUploadFailed {
            transfer_id,
            reason,
        } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                sess.transfers.pending_uploads.remove(&transfer_id);
            }
            ctrl.banner_message = Some((reason, true));
        }
        ControlServerFrame::AttachmentDownloadStart { hash, total_bytes } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_download_start(sess, hash, total_bytes);
            }
        }
        ControlServerFrame::AttachmentDownloadChunk { hash, data } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_download_chunk(sess, hash, data);
            }
        }
        ControlServerFrame::AttachmentDownloadEnd { hash } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_download_end(sess, hash);
            }
        }
        ControlServerFrame::AttachmentDownloadFailed { hash, reason } => {
            if let SessionMode::Connected(ref mut sess) = ctrl.session {
                handle_download_failed(sess, hash, reason, &mut ctrl.banner_message);
            }
        }
    }
}

fn handle_dm_opened(
    sess: &mut ActiveSession,
    channel: cescord_proto::ChannelInfo,
    epochs: Vec<cescord_proto::SignedGroupEpoch>,
    messages: Vec<cescord_proto::EncryptedChatMessage>,
) {
    let cid = channel.id;
    let is_self_initiated = channel.dm_participants.is_some_and(|(a, b)| {
        let peer = if a == sess.me.id { b } else { a };
        sess.self_initiated_dm == Some(peer)
    });
    let already_known = sess.channels.iter().any(|c| c.id == cid);
    if !already_known {
        sess.channels.push(channel);
    }
    sess.history.history_load_inflight.remove(&cid);

    let mut transient = std::collections::HashMap::new();
    if !epochs.is_empty() {
        if let Some(max_ep) = epochs.iter().map(|e| e.proposal.new_epoch).max() {
            sess.e2ee
                .known_server_epochs
                .entry(cid)
                .and_modify(|e| *e = (*e).max(max_ep))
                .or_insert(max_ep);
        }
        let allow_initial_anchor = sess.e2ee.epoch_hashes.keys().all(|(c, _)| *c != cid);
        transient = ingest_epoch_batch_smart(sess, cid, &epochs, allow_initial_anchor, None);
        request_next_epoch_page_if_needed(sess, cid, true);
    }

    if !messages.is_empty()
        && (is_self_initiated || !sess.history.loaded_history_channels.contains(&cid))
    {
        sess.history.loaded_history_channels.insert(cid);
        ingest_history_batch(sess, cid, messages, &transient);
        retry_pending_history(sess, cid, &transient);
    }

    if is_self_initiated {
        sess.self_initiated_dm = None;
        sess.view_mode = ViewMode::Home;
        sess.selected_channel = cid;
        sess.ui.show_voice_stage = false;
        sess.unread_counts.remove(&cid);
    }
}

fn handle_channel_deleted(sess: &mut ActiveSession, cid: ChannelId) {
    if sess.me.voice_channel == Some(cid) {
        leave_voice_channel(sess);
    }
    sess.channels.retain(|c| c.id != cid);
    sess.messages.remove(&cid);
    sess.unread_counts.remove(&cid);
    sess.e2ee.known_server_epochs.remove(&cid);
    sess.e2ee.epoch_bridge_step.remove(&cid);
    sess.e2ee.stalled_epoch_bridges.remove(&cid);
    sess.e2ee.queued_epoch_syncs.retain(|&(c, _)| c != cid);
    sess.e2ee.queued_kick_rotations.retain(|&(c, _)| c != cid);
    sess.e2ee.epoch_proposal_inflight.remove(&cid);
    sess.e2ee.pending_epoch_rechecks.remove(&cid);
    sess.e2ee.last_epoch_sync_req.remove(&cid);
    sess.e2ee.pending_kick_rotations.remove(&cid);
    sess.e2ee
        .proposed_epoch_keys
        .retain(|&(c, _, _), _| c != cid);
    sess.history.retain_channel_only_not(cid);
    if sess
        .transfers
        .pending_attachment
        .as_ref()
        .is_some_and(|(att_cid, _, _)| *att_cid == cid)
    {
        sess.transfers.pending_attachment = None;
    }
    if sess.selected_channel == cid {
        sess.selected_channel = sess
            .channels
            .iter()
            .find(|c| c.guild_id == sess.selected_guild && c.kind == ChannelKind::Text)
            .map(|c| c.id)
            .unwrap_or(0);
    }
}
