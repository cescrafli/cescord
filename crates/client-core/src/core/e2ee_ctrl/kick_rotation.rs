use super::bridging::{compute_next_bridge_request, send_epoch_sync_request};
use super::epochs::{authorized_verified_recipients, spawn_epoch_proposal_worker};
use super::prekeys::maybe_retry_prekey_publish;
use super::{EPOCH_SYNC_PACING, KICK_ROTATION_PACING, MAX_BRIDGE_STALLS};
use crate::core::state::{ActiveSession, BgOpResult, PendingKickRotation};
use cescord_proto::{ChannelId, ChannelInfo, Role, UserId};
use std::collections::HashSet;
use std::time::{Duration, Instant};

fn role_priority(role: Role) -> u8 {
    match role {
        Role::Owner => 0,
        Role::Moderator => 1,
        Role::Member => 2,
    }
}

fn ranked_rotator_candidates(sess: &ActiveSession, kicked_uid: UserId) -> Vec<UserId> {
    let mut candidates: Vec<(u8, UserId)> = sess
        .users
        .iter()
        .filter(|u| {
            u.online
                && u.id != kicked_uid
                && !sess.moderation.kicked_users.contains(&u.id)
                && (u.id == sess.me.id || sess.e2ee.peer_trust.get_verified_keys(u.id).is_ok())
        })
        .map(|u| (role_priority(u.role), u.id))
        .collect();
    candidates.sort_unstable();
    candidates.into_iter().map(|(_, uid)| uid).collect()
}

fn send_kick_rotation_proposal(
    sess: &mut ActiveSession,
    ch: &ChannelInfo,
    kicked_uid: UserId,
) -> bool {
    let latest = sess
        .e2ee
        .epoch_rosters
        .keys()
        .filter(|(cid, _)| *cid == ch.id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);
    if latest == 0 {
        return false;
    }
    if sess
        .e2ee
        .epoch_rosters
        .get(&(ch.id, latest))
        .is_some_and(|r| !r.contains(&kicked_uid))
    {
        return false;
    }
    let Some(next) = latest.checked_add(1) else {
        return false;
    };
    let Some(prev_hash) = sess.e2ee.epoch_hashes.get(&(ch.id, latest)).copied() else {
        return false;
    };
    let recipients = match authorized_verified_recipients(sess, ch, Some(kicked_uid)) {
        Ok(r) => r,
        Err(reason) => {
            let _ = sess.bg_tx.send(BgOpResult::EpochProposalFailed {
                channel_id: ch.id,
                reason,
            });
            sess.notify_wakeup();
            return false;
        }
    };
    spawn_epoch_proposal_worker(sess, ch.id, latest, prev_hash, next, recipients)
}

/// Invalidates pre-kick epochs immediately across all channels, elects the primary rotator,
/// and paces multi-channel epoch proposals/syncs under the server's 40-token burst cap.
pub fn rotate_channels_excluding_user(sess: &mut ActiveSession, kicked_uid: UserId) {
    let candidates = ranked_rotator_candidates(sess, kicked_uid);
    let elected_rotator_id = candidates.first().copied().unwrap_or(sess.me.id);

    let mut active_channels: Vec<ChannelInfo> = sess
        .channels
        .iter()
        .filter(|c| c.allows_user(sess.me.id))
        .cloned()
        .collect();
    let sel_id = sess.selected_channel;
    active_channels.sort_by_key(|c| (c.id != sel_id, c.id));

    let now = Instant::now();
    let mut sent_now = 0usize;
    let mut fallback_idx = 0u64;

    for ch in active_channels {
        let latest = sess
            .e2ee
            .epoch_rosters
            .keys()
            .filter(|(cid, _)| *cid == ch.id)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        if latest == 0 {
            let server_ep = sess
                .e2ee
                .known_server_epochs
                .get(&ch.id)
                .copied()
                .unwrap_or(0);
            if server_ep > 0 {
                if !sess
                    .e2ee
                    .queued_epoch_syncs
                    .iter()
                    .any(|&(c, _)| c == ch.id)
                {
                    sess.e2ee.queued_epoch_syncs.push_front((ch.id, server_ep));
                }
                let delay = Duration::from_millis(fallback_idx.saturating_mul(350));
                fallback_idx += 1;
                sess.e2ee.pending_kick_rotations.insert(
                    ch.id,
                    PendingKickRotation {
                        kicked_uid,
                        primary_uid: elected_rotator_id,
                        primary_deadline: now + Duration::from_secs(3) + delay,
                        hard_deadline: now + Duration::from_secs(6) + delay,
                    },
                );
            }
            continue;
        }
        let includes_kicked = sess
            .e2ee
            .epoch_rosters
            .get(&(ch.id, latest))
            .is_some_and(|r| r.contains(&kicked_uid));
        if !includes_kicked {
            continue;
        }
        let Some(next) = latest.checked_add(1) else {
            continue;
        };
        sess.e2ee.keyring.raise_min_live_epoch(ch.id, next);
        sess.conn.voice_crypto.raise_min_live_epoch(ch.id, next);

        let delay = Duration::from_millis(fallback_idx.saturating_mul(350));
        fallback_idx += 1;
        if elected_rotator_id == sess.me.id {
            if sent_now < 2 && !sess.e2ee.epoch_proposal_inflight.contains_key(&ch.id) {
                sent_now += 1;
                let _ = send_kick_rotation_proposal(sess, &ch, kicked_uid);
            } else if !sess
                .e2ee
                .queued_kick_rotations
                .iter()
                .any(|&(c, _)| c == ch.id)
            {
                sess.e2ee
                    .queued_kick_rotations
                    .push_back((ch.id, kicked_uid));
            }
        } else {
            sess.e2ee.pending_kick_rotations.insert(
                ch.id,
                PendingKickRotation {
                    kicked_uid,
                    primary_uid: elected_rotator_id,
                    primary_deadline: now + Duration::from_secs(3) + delay,
                    hard_deadline: now + Duration::from_secs(6) + delay,
                },
            );
        }
    }
    if !sess.e2ee.queued_kick_rotations.is_empty()
        || !sess.e2ee.queued_epoch_syncs.is_empty()
        || !sess.e2ee.pending_kick_rotations.is_empty()
    {
        sess.schedule_paced_wakeup(EPOCH_SYNC_PACING);
    }
}

pub fn check_kick_rotation_after_sync(sess: &mut ActiveSession, channel_id: ChannelId) {
    let Some(pending) = sess.e2ee.pending_kick_rotations.get(&channel_id).copied() else {
        return;
    };
    if pending.primary_uid != sess.me.id
        || sess.e2ee.epoch_proposal_inflight.contains_key(&channel_id)
    {
        return;
    }
    let latest = sess
        .e2ee
        .epoch_rosters
        .keys()
        .filter(|(c, _)| *c == channel_id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);
    let known_ep = sess
        .e2ee
        .known_server_epochs
        .get(&channel_id)
        .copied()
        .unwrap_or(0);
    if latest == 0 || latest < known_ep {
        return;
    }
    let still_needed = sess
        .e2ee
        .epoch_rosters
        .get(&(channel_id, latest))
        .is_some_and(|r| r.contains(&pending.kicked_uid));
    sess.e2ee.pending_kick_rotations.remove(&channel_id);
    if still_needed
        && !sess
            .e2ee
            .queued_kick_rotations
            .iter()
            .any(|&(c, _)| c == channel_id)
    {
        sess.e2ee
            .queued_kick_rotations
            .push_back((channel_id, pending.kicked_uid));
        sess.schedule_paced_wakeup(KICK_ROTATION_PACING);
    }
}

pub fn process_pending_kick_rotations(sess: &mut ActiveSession) {
    let now = Instant::now();
    let expired: Vec<(ChannelId, PendingKickRotation)> = sess
        .e2ee
        .pending_kick_rotations
        .iter()
        .filter(|(cid, p)| {
            now >= p.primary_deadline && !sess.e2ee.epoch_proposal_inflight.contains_key(cid)
        })
        .map(|(&cid, &p)| (cid, p))
        .collect();

    for (cid, pending) in expired {
        let latest = sess
            .e2ee
            .epoch_rosters
            .keys()
            .filter(|(c, _)| *c == cid)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        let server_ep = sess
            .e2ee
            .known_server_epochs
            .get(&cid)
            .copied()
            .unwrap_or(0);
        if latest == 0 || latest < server_ep {
            if server_ep > 0 {
                if !sess.e2ee.queued_epoch_syncs.iter().any(|&(c, _)| c == cid) {
                    sess.e2ee.queued_epoch_syncs.push_front((cid, server_ep));
                }
            } else {
                sess.e2ee.pending_kick_rotations.remove(&cid);
            }
            continue;
        }
        let still_needed = sess
            .e2ee
            .epoch_rosters
            .get(&(cid, latest))
            .is_some_and(|r| r.contains(&pending.kicked_uid));
        if !still_needed {
            sess.e2ee.pending_kick_rotations.remove(&cid);
            continue;
        }
        let mut candidates = ranked_rotator_candidates(sess, pending.kicked_uid);
        candidates.retain(|&uid| uid != pending.primary_uid);
        let fallback_turn = candidates.first().copied() == Some(sess.me.id);
        if fallback_turn || now >= pending.hard_deadline {
            sess.e2ee.pending_kick_rotations.remove(&cid);
            if !sess
                .e2ee
                .queued_kick_rotations
                .iter()
                .any(|&(c, _)| c == cid)
            {
                sess.e2ee
                    .queued_kick_rotations
                    .push_back((cid, pending.kicked_uid));
            }
        }
    }
}

/// Drains paced epoch syncs, paced post-kick rotations, stalled bridges, and unconfirmed prekey publishes.
pub fn drive_paced_e2ee_queues(sess: &mut ActiveSession) {
    maybe_retry_prekey_publish(sess);

    if !sess.e2ee.queued_epoch_syncs.is_empty()
        && sess.e2ee.last_paced_sync_at.elapsed() >= EPOCH_SYNC_PACING
        && let Some((cid, from_ep)) = sess.e2ee.queued_epoch_syncs.pop_front()
    {
        sess.e2ee.last_paced_sync_at = Instant::now();
        if !sess.e2ee.epoch_rosters.contains_key(&(cid, from_ep)) {
            send_epoch_sync_request(sess, cid, from_ep);
        }
    }

    if !sess.e2ee.queued_kick_rotations.is_empty()
        && sess.e2ee.last_paced_rotation_at.elapsed() >= KICK_ROTATION_PACING
        && let Some((cid, kicked_uid)) = sess.e2ee.queued_kick_rotations.pop_front()
    {
        sess.e2ee.last_paced_rotation_at = Instant::now();
        if !sess.e2ee.epoch_proposal_inflight.contains_key(&cid)
            && let Some(ch) = sess.channels.iter().find(|c| c.id == cid).cloned()
            && !send_kick_rotation_proposal(sess, &ch, kicked_uid)
        {
            let active_ep = sess.e2ee.keyring.active_epoch(cid);
            if active_ep > 0 && sess.e2ee.keyring.is_epoch_allowed_live(cid, active_ep) {
                crate::core::chat_ctrl::flush_pending_messages(sess, cid);
            }
        }
    }

    // Re-queue cooled-down unresolved bridges through `queued_epoch_syncs` without retrying stalled ranges.
    let bridge_cids: HashSet<ChannelId> = sess
        .e2ee
        .pending_epochs
        .keys()
        .map(|(cid, _)| *cid)
        .chain(sess.history.pending_history_raw.keys().copied())
        .collect();
    for cid in bridge_cids {
        if !sess.e2ee.last_epoch_sync_req.contains_key(&cid)
            && let Some(next_ep) = compute_next_bridge_request(sess, cid)
        {
            let stall_count = sess
                .e2ee
                .stalled_epoch_bridges
                .get(&cid)
                .filter(|&&(ep, _)| ep == next_ep)
                .map(|&(_, c)| c)
                .unwrap_or(0);
            if stall_count < MAX_BRIDGE_STALLS
                && !sess.e2ee.queued_epoch_syncs.iter().any(|&(c, _)| c == cid)
            {
                sess.e2ee
                    .stalled_epoch_bridges
                    .insert(cid, (next_ep, stall_count.saturating_add(1)));
                sess.e2ee.queued_epoch_syncs.push_back((cid, next_ep));
            }
        }
    }

    if !sess.e2ee.queued_epoch_syncs.is_empty()
        || !sess.e2ee.queued_kick_rotations.is_empty()
        || !sess.e2ee.pending_kick_rotations.is_empty()
        || (!sess.e2ee.prekey_publish_confirmed && sess.e2ee.active_prekey.is_some())
    {
        sess.schedule_paced_wakeup(EPOCH_SYNC_PACING);
    }
}
