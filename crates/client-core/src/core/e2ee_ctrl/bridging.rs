use super::MAX_BRIDGE_STALLS;
use crate::core::state::ActiveSession;
use cescord_proto::{ChannelId, ControlClientFrame, EpochId, MessageBody};
use std::time::{Duration, Instant};

pub fn send_epoch_sync_request(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    from_epoch: EpochId,
) {
    if sess
        .e2ee
        .last_epoch_sync_req
        .get(&channel_id)
        .is_some_and(|&(ep, ts)| ep == from_epoch && ts.elapsed() < Duration::from_secs(1))
    {
        sess.schedule_paced_wakeup(Duration::from_millis(350));
        return;
    }
    sess.e2ee
        .last_epoch_sync_req
        .insert(channel_id, (from_epoch, Instant::now()));
    sess.conn.send(ControlClientFrame::RequestChannelEpochs {
        channel_id,
        from_epoch,
    });
}

pub fn prioritize_channel_epoch_sync(sess: &mut ActiveSession, channel_id: ChannelId) {
    let mut prioritized = None;
    sess.e2ee.queued_epoch_syncs.retain(|&(cid, ep)| {
        if cid == channel_id {
            prioritized = Some(ep);
            false
        } else {
            true
        }
    });
    if let Some(ep) = prioritized {
        send_epoch_sync_request(sess, channel_id, ep);
    } else if let Some(&ep) = sess.e2ee.known_server_epochs.get(&channel_id)
        && ep > 0
        && !sess.e2ee.epoch_rosters.contains_key(&(channel_id, ep))
    {
        send_epoch_sync_request(sess, channel_id, ep);
    }
}

pub fn channel_epoch_bounds(sess: &ActiveSession, cid: ChannelId) -> (u64, u64) {
    sess.e2ee
        .epoch_hashes
        .keys()
        .filter(|(c, _)| *c == cid)
        .map(|(_, e)| *e)
        .fold((0u64, 0u64), |(mn, mx), e| {
            (if mn == 0 { e } else { mn.min(e) }, mx.max(e))
        })
}

pub(super) fn compute_next_bridge_request(sess: &ActiveSession, cid: ChannelId) -> Option<EpochId> {
    if sess.e2ee.epoch_proposal_inflight.contains_key(&cid) {
        return None;
    }
    let (min_known, max_known) = channel_epoch_bounds(sess, cid);

    let highest_forward = sess
        .e2ee
        .pending_epochs
        .keys()
        .filter(|(c, _)| *c == cid)
        .map(|(_, e)| *e)
        .max()
        .filter(|&hi| hi > max_known);
    if let Some(hi) = highest_forward
        && let Some(gap) = ((max_known + 1)..hi).find(|e| {
            !sess.e2ee.epoch_hashes.contains_key(&(cid, *e))
                && !sess.e2ee.pending_epochs.contains_key(&(cid, *e))
        })
    {
        return Some(gap);
    }

    if min_known > 1 {
        let pending_low = sess
            .e2ee
            .pending_epochs
            .keys()
            .filter(|(c, e)| *c == cid && *e < min_known)
            .map(|(_, e)| *e)
            .min();
        let history_low = sess
            .history
            .pending_history_raw
            .get(&cid)
            .into_iter()
            .flat_map(|v| v.iter())
            .filter_map(|m| match &m.payload {
                MessageBody::E2ee(env) if env.epoch < min_known => Some(env.epoch),
                _ => None,
            })
            .min();
        let lowest_needed = match (pending_low, history_low) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        if let Some(low) = lowest_needed
            && let Some(upper_missing) = (low..min_known).rfind(|e| {
                !sess.e2ee.epoch_hashes.contains_key(&(cid, *e))
                    && !sess.e2ee.pending_epochs.contains_key(&(cid, *e))
            })
        {
            let step = sess
                .e2ee
                .epoch_bridge_step
                .get(&cid)
                .copied()
                .unwrap_or(64)
                .clamp(1, 64);
            let from_epoch = upper_missing
                .saturating_add(1)
                .saturating_sub(step)
                .max(low);
            return Some(from_epoch);
        }
    }

    // Hydrate historical epochs that are hash-pinned in redb but not yet loaded into memory after restart.
    sess.history
        .pending_history_raw
        .get(&cid)
        .into_iter()
        .flat_map(|v| v.iter())
        .filter_map(|m| match &m.payload {
            MessageBody::E2ee(env)
                if !sess.e2ee.epoch_rosters.contains_key(&(cid, env.epoch))
                    && !sess.e2ee.pending_epochs.contains_key(&(cid, env.epoch)) =>
            {
                Some(env.epoch)
            }
            _ => None,
        })
        .min()
}

/// Computes the next missing epoch range to bridge (supporting top-down backward pagination
/// across >256-epoch gaps without retrying empty/stalled bridges in an infinite loop).
pub fn request_next_epoch_page_if_needed(
    sess: &mut ActiveSession,
    cid: ChannelId,
    received_non_empty: bool,
) {
    let last_req_ep = sess.e2ee.last_epoch_sync_req.get(&cid).map(|&(ep, _)| ep);
    let Some(next_ep) = compute_next_bridge_request(sess, cid) else {
        sess.e2ee.stalled_epoch_bridges.remove(&cid);
        return;
    };
    if !received_non_empty {
        sess.e2ee
            .stalled_epoch_bridges
            .insert(cid, (last_req_ep.unwrap_or(next_ep), MAX_BRIDGE_STALLS));
        return;
    }
    if last_req_ep == Some(next_ep) {
        let count = sess
            .e2ee
            .stalled_epoch_bridges
            .get(&cid)
            .filter(|&&(ep, _)| ep == next_ep)
            .map(|&(_, c)| c.saturating_add(1))
            .unwrap_or(1);
        sess.e2ee
            .stalled_epoch_bridges
            .insert(cid, (next_ep, count));
        if count >= MAX_BRIDGE_STALLS {
            return;
        }
    } else {
        sess.e2ee.stalled_epoch_bridges.remove(&cid);
    }
    send_epoch_sync_request(sess, cid, next_ep);
}
