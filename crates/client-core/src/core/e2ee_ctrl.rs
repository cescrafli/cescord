use crate::core::state::{ActiveSession, BgOpResult, PendingKickRotation};
use crate::net::SharedVoiceCrypto;
use crate::store::{EpochPersistRecord, TofuTrustStore};
use cescord_crypto::group_keys::{
    ChannelEpochKey, create_epoch_proposal, group_proposal_hash, unwrap_verified_epoch_proposal,
    verify_epoch_proposal_signature,
};
use cescord_crypto::identity::{
    HybridSignedPrekeySecret, compute_safety_number, user_bundle_fingerprint,
};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_proto::{
    ChannelId, ChannelInfo, ControlClientFrame, EpochId, MAX_MEMBERS_PER_EPOCH, MessageBody,
    PublicIdentityKeys, Role, SignedGroupEpoch, SignedPrekeyBundle, UserId, UserPublicBundle,
};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_PENDING_EPOCHS: usize = 512;
const EPOCH_SYNC_PACING: Duration = Duration::from_millis(200);
const KICK_ROTATION_PACING: Duration = Duration::from_millis(350);
const MAX_BRIDGE_STALLS: u8 = 3;

pub fn send_epoch_sync_request(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    from_epoch: EpochId,
) {
    if sess
        .last_epoch_sync_req
        .get(&channel_id)
        .is_some_and(|&(ep, ts)| ep == from_epoch && ts.elapsed() < Duration::from_secs(1))
    {
        sess.schedule_paced_wakeup(Duration::from_millis(350));
        return;
    }
    sess.last_epoch_sync_req
        .insert(channel_id, (from_epoch, Instant::now()));
    sess.conn.send(ControlClientFrame::RequestChannelEpochs {
        channel_id,
        from_epoch,
    });
}

pub fn prioritize_channel_epoch_sync(sess: &mut ActiveSession, channel_id: ChannelId) {
    let mut prioritized = None;
    sess.queued_epoch_syncs.retain(|&(cid, ep)| {
        if cid == channel_id {
            prioritized = Some(ep);
            false
        } else {
            true
        }
    });
    if let Some(ep) = prioritized {
        send_epoch_sync_request(sess, channel_id, ep);
    } else if let Some(&ep) = sess.known_server_epochs.get(&channel_id)
        && ep > 0
        && !sess.epoch_rosters.contains_key(&(channel_id, ep))
    {
        send_epoch_sync_request(sess, channel_id, ep);
    }
}

pub fn ingest_bundles_into_directory(
    bundles: &[UserPublicBundle],
    dir: &mut PeerTrustDirectory,
    verified_safety: &mut HashSet<UserId>,
    server_scope: &str,
    store: Option<&Arc<TofuTrustStore>>,
    rt_handle: Option<&tokio::runtime::Handle>,
    voice_crypto: Option<&SharedVoiceCrypto>,
) {
    let mut first_use_pins = Vec::new();
    for b in bundles {
        let uid = b.user_id;
        let ed_vk = b.keys.ed25519_vk;
        let decision = dir.ingest_bundle(b.clone());
        match decision {
            TofuDecision::FirstUsePin => {
                first_use_pins.push((uid, user_bundle_fingerprint(&b.keys)));
                if let Some(vc) = voice_crypto {
                    vc.set_peer_ed25519_key(uid, ed_vk);
                }
            }
            TofuDecision::KeyMismatch { .. } => {
                verified_safety.remove(&uid);
                if let Some(vc) = voice_crypto {
                    vc.remove_peer_key(uid);
                }
            }
            TofuDecision::VerifiedMatch => {
                if let Some(vc) = voice_crypto {
                    vc.set_peer_ed25519_key(uid, ed_vk);
                }
            }
        }
    }
    if !first_use_pins.is_empty()
        && let Some(st) = store
    {
        let st_clone = Arc::clone(st);
        let scope_own = server_scope.to_string();
        if let Some(rt) = rt_handle {
            rt.spawn_blocking(move || {
                let _ = st_clone.pin_peers_batch(&scope_own, &first_use_pins);
            });
        } else {
            let _ = st_clone.pin_peers_batch(&scope_own, &first_use_pins);
        }
    }
}

fn flush_persist_epoch_records(sess: &ActiveSession, batch: Vec<EpochPersistRecord>) {
    if batch.is_empty() {
        return;
    }
    if let Some(ref st) = sess.trust_store {
        let st_clone = Arc::clone(st);
        let scope_own = sess.server_scope.clone();
        sess.rt_handle.spawn_blocking(move || {
            let _ = st_clone.save_epoch_records_batch(&scope_own, &batch);
        });
    }
}

pub fn apply_signed_epoch(sess: &mut ActiveSession, signed: &SignedGroupEpoch) {
    apply_signed_epoch_with_mode(sess, signed, false);
}

enum EpochApplyOutcome {
    NoOp,
    Applied {
        cid: ChannelId,
        ep: EpochId,
        propagate_snapshot: bool,
    },
    AlreadyHydrated {
        cid: ChannelId,
        ep: EpochId,
    },
}

fn apply_single_epoch_step(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
    persist_batch: &mut Vec<EpochPersistRecord>,
) -> EpochApplyOutcome {
    let cid = signed.proposal.channel_id;
    let ep = signed.proposal.new_epoch;
    if signed.proposal.expected_prev_epoch.checked_add(1) != Some(ep) {
        return EpochApplyOutcome::NoOp;
    }

    let this_hash = group_proposal_hash(&signed.proposal);
    let mut hash_already_pinned = false;
    if let Some(existing_hash) = sess.epoch_hashes.get(&(cid, ep)) {
        if existing_hash != &this_hash {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Server mengirim epoch berbeda (equivocation) pada channel #{cid} epoch #{ep}!"
            ));
            return EpochApplyOutcome::NoOp;
        }
        if sess.epoch_rosters.contains_key(&(cid, ep)) {
            return EpochApplyOutcome::AlreadyHydrated { cid, ep };
        }
        hash_already_pinned = true;
    }

    // Forward linkage check: if `(cid, ep + 1)` is already known locally, require its `prev_epoch_hash == this_hash`.
    let forward_proven = if let Some(next_ep) = ep.checked_add(1)
        && let Some(expected_this_hash) = sess.epoch_prev_hashes.get(&(cid, next_ep))
    {
        if expected_this_hash != &this_hash {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Server menyuntikkan epoch historis palsu/fork pada channel #{cid} epoch #{ep}!"
            ));
            return EpochApplyOutcome::NoOp;
        }
        true
    } else {
        false
    };

    let (min_known_for_channel, max_known_for_channel) = channel_epoch_bounds(sess, cid);

    if ep == 1 {
        if signed.proposal.prev_epoch_hash != [0u8; 32] {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Genesis epoch channel #{cid} memiliki prev_epoch_hash non-nol!"
            ));
            return EpochApplyOutcome::NoOp;
        }
    } else if let Some(expected_prev_hash) = sess.epoch_hashes.get(&(cid, ep - 1)) {
        if *expected_prev_hash != signed.proposal.prev_epoch_hash {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Server fork/equivocation pada channel #{cid} epoch #{ep} (prev_epoch_hash tidak cocok)!"
            ));
            return EpochApplyOutcome::NoOp;
        }
    } else if forward_proven || hash_already_pinned || (from_snapshot && max_known_for_channel == 0)
    {
    } else {
        // Refuse unlinked gaps (both future skips AND historical leaps): buffer & request bridge epochs.
        if sess.pending_epochs.len() < MAX_PENDING_EPOCHS {
            sess.pending_epochs.insert((cid, ep), signed.clone());
        }
        if !sess.epoch_proposal_inflight.contains_key(&cid) {
            let req_from = if min_known_for_channel > 0 && ep < min_known_for_channel {
                let step = sess
                    .epoch_bridge_step
                    .get(&cid)
                    .copied()
                    .unwrap_or(64)
                    .clamp(1, 64);
                let upper = ((ep + 1)..min_known_for_channel)
                    .rfind(|e| {
                        !sess.epoch_hashes.contains_key(&(cid, *e))
                            && !sess.pending_epochs.contains_key(&(cid, *e))
                    })
                    .unwrap_or(ep);
                upper.saturating_add(1).saturating_sub(step).max(ep)
            } else if max_known_for_channel == 0 {
                1
            } else {
                max_known_for_channel + 1
            };
            send_epoch_sync_request(sess, cid, req_from);
        }
        return EpochApplyOutcome::NoOp;
    }

    let proposer_id = signed.proposal.proposer_id;
    let proposer_keys = if proposer_id == sess.me.id {
        Some(sess.user_identity.public_keys())
    } else {
        sess.peer_trust.get_verified_keys(proposer_id).ok().cloned()
    };

    let Some(pk) = proposer_keys else {
        if sess.pending_epochs.len() < MAX_PENDING_EPOCHS {
            sess.pending_epochs.insert((cid, ep), signed.clone());
        }
        return EpochApplyOutcome::NoOp;
    };

    let verified = match verify_epoch_proposal_signature(&signed.proposal, &pk, true) {
        Ok(v) => v,
        Err(_) => {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Tanda tangan proposal epoch channel #{cid} epoch #{ep} tidak valid!"
            ));
            return EpochApplyOutcome::NoOp;
        }
    };

    let roster: HashSet<UserId> = signed
        .proposal
        .envelopes
        .iter()
        .map(|e| e.recipient_id)
        .collect();

    sess.epoch_hashes.insert((cid, ep), this_hash);
    sess.epoch_prev_hashes
        .insert((cid, ep), signed.proposal.prev_epoch_hash);
    let known_latest = sess
        .known_server_epochs
        .get(&cid)
        .copied()
        .unwrap_or(0)
        .max(
            sess.epoch_rosters
                .keys()
                .filter(|(c, _)| *c == cid)
                .map(|(_, e)| *e)
                .max()
                .unwrap_or(0),
        );
    sess.epoch_rosters.insert((cid, ep), roster.clone());
    sess.pending_epochs.remove(&(cid, ep));
    if ep >= known_latest {
        sess.queued_kick_rotations
            .retain(|&(c, ku)| c != cid || roster.contains(&ku));
        if let Some(pending_kick) = sess.pending_kick_rotations.get(&cid).copied() {
            if !roster.contains(&pending_kick.kicked_uid) {
                sess.pending_kick_rotations.remove(&cid);
            } else if let Some(next) = ep.checked_add(1) {
                sess.keyring.raise_min_live_epoch(cid, next);
                sess.conn.voice_crypto.raise_min_live_epoch(cid, next);
            }
        } else if roster.iter().any(|uid| sess.kicked_users.contains(uid))
            && let Some(next) = ep.checked_add(1)
        {
            sess.keyring.raise_min_live_epoch(cid, next);
            sess.conn.voice_crypto.raise_min_live_epoch(cid, next);
        }
    }

    let prekey_refs: Vec<&HybridSignedPrekeySecret> = sess.prekey_secrets.iter().collect();
    let unwrapped_key = if let Some(own) = sess.proposed_epoch_keys.remove(&(cid, ep, this_hash)) {
        Some(own)
    } else if let Ok(key) = unwrap_verified_epoch_proposal(
        verified,
        sess.me.id,
        &sess.user_identity.fingerprint(),
        &prekey_refs,
        Some(&sess.user_identity),
    ) {
        Some(key)
    } else {
        sess.persisted_epoch_secrets
            .get(&(cid, ep))
            .map(|cached| ChannelEpochKey::from_zeroizing(cid, ep, cached.clone()))
    };

    let mut secret_to_persist = None;
    if let Some(key) = unwrapped_key {
        if let std::collections::hash_map::Entry::Vacant(e) =
            sess.persisted_epoch_secrets.entry((cid, ep))
        {
            let z = key.export_secret_zeroizing();
            e.insert(z.clone());
            secret_to_persist = Some(z);
        }
        sess.keyring.insert_epoch(key.clone());
        sess.conn.voice_crypto.install_epoch_key(key);
    }

    if !hash_already_pinned || secret_to_persist.is_some() {
        persist_batch.push(EpochPersistRecord {
            channel_id: cid,
            epoch_id: ep,
            prev_hash: signed.proposal.prev_epoch_hash,
            this_hash,
            secret: secret_to_persist,
        });
    }

    EpochApplyOutcome::Applied {
        cid,
        ep,
        propagate_snapshot: from_snapshot,
    }
}

/// Applies a signed epoch and iteratively drains adjacent linked epochs on a bounded queue,
/// keeping Windows call stack depth O(1) even across 512+ chained pending epochs.
pub fn apply_signed_epoch_with_mode(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
) {
    let mut persist_batch = Vec::new();
    apply_signed_epoch_into_batch(sess, signed, from_snapshot, &mut persist_batch);
    flush_persist_epoch_records(sess, persist_batch);
}

fn apply_signed_epoch_into_batch(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
    persist_batch: &mut Vec<EpochPersistRecord>,
) {
    let mut worklist = VecDeque::from([(signed.clone(), from_snapshot)]);
    let mut steps = 0usize;
    while let Some((cur, snap)) = worklist.pop_front() {
        if steps >= MAX_PENDING_EPOCHS + 8 {
            break;
        }
        steps += 1;
        match apply_single_epoch_step(sess, &cur, snap, persist_batch) {
            EpochApplyOutcome::NoOp => {}
            EpochApplyOutcome::AlreadyHydrated { cid, ep } => {
                if ep > 1
                    && let Some(prev_ep) = ep.checked_sub(1)
                    && let Some(queued_prev) = sess.pending_epochs.remove(&(cid, prev_ep))
                {
                    worklist.push_back((queued_prev, false));
                }
            }
            EpochApplyOutcome::Applied {
                cid,
                ep,
                propagate_snapshot,
            } => {
                if let Some(next_ep) = ep.checked_add(1)
                    && let Some(queued_next) = sess.pending_epochs.remove(&(cid, next_ep))
                {
                    worklist.push_back((queued_next, propagate_snapshot));
                }
                if ep > 1
                    && let Some(prev_ep) = ep.checked_sub(1)
                    && let Some(queued_prev) = sess.pending_epochs.remove(&(cid, prev_ep))
                {
                    worklist.push_back((queued_prev, false));
                }
            }
        }
    }
}

pub fn channel_epoch_bounds(sess: &ActiveSession, cid: ChannelId) -> (u64, u64) {
    sess.epoch_hashes
        .keys()
        .filter(|(c, _)| *c == cid)
        .map(|(_, e)| *e)
        .fold((0u64, 0u64), |(mn, mx), e| {
            (if mn == 0 { e } else { mn.min(e) }, mx.max(e))
        })
}

pub fn ingest_epoch_batch_smart(
    sess: &mut ActiveSession,
    cid: ChannelId,
    epochs: &[SignedGroupEpoch],
    allow_anchor: bool,
    requested_start: Option<EpochId>,
) {
    if !epochs
        .windows(2)
        .all(|w| w[0].proposal.new_epoch < w[1].proposal.new_epoch)
    {
        sess.equivocation_alerts.push(format!(
            "PERINGATAN KEAMANAN: Urutan nomor epoch pada channel #{cid} tidak valid atau duplikat!"
        ));
        return;
    }

    let (min_before, _) = channel_epoch_bounds(sess, cid);
    let step = sess
        .epoch_bridge_step
        .get(&cid)
        .copied()
        .unwrap_or(64)
        .clamp(1, 64);

    let mut persist_batch = Vec::new();
    if min_before > 0
        && !allow_anchor
        && epochs
            .last()
            .is_some_and(|last| last.proposal.new_epoch < min_before)
    {
        // Detect byte-cap truncation during descending bridge & shrink step cleanly for future pages.
        if let Some(start) = requested_start
            && let Some(last) = epochs.last()
            && (epochs.len() as u64) < step
            && last.proposal.new_epoch >= start
            && last.proposal.new_epoch + 1 < min_before
            && let Some(fitted_raw) = last
                .proposal
                .new_epoch
                .checked_sub(start)
                .and_then(|d| d.checked_add(1))
        {
            let fitted = fitted_raw.clamp(1, 64);
            sess.epoch_bridge_step.insert(cid, fitted);
        }
        // Apply highest -> lowest so `min_before - 1` links immediately via forward hash check with O(1) buffering.
        for ep in epochs.iter().rev() {
            apply_signed_epoch_into_batch(sess, ep, false, &mut persist_batch);
        }
    } else {
        for (idx, ep) in epochs.iter().enumerate() {
            apply_signed_epoch_into_batch(sess, ep, allow_anchor && idx == 0, &mut persist_batch);
        }
    }
    flush_persist_epoch_records(sess, persist_batch);
}

pub fn drain_pending_epochs(sess: &mut ActiveSession) {
    let mut keys: Vec<(ChannelId, u64)> = sess.pending_epochs.keys().copied().collect();
    keys.sort_unstable();
    let mut persist_batch = Vec::new();
    for k in keys {
        if let Some(ep) = sess.pending_epochs.remove(&k) {
            let allow_anchor = sess.epoch_hashes.keys().all(|(c, _)| *c != k.0);
            apply_signed_epoch_into_batch(sess, &ep, allow_anchor, &mut persist_batch);
        }
    }
    flush_persist_epoch_records(sess, persist_batch);
}

fn compute_next_bridge_request(sess: &ActiveSession, cid: ChannelId) -> Option<EpochId> {
    if sess.epoch_proposal_inflight.contains_key(&cid) {
        return None;
    }
    let (min_known, max_known) = channel_epoch_bounds(sess, cid);

    let highest_forward = sess
        .pending_epochs
        .keys()
        .filter(|(c, _)| *c == cid)
        .map(|(_, e)| *e)
        .max()
        .filter(|&hi| hi > max_known);
    if let Some(hi) = highest_forward
        && let Some(gap) = ((max_known + 1)..hi).find(|e| {
            !sess.epoch_hashes.contains_key(&(cid, *e))
                && !sess.pending_epochs.contains_key(&(cid, *e))
        })
    {
        return Some(gap);
    }

    if min_known > 1 {
        let pending_low = sess
            .pending_epochs
            .keys()
            .filter(|(c, e)| *c == cid && *e < min_known)
            .map(|(_, e)| *e)
            .min();
        let history_low = sess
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
                !sess.epoch_hashes.contains_key(&(cid, *e))
                    && !sess.pending_epochs.contains_key(&(cid, *e))
            })
        {
            let step = sess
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
    sess.pending_history_raw
        .get(&cid)
        .into_iter()
        .flat_map(|v| v.iter())
        .filter_map(|m| match &m.payload {
            MessageBody::E2ee(env)
                if !sess.epoch_rosters.contains_key(&(cid, env.epoch))
                    && !sess.pending_epochs.contains_key(&(cid, env.epoch)) =>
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
    let last_req_ep = sess.last_epoch_sync_req.get(&cid).map(|&(ep, _)| ep);
    let Some(next_ep) = compute_next_bridge_request(sess, cid) else {
        sess.stalled_epoch_bridges.remove(&cid);
        return;
    };
    if !received_non_empty {
        sess.stalled_epoch_bridges
            .insert(cid, (last_req_ep.unwrap_or(next_ep), MAX_BRIDGE_STALLS));
        return;
    }
    if last_req_ep == Some(next_ep) {
        let count = sess
            .stalled_epoch_bridges
            .get(&cid)
            .filter(|&&(ep, _)| ep == next_ep)
            .map(|&(_, c)| c.saturating_add(1))
            .unwrap_or(1);
        sess.stalled_epoch_bridges.insert(cid, (next_ep, count));
        if count >= MAX_BRIDGE_STALLS {
            return;
        }
    } else {
        sess.stalled_epoch_bridges.remove(&cid);
    }
    send_epoch_sync_request(sess, cid, next_ep);
}

pub fn authorized_verified_recipients(
    sess: &ActiveSession,
    ch: &ChannelInfo,
    exclude_uid: Option<UserId>,
) -> Result<Vec<(UserId, PublicIdentityKeys, SignedPrekeyBundle)>, String> {
    let mut list = Vec::new();
    let my_id = sess.me.id;
    if exclude_uid != Some(my_id) && ch.allows_user(my_id) {
        let my_spk = sess.active_prekey.clone().ok_or_else(|| {
            "Signed prekey lokal belum siap untuk membungkus kunci epoch baru.".to_string()
        })?;
        list.push((my_id, sess.user_identity.public_keys(), my_spk));
    }
    for u in &sess.users {
        if u.id == my_id
            || exclude_uid == Some(u.id)
            || sess.kicked_users.contains(&u.id)
            || !ch.allows_user(u.id)
        {
            continue;
        }
        if let (Ok(keys), Ok(spk)) = (
            sess.peer_trust.get_verified_keys(u.id),
            sess.peer_trust.get_verified_prekey(u.id),
        ) {
            list.push((u.id, keys.clone(), spk.clone()));
        }
    }
    if list.len() > MAX_MEMBERS_PER_EPOCH {
        return Err(format!(
            "Jumlah anggota terverifikasi ({}) melebihi batas MAX_MEMBERS_PER_EPOCH ({MAX_MEMBERS_PER_EPOCH}).",
            list.len()
        ));
    }
    Ok(list)
}

fn spawn_epoch_proposal_worker(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    prev: EpochId,
    prev_hash: [u8; 32],
    next: EpochId,
    recipients: Vec<(UserId, PublicIdentityKeys, SignedPrekeyBundle)>,
) -> bool {
    if recipients.is_empty() {
        return false;
    }
    if recipients.len() > MAX_MEMBERS_PER_EPOCH {
        let _ = sess.bg_tx.send(BgOpResult::EpochProposalFailed {
            channel_id,
            reason: format!(
                "Rotasi epoch channel #{channel_id} ditolak: melebihi {MAX_MEMBERS_PER_EPOCH} penerima."
            ),
        });
        sess.notify_wakeup();
        return false;
    }
    sess.queued_kick_rotations.retain(|&(c, _)| c != channel_id);
    sess.pending_epoch_rechecks.remove(&channel_id);
    sess.epoch_proposal_inflight
        .insert(channel_id, Instant::now());
    let identity = sess.user_identity.clone();
    let my_id = sess.me.id;
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    sess.rt_handle.spawn_blocking(move || {
        match create_epoch_proposal(
            &identity,
            my_id,
            channel_id,
            prev,
            prev_hash,
            next,
            &recipients,
        ) {
            Ok((epoch_key, proposal)) => {
                let _ = tx.send(BgOpResult::EpochProposalReady {
                    channel_id,
                    proposal: Box::new(proposal),
                    epoch_key,
                });
            }
            Err(reason) => {
                let _ = tx.send(BgOpResult::EpochProposalFailed { channel_id, reason });
            }
        }
        crate::notify_wakeup_slot(&wakeup);
    });
    true
}

/// Ensures `channel_id` has an active hash-chained `ChannelEpochKey` including all verified channel peers.
pub fn ensure_channel_epoch(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    force_rotate: bool,
) -> bool {
    let Some(ch) = sess.channels.iter().find(|c| c.id == channel_id).cloned() else {
        return false;
    };
    let cur_ep = sess.keyring.active_epoch(channel_id);
    let server_latest_ep = sess
        .epoch_rosters
        .keys()
        .filter(|(c, _)| *c == channel_id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);

    let pending_kick = sess.pending_kick_rotations.contains_key(&channel_id);
    let queued_kick = sess
        .queued_kick_rotations
        .iter()
        .any(|&(c, _)| c == channel_id);
    let exhausted = cur_ep > 0 && sess.keyring.is_text_ratchet_exhausted(channel_id, cur_ep);
    let epoch_live_allowed = cur_ep > 0
        && sess.keyring.is_epoch_allowed_live(channel_id, cur_ep)
        && !pending_kick
        && !queued_kick
        && !exhausted;

    let recipients = match authorized_verified_recipients(sess, &ch, None) {
        Ok(r) => r,
        Err(reason) => {
            if !sess.epoch_proposal_inflight.contains_key(&channel_id) {
                let _ = sess
                    .bg_tx
                    .send(BgOpResult::EpochProposalFailed { channel_id, reason });
                sess.notify_wakeup();
            }
            return false;
        }
    };
    let need_rotate = if force_rotate || cur_ep == 0 || !epoch_live_allowed {
        true
    } else if let Some(roster) = sess.epoch_rosters.get(&(channel_id, cur_ep)) {
        roster.iter().any(|uid| sess.kicked_users.contains(uid))
            || recipients.iter().any(|(uid, _, _)| !roster.contains(uid))
    } else {
        true
    };

    let have_active_key = epoch_live_allowed
        && cur_ep >= server_latest_ep
        && sess.keyring.get_key(channel_id, cur_ep).is_some();

    if !need_rotate && have_active_key {
        return true;
    }

    if sess.epoch_proposal_inflight.contains_key(&channel_id) {
        let entry = sess
            .pending_epoch_rechecks
            .entry(channel_id)
            .or_insert(false);
        *entry |= force_rotate;
        return false;
    }
    if pending_kick {
        return false;
    }

    let prev = server_latest_ep.max(cur_ep);
    if prev == 0
        && let Some(&known_ep) = sess.known_server_epochs.get(&channel_id)
        && known_ep > 0
    {
        send_epoch_sync_request(sess, channel_id, known_ep);
        return false;
    }
    let prev_hash = if prev == 0 {
        [0u8; 32]
    } else if let Some(h) = sess.epoch_hashes.get(&(channel_id, prev)) {
        *h
    } else {
        let req_ep = sess
            .known_server_epochs
            .get(&channel_id)
            .copied()
            .unwrap_or(1)
            .max(1);
        send_epoch_sync_request(sess, channel_id, req_ep);
        return false;
    };

    let Some(next) = prev.checked_add(1) else {
        return false;
    };
    let _ = spawn_epoch_proposal_worker(sess, channel_id, prev, prev_hash, next, recipients);
    false
}

fn role_priority(role: Role) -> u8 {
    match role {
        Role::KetuaTongkrongan => 0,
        Role::Hansip => 1,
        Role::Warga => 2,
    }
}

fn ranked_rotator_candidates(sess: &ActiveSession, kicked_uid: UserId) -> Vec<UserId> {
    let mut candidates: Vec<(u8, UserId)> = sess
        .users
        .iter()
        .filter(|u| {
            u.online
                && u.id != kicked_uid
                && !sess.kicked_users.contains(&u.id)
                && (u.id == sess.me.id || sess.peer_trust.get_verified_keys(u.id).is_ok())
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
        .epoch_rosters
        .get(&(ch.id, latest))
        .is_some_and(|r| !r.contains(&kicked_uid))
    {
        return false;
    }
    let Some(next) = latest.checked_add(1) else {
        return false;
    };
    let Some(prev_hash) = sess.epoch_hashes.get(&(ch.id, latest)).copied() else {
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
            .epoch_rosters
            .keys()
            .filter(|(cid, _)| *cid == ch.id)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        if latest == 0 {
            let server_ep = sess.known_server_epochs.get(&ch.id).copied().unwrap_or(0);
            if server_ep > 0 {
                if !sess.queued_epoch_syncs.iter().any(|&(c, _)| c == ch.id) {
                    sess.queued_epoch_syncs.push_front((ch.id, server_ep));
                }
                let delay = Duration::from_millis(fallback_idx.saturating_mul(350));
                fallback_idx += 1;
                sess.pending_kick_rotations.insert(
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
            .epoch_rosters
            .get(&(ch.id, latest))
            .is_some_and(|r| r.contains(&kicked_uid));
        if !includes_kicked {
            continue;
        }
        let Some(next) = latest.checked_add(1) else {
            continue;
        };
        sess.keyring.raise_min_live_epoch(ch.id, next);
        sess.conn.voice_crypto.raise_min_live_epoch(ch.id, next);

        let delay = Duration::from_millis(fallback_idx.saturating_mul(350));
        fallback_idx += 1;
        if elected_rotator_id == sess.me.id {
            if sent_now < 2 && !sess.epoch_proposal_inflight.contains_key(&ch.id) {
                sent_now += 1;
                let _ = send_kick_rotation_proposal(sess, &ch, kicked_uid);
            } else if !sess.queued_kick_rotations.iter().any(|&(c, _)| c == ch.id) {
                sess.queued_kick_rotations.push_back((ch.id, kicked_uid));
            }
        } else {
            sess.pending_kick_rotations.insert(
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
    if !sess.queued_kick_rotations.is_empty()
        || !sess.queued_epoch_syncs.is_empty()
        || !sess.pending_kick_rotations.is_empty()
    {
        sess.schedule_paced_wakeup(EPOCH_SYNC_PACING);
    }
}

pub fn check_kick_rotation_after_sync(sess: &mut ActiveSession, channel_id: ChannelId) {
    let Some(pending) = sess.pending_kick_rotations.get(&channel_id).copied() else {
        return;
    };
    if pending.primary_uid != sess.me.id || sess.epoch_proposal_inflight.contains_key(&channel_id) {
        return;
    }
    let latest = sess
        .epoch_rosters
        .keys()
        .filter(|(c, _)| *c == channel_id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);
    let known_ep = sess
        .known_server_epochs
        .get(&channel_id)
        .copied()
        .unwrap_or(0);
    if latest == 0 || latest < known_ep {
        return;
    }
    let still_needed = sess
        .epoch_rosters
        .get(&(channel_id, latest))
        .is_some_and(|r| r.contains(&pending.kicked_uid));
    sess.pending_kick_rotations.remove(&channel_id);
    if still_needed
        && !sess
            .queued_kick_rotations
            .iter()
            .any(|&(c, _)| c == channel_id)
    {
        sess.queued_kick_rotations
            .push_back((channel_id, pending.kicked_uid));
        sess.schedule_paced_wakeup(KICK_ROTATION_PACING);
    }
}

pub fn process_pending_kick_rotations(sess: &mut ActiveSession) {
    let now = Instant::now();
    let expired: Vec<(ChannelId, PendingKickRotation)> = sess
        .pending_kick_rotations
        .iter()
        .filter(|(cid, p)| {
            now >= p.primary_deadline && !sess.epoch_proposal_inflight.contains_key(cid)
        })
        .map(|(&cid, &p)| (cid, p))
        .collect();

    for (cid, pending) in expired {
        let latest = sess
            .epoch_rosters
            .keys()
            .filter(|(c, _)| *c == cid)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        let server_ep = sess.known_server_epochs.get(&cid).copied().unwrap_or(0);
        if latest == 0 || latest < server_ep {
            if server_ep > 0 {
                if !sess.queued_epoch_syncs.iter().any(|&(c, _)| c == cid) {
                    sess.queued_epoch_syncs.push_front((cid, server_ep));
                }
            } else {
                sess.pending_kick_rotations.remove(&cid);
            }
            continue;
        }
        let still_needed = sess
            .epoch_rosters
            .get(&(cid, latest))
            .is_some_and(|r| r.contains(&pending.kicked_uid));
        if !still_needed {
            sess.pending_kick_rotations.remove(&cid);
            continue;
        }
        let mut candidates = ranked_rotator_candidates(sess, pending.kicked_uid);
        candidates.retain(|&uid| uid != pending.primary_uid);
        let fallback_turn = candidates.first().copied() == Some(sess.me.id);
        if fallback_turn || now >= pending.hard_deadline {
            sess.pending_kick_rotations.remove(&cid);
            if !sess.queued_kick_rotations.iter().any(|&(c, _)| c == cid) {
                sess.queued_kick_rotations
                    .push_back((cid, pending.kicked_uid));
            }
        }
    }
}

/// Drains paced epoch syncs (`5 req/s`), paced post-kick rotations (`2.8 req/s`),
/// and stalled historical bridges whose 1s dedup expired without exhausting server `TokenBucket`.
pub fn drive_paced_e2ee_queues(sess: &mut ActiveSession) {
    if !sess.queued_epoch_syncs.is_empty()
        && sess.last_paced_sync_at.elapsed() >= EPOCH_SYNC_PACING
        && let Some((cid, from_ep)) = sess.queued_epoch_syncs.pop_front()
    {
        sess.last_paced_sync_at = Instant::now();
        if !sess.epoch_rosters.contains_key(&(cid, from_ep)) {
            send_epoch_sync_request(sess, cid, from_ep);
        }
    }

    if !sess.queued_kick_rotations.is_empty()
        && sess.last_paced_rotation_at.elapsed() >= KICK_ROTATION_PACING
        && let Some((cid, kicked_uid)) = sess.queued_kick_rotations.pop_front()
    {
        sess.last_paced_rotation_at = Instant::now();
        if !sess.epoch_proposal_inflight.contains_key(&cid)
            && let Some(ch) = sess.channels.iter().find(|c| c.id == cid).cloned()
            && !send_kick_rotation_proposal(sess, &ch, kicked_uid)
        {
            let active_ep = sess.keyring.active_epoch(cid);
            if active_ep > 0 && sess.keyring.is_epoch_allowed_live(cid, active_ep) {
                crate::core::chat_ctrl::flush_pending_messages(sess, cid);
            }
        }
    }

    // Re-queue cooled-down unresolved bridges through `queued_epoch_syncs` without retrying stalled ranges.
    let bridge_cids: HashSet<ChannelId> = sess
        .pending_epochs
        .keys()
        .map(|(cid, _)| *cid)
        .chain(sess.pending_history_raw.keys().copied())
        .collect();
    for cid in bridge_cids {
        if !sess.last_epoch_sync_req.contains_key(&cid)
            && let Some(next_ep) = compute_next_bridge_request(sess, cid)
        {
            let stall_count = sess
                .stalled_epoch_bridges
                .get(&cid)
                .filter(|&&(ep, _)| ep == next_ep)
                .map(|&(_, c)| c)
                .unwrap_or(0);
            if stall_count < MAX_BRIDGE_STALLS
                && !sess.queued_epoch_syncs.iter().any(|&(c, _)| c == cid)
            {
                sess.stalled_epoch_bridges
                    .insert(cid, (next_ep, stall_count.saturating_add(1)));
                sess.queued_epoch_syncs.push_back((cid, next_ep));
            }
        }
    }

    if !sess.queued_epoch_syncs.is_empty()
        || !sess.queued_kick_rotations.is_empty()
        || !sess.pending_kick_rotations.is_empty()
    {
        sess.schedule_paced_wakeup(EPOCH_SYNC_PACING);
    }
}

pub fn accept_peer_tofu_conflict(sess: &mut ActiveSession, data_root: &Path, user_id: UserId) {
    sess.verified_safety_peers.remove(&user_id);
    sess.stalled_epoch_bridges.clear();
    if let Some(new_fp) = sess.peer_trust.accept_conflict(user_id) {
        if let Ok(pk) = sess.peer_trust.get_verified_keys(user_id) {
            sess.conn
                .voice_crypto
                .set_peer_ed25519_key(user_id, pk.ed25519_vk);
        }
        if let Some(ref st) = sess.trust_store {
            let _ = st.pin_peer(&sess.server_scope, user_id, &new_fp);
        } else if let Ok(st) = TofuTrustStore::open(&data_root.join("client")) {
            let _ = st.pin_peer(&sess.server_scope, user_id, &new_fp);
        }
    }
}

/// Computes symmetric out-of-band Safety Number `(formatted_digits, is_verified)` for `peer_id`.
pub fn peer_safety_number(sess: &ActiveSession, peer_id: UserId) -> Option<(String, bool)> {
    let peer_keys = sess.peer_trust.get_verified_keys(peer_id).ok()?;
    let my_fp = user_bundle_fingerprint(&sess.user_identity.public_keys());
    let peer_fp = user_bundle_fingerprint(peer_keys);
    let digits = compute_safety_number(&my_fp, &peer_fp);
    let verified = sess.verified_safety_peers.contains(&peer_id);
    Some((digits, verified))
}

pub fn verify_peer_safety_number(
    sess: &mut ActiveSession,
    data_root: &Path,
    peer_id: UserId,
) -> Result<(), String> {
    let peer_keys = sess
        .peer_trust
        .get_verified_keys(peer_id)
        .map_err(|e| format!("Kunci peer belum disetujui: {e}"))?;
    let fp = user_bundle_fingerprint(peer_keys);
    if let Some(ref st) = sess.trust_store {
        st.mark_safety_verified(&sess.server_scope, peer_id, &fp)?;
    } else {
        let store = TofuTrustStore::open(&data_root.join("client"))?;
        store.mark_safety_verified(&sess.server_scope, peer_id, &fp)?;
    }
    sess.verified_safety_peers.insert(peer_id);
    Ok(())
}

/// Rotates this device's signed prekey immediately off-thread and publishes the new bundle upon completion.
pub fn rotate_my_signed_prekey_now(sess: &mut ActiveSession) {
    let Some(ref st) = sess.trust_store else {
        let _ = sess.bg_tx.send(BgOpResult::Error(
            "Penyimpanan DPAPI lokal diperlukan untuk merotasi signed prekey.".into(),
        ));
        sess.notify_wakeup();
        return;
    };
    let store = Arc::clone(st);
    let addr = sess.server_addr.clone();
    let fp = sess.conn.server_fingerprint;
    let uname = sess.me.username.clone();
    let id = sess.user_identity.clone();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    let now_ms = crate::unix_now_ms();
    sess.rt_handle.spawn_blocking(move || {
        match store.ensure_or_rotate_prekeys(&addr, Some(&fp), &uname, &id, now_ms, true) {
            Ok(state) => {
                let _ = tx.send(BgOpResult::PrekeyRotated {
                    secrets: state.secrets,
                    active_bundle: state.active_bundle,
                    grace_count: state.grace_count,
                });
            }
            Err(e) => {
                let _ = tx.send(BgOpResult::Error(e));
            }
        }
        crate::notify_wakeup_slot(&wakeup);
    });
}

/// Clears DPAPI-cached epoch secrets on disk and historical epoch keys in memory while preserving active live keys.
pub fn purge_local_epoch_cache_now(sess: &mut ActiveSession) {
    sess.persisted_epoch_secrets.clear();
    sess.proposed_epoch_keys.clear();
    sess.keyring.purge_non_active_epochs();
    sess.conn.voice_crypto.purge_cached_keys_except_active();
    let Some(ref st) = sess.trust_store else {
        let _ = sess.bg_tx.send(BgOpResult::EpochCachePurged { removed: 0 });
        sess.notify_wakeup();
        return;
    };
    let store = Arc::clone(st);
    let scope = sess.server_scope.clone();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    sess.rt_handle.spawn_blocking(move || {
        match store.purge_epoch_secrets(&scope) {
            Ok(removed) => {
                let _ = tx.send(BgOpResult::EpochCachePurged { removed });
            }
            Err(e) => {
                let _ = tx.send(BgOpResult::Error(e));
            }
        }
        crate::notify_wakeup_slot(&wakeup);
    });
}
