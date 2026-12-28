use super::MAX_PENDING_EPOCHS;
use super::bridging::{channel_epoch_bounds, send_epoch_sync_request};
use crate::core::state::{ActiveSession, BgOpResult};
use crate::store::EpochPersistRecord;
use cescord_crypto::group_keys::{
    ChannelEpochKey, create_epoch_proposal, group_proposal_hash,
    unwrap_verified_epoch_proposal_with_prekey_id, verify_epoch_proposal_signature,
};
use cescord_crypto::identity::HybridSignedPrekeySecret;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EpochId, MAX_MEMBERS_PER_EPOCH, PublicIdentityKeys,
    SignedGroupEpoch, SignedPrekeyBundle, UserId,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

pub type TransientEpochKeys = HashMap<(ChannelId, EpochId), ChannelEpochKey>;

const MAX_EPOCH_META_CACHE: usize = 512;

fn flush_persist_epoch_records(sess: &mut ActiveSession, batch: Vec<EpochPersistRecord>) {
    if batch.is_empty() {
        return;
    }
    if let Some(ref st) = sess.trust_store {
        let st_clone = Arc::clone(st);
        let scope_own = sess.server_scope.clone();
        let next_gen = sess.e2ee.persist_gen.saturating_add(1);
        sess.e2ee.persist_gen = next_gen;
        let done_tx = sess.e2ee.persist_done_tx.clone();
        let persist_lock = Arc::clone(&sess.e2ee.persist_lock);
        let bg_tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn_blocking(move || {
            let _guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = st_clone.save_epoch_records_batch(&scope_own, &batch) {
                let _ = bg_tx.send_worker_blocking(BgOpResult::Error(e));
                crate::notify_wakeup_slot(&wakeup);
            }
            let _ = done_tx.send(next_gen);
        });
    }
}

fn track_epoch_meta_entry(
    e2ee: &mut crate::core::state::E2eeSessionState,
    cid: ChannelId,
    ep: EpochId,
) {
    let key = (cid, ep);
    if !e2ee.epoch_meta_order.contains(&key) {
        e2ee.epoch_meta_order.push_back(key);
    }
    if e2ee.epoch_meta_order.len() > MAX_EPOCH_META_CACHE {
        let mut remaining = e2ee.epoch_meta_order.len();
        while e2ee.epoch_meta_order.len() > MAX_EPOCH_META_CACHE && remaining > 0 {
            remaining -= 1;
            let Some((old_c, old_e)) = e2ee.epoch_meta_order.pop_front() else {
                break;
            };
            let active_e = e2ee.keyring.active_epoch(old_c);
            let latest_known = e2ee.known_server_epochs.get(&old_c).copied().unwrap_or(0);
            if old_e == active_e || old_e >= latest_known {
                // Re-queue protected entries so they can still be evicted once the channel rotates.
                e2ee.epoch_meta_order.push_back((old_c, old_e));
                continue;
            }
            // Only evict bulky `epoch_rosters`; keep `epoch_hashes`/`epoch_prev_hashes` pinned in RAM
            // (64 B per epoch) so anti-equivocation verification never loses historical anchors.
            e2ee.epoch_rosters.remove(&(old_c, old_e));
        }
    }
}

pub fn apply_signed_epoch(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    is_live_confirm: bool,
) -> TransientEpochKeys {
    apply_signed_epoch_with_mode(sess, signed, false, is_live_confirm)
}

enum EpochApplyOutcome {
    NoOp,
    Applied {
        cid: ChannelId,
        ep: EpochId,
        propagate_snapshot: bool,
        propagate_live_confirm: bool,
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
    is_live_confirm: bool,
    persist_batch: &mut Vec<EpochPersistRecord>,
    transient_keys: &mut TransientEpochKeys,
) -> EpochApplyOutcome {
    let cid = signed.proposal.channel_id;
    let ep = signed.proposal.new_epoch;
    if !sess.channels.iter().any(|c| c.id == cid) {
        return EpochApplyOutcome::NoOp;
    }
    if signed.proposal.expected_prev_epoch.checked_add(1) != Some(ep) {
        return EpochApplyOutcome::NoOp;
    }

    let this_hash = group_proposal_hash(&signed.proposal);
    let mut hash_already_pinned = false;
    if let Some(existing_hash) = sess.e2ee.epoch_hashes.get(&(cid, ep)) {
        if existing_hash != &this_hash {
            sess.moderation.record_alert(format!(
                "SECURITY WARNING: Server sent a conflicting epoch (equivocation) for channel #{cid} epoch #{ep}."
            ));
            return EpochApplyOutcome::NoOp;
        }
        if sess.e2ee.epoch_rosters.contains_key(&(cid, ep)) {
            return EpochApplyOutcome::AlreadyHydrated { cid, ep };
        }
        hash_already_pinned = true;
    }

    // Forward linkage check: if `(cid, ep + 1)` is already known locally, require its `prev_epoch_hash == this_hash`.
    let forward_proven = if let Some(next_ep) = ep.checked_add(1)
        && let Some(expected_this_hash) = sess.e2ee.epoch_prev_hashes.get(&(cid, next_ep))
    {
        if expected_this_hash != &this_hash {
            sess.moderation.record_alert(format!(
                "SECURITY WARNING: Server injected a forged historical epoch fork for channel #{cid} epoch #{ep}."
            ));
            return EpochApplyOutcome::NoOp;
        }
        true
    } else {
        false
    };

    let (min_known_for_channel, max_known_for_channel) = channel_epoch_bounds(sess, cid);

    let proposer_id = signed.proposal.proposer_id;
    let proposer_keys = if proposer_id == sess.me.id {
        Some(sess.user_identity.public_keys())
    } else {
        sess.e2ee
            .peer_trust
            .get_verified_keys(proposer_id)
            .ok()
            .cloned()
    };

    let verified_opt = if let Some(ref pk) = proposer_keys {
        match verify_epoch_proposal_signature(&signed.proposal, pk) {
            Ok(v) => Some(v),
            Err(_) => {
                sess.moderation.record_alert(format!(
                    "SECURITY WARNING: Invalid epoch proposal signature for channel #{cid} epoch #{ep}."
                ));
                return EpochApplyOutcome::NoOp;
            }
        }
    } else {
        None
    };

    if ep == 1 {
        if signed.proposal.prev_epoch_hash != [0u8; 32] {
            sess.moderation.record_alert(format!(
                "SECURITY WARNING: Genesis epoch for channel #{cid} has a non-zero prev_epoch_hash."
            ));
            return EpochApplyOutcome::NoOp;
        }
    } else if let Some(expected_prev_hash) = sess.e2ee.epoch_hashes.get(&(cid, ep - 1)) {
        if *expected_prev_hash != signed.proposal.prev_epoch_hash {
            sess.moderation.record_alert(format!(
                "SECURITY WARNING: Server fork/equivocation on channel #{cid} epoch #{ep} (prev_epoch_hash mismatch)."
            ));
            return EpochApplyOutcome::NoOp;
        }
    } else if forward_proven || hash_already_pinned || (from_snapshot && max_known_for_channel == 0)
    {
    } else {
        // Refuse unlinked gaps (both future skips AND historical leaps): buffer & request bridge epochs.
        if sess.e2ee.pending_epochs.len() < MAX_PENDING_EPOCHS {
            sess.e2ee.pending_epochs.insert((cid, ep), signed.clone());
        }
        if !sess.e2ee.epoch_proposal_inflight.contains_key(&cid) {
            let req_from = if min_known_for_channel > 0 && ep < min_known_for_channel {
                let step = sess
                    .e2ee
                    .epoch_bridge_step
                    .get(&cid)
                    .copied()
                    .unwrap_or(64)
                    .clamp(1, 64);
                let upper = ((ep + 1)..min_known_for_channel)
                    .rfind(|e| {
                        !sess.e2ee.epoch_hashes.contains_key(&(cid, *e))
                            && !sess.e2ee.pending_epochs.contains_key(&(cid, *e))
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

    let Some(verified) = verified_opt else {
        if sess.e2ee.pending_epochs.len() < MAX_PENDING_EPOCHS {
            sess.e2ee.pending_epochs.insert((cid, ep), signed.clone());
        }
        return EpochApplyOutcome::NoOp;
    };

    let roster_vec: Vec<UserId> = signed
        .proposal
        .envelopes
        .iter()
        .map(|e| e.recipient_id)
        .collect();
    let roster: HashSet<UserId> = roster_vec.iter().copied().collect();

    sess.e2ee.epoch_hashes.insert((cid, ep), this_hash);
    sess.e2ee
        .epoch_prev_hashes
        .insert((cid, ep), signed.proposal.prev_epoch_hash);
    let known_latest = sess
        .e2ee
        .known_server_epochs
        .get(&cid)
        .copied()
        .unwrap_or(0)
        .max(
            sess.e2ee
                .epoch_rosters
                .keys()
                .filter(|(c, _)| *c == cid)
                .map(|(_, e)| *e)
                .max()
                .unwrap_or(0),
        );
    sess.e2ee.epoch_rosters.insert((cid, ep), roster.clone());
    track_epoch_meta_entry(&mut sess.e2ee, cid, ep);
    sess.e2ee.pending_epochs.remove(&(cid, ep));
    if ep >= known_latest {
        sess.e2ee
            .queued_kick_rotations
            .retain(|&(c, ku)| c != cid || roster.contains(&ku));
        if let Some(pending_kick) = sess.e2ee.pending_kick_rotations.get(&cid).copied() {
            if !roster.contains(&pending_kick.kicked_uid) {
                sess.e2ee.pending_kick_rotations.remove(&cid);
            } else if let Some(next) = ep.checked_add(1) {
                sess.e2ee.keyring.raise_min_live_epoch(cid, next);
                sess.conn.voice_crypto.raise_min_live_epoch(cid, next);
            }
        } else if roster
            .iter()
            .any(|uid| sess.moderation.kicked_users.contains(uid))
            && let Some(next) = ep.checked_add(1)
        {
            sess.e2ee.keyring.raise_min_live_epoch(cid, next);
            sess.conn.voice_crypto.raise_min_live_epoch(cid, next);
        }
    }

    let own_key = sess.e2ee.proposed_epoch_keys.remove(&(cid, ep, this_hash));
    let is_own_proposal = own_key.is_some();
    let prekey_refs: Vec<&HybridSignedPrekeySecret> = sess.e2ee.prekey_secrets.iter().collect();
    let (unwrapped_key, unwrapped_via_imported_prekey) = if let Some(k) = own_key {
        (Some(k), false)
    } else {
        match unwrap_verified_epoch_proposal_with_prekey_id(
            verified,
            sess.me.id,
            &sess.user_identity.fingerprint(),
            &prekey_refs,
        ) {
            Ok((k, pk_id)) => (Some(k), sess.e2ee.imported_prekey_ids.contains(&pk_id)),
            Err(_) => (None, false),
        }
    };

    let is_voice_channel = sess
        .channels
        .iter()
        .any(|c| c.id == cid && c.kind == ChannelKind::Voice);
    let mut secret_to_persist = None;
    if let Some(key) = unwrapped_key {
        if !sess.e2ee.strict_ephemeral_fs {
            secret_to_persist = Some(key.export_secret_zeroizing());
            transient_keys.insert((cid, ep), key.clone());
        }
        // Double-lock against ChaCha20-Poly1305 nonce reuse: never initialize a live SenderChainState
        // for cold-hydrated, pre-boot, already-pinned, backup-imported-prekey, or previously-sent epochs.
        let boot_ep = sess
            .e2ee
            .session_boot_epochs
            .get(&cid)
            .copied()
            .unwrap_or(0);
        let my_live_uid = if is_own_proposal
            || (is_live_confirm
                && !hash_already_pinned
                && !unwrapped_via_imported_prekey
                && ep > boot_ep
                && !sess.e2ee.own_sent_epochs_seen.contains(&(cid, ep)))
        {
            Some(sess.me.id)
        } else {
            None
        };
        if let Some(voice_key) = sess
            .e2ee
            .keyring
            .install_epoch(key, &roster_vec, my_live_uid)
            && is_voice_channel
        {
            sess.conn.voice_crypto.install_voice_key(voice_key);
        }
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
        propagate_live_confirm: is_live_confirm,
    }
}

/// Applies a signed epoch and iteratively drains adjacent linked epochs on a bounded queue,
/// keeping Windows call stack depth O(1) even across 512+ chained pending epochs.
pub fn apply_signed_epoch_with_mode(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
    is_live_confirm: bool,
) -> TransientEpochKeys {
    let mut persist_batch = Vec::new();
    let mut transient_keys = TransientEpochKeys::new();
    apply_signed_epoch_into_batch(
        sess,
        signed,
        from_snapshot,
        is_live_confirm,
        &mut persist_batch,
        &mut transient_keys,
    );
    flush_persist_epoch_records(sess, persist_batch);
    transient_keys
}

fn apply_signed_epoch_into_batch(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
    is_live_confirm: bool,
    persist_batch: &mut Vec<EpochPersistRecord>,
    transient_keys: &mut TransientEpochKeys,
) {
    let mut worklist = VecDeque::from([(signed.clone(), from_snapshot, is_live_confirm)]);
    let mut steps = 0usize;
    while let Some((cur, snap, live_cf)) = worklist.pop_front() {
        if steps >= MAX_PENDING_EPOCHS + 8 {
            break;
        }
        steps += 1;
        match apply_single_epoch_step(sess, &cur, snap, live_cf, persist_batch, transient_keys) {
            EpochApplyOutcome::NoOp => {}
            EpochApplyOutcome::AlreadyHydrated { cid, ep } => {
                if ep > 1
                    && let Some(prev_ep) = ep.checked_sub(1)
                    && let Some(queued_prev) = sess.e2ee.pending_epochs.remove(&(cid, prev_ep))
                {
                    worklist.push_back((queued_prev, false, false));
                }
            }
            EpochApplyOutcome::Applied {
                cid,
                ep,
                propagate_snapshot,
                propagate_live_confirm,
            } => {
                if let Some(next_ep) = ep.checked_add(1)
                    && let Some(queued_next) = sess.e2ee.pending_epochs.remove(&(cid, next_ep))
                {
                    worklist.push_back((queued_next, propagate_snapshot, propagate_live_confirm));
                }
                if ep > 1
                    && let Some(prev_ep) = ep.checked_sub(1)
                    && let Some(queued_prev) = sess.e2ee.pending_epochs.remove(&(cid, prev_ep))
                {
                    worklist.push_back((queued_prev, false, false));
                }
            }
        }
    }
}

pub fn ingest_epoch_batch_smart(
    sess: &mut ActiveSession,
    cid: ChannelId,
    epochs: &[SignedGroupEpoch],
    allow_anchor: bool,
    requested_start: Option<EpochId>,
) -> TransientEpochKeys {
    if !epochs
        .windows(2)
        .all(|w| w[0].proposal.new_epoch < w[1].proposal.new_epoch)
    {
        sess.moderation.record_alert(format!(
            "SECURITY WARNING: Invalid or duplicate epoch sequence received for channel #{cid}."
        ));
        return TransientEpochKeys::new();
    }

    let (min_before, _) = channel_epoch_bounds(sess, cid);
    let step = sess
        .e2ee
        .epoch_bridge_step
        .get(&cid)
        .copied()
        .unwrap_or(64)
        .clamp(1, 64);

    let mut persist_batch = Vec::new();
    let mut transient_keys = TransientEpochKeys::new();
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
            sess.e2ee.epoch_bridge_step.insert(cid, fitted);
        }
        // Apply highest -> lowest so `min_before - 1` links immediately via forward hash check with O(1) buffering.
        for ep in epochs.iter().rev() {
            apply_signed_epoch_into_batch(
                sess,
                ep,
                false,
                false,
                &mut persist_batch,
                &mut transient_keys,
            );
        }
    } else {
        for (idx, ep) in epochs.iter().enumerate() {
            apply_signed_epoch_into_batch(
                sess,
                ep,
                allow_anchor && idx == 0,
                false,
                &mut persist_batch,
                &mut transient_keys,
            );
        }
    }
    flush_persist_epoch_records(sess, persist_batch);
    transient_keys
}

pub fn drain_pending_epochs(sess: &mut ActiveSession) -> TransientEpochKeys {
    let mut keys: Vec<(ChannelId, u64)> = sess.e2ee.pending_epochs.keys().copied().collect();
    keys.sort_unstable();
    let mut persist_batch = Vec::new();
    let mut transient_keys = TransientEpochKeys::new();
    for k in keys {
        if let Some(ep) = sess.e2ee.pending_epochs.remove(&k) {
            let allow_anchor = sess.e2ee.epoch_hashes.keys().all(|(c, _)| *c != k.0);
            apply_signed_epoch_into_batch(
                sess,
                &ep,
                allow_anchor,
                false,
                &mut persist_batch,
                &mut transient_keys,
            );
        }
    }
    flush_persist_epoch_records(sess, persist_batch);
    transient_keys
}

pub fn authorized_verified_recipients(
    sess: &ActiveSession,
    ch: &ChannelInfo,
    exclude_uid: Option<UserId>,
) -> Result<Vec<(UserId, PublicIdentityKeys, SignedPrekeyBundle)>, String> {
    let mut list = Vec::new();
    let my_id = sess.me.id;
    if exclude_uid != Some(my_id) && ch.allows_user(my_id) {
        let my_spk = sess.e2ee.active_prekey.clone().ok_or_else(|| {
            "Local signed prekey is not ready to wrap a new epoch key.".to_string()
        })?;
        list.push((my_id, sess.user_identity.public_keys(), my_spk));
    }
    for u in &sess.users {
        if u.id == my_id
            || exclude_uid == Some(u.id)
            || sess.moderation.kicked_users.contains(&u.id)
            || !ch.allows_user(u.id)
        {
            continue;
        }
        if let (Ok(keys), Ok(spk)) = (
            sess.e2ee.peer_trust.get_verified_keys(u.id),
            sess.e2ee.peer_trust.get_verified_prekey(u.id),
        ) {
            list.push((u.id, keys.clone(), spk.clone()));
        }
    }
    if list.len() > MAX_MEMBERS_PER_EPOCH {
        return Err(format!(
            "Verified member count ({}) exceeds MAX_MEMBERS_PER_EPOCH ({MAX_MEMBERS_PER_EPOCH}).",
            list.len()
        ));
    }
    Ok(list)
}

pub(super) fn spawn_epoch_proposal_worker(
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
        sess.bg_tx.send_ui(BgOpResult::EpochProposalFailed {
            channel_id,
            reason: format!(
                "Epoch rotation for channel #{channel_id} rejected: exceeds {MAX_MEMBERS_PER_EPOCH} recipients."
            ),
        });
        sess.notify_wakeup();
        return false;
    }
    sess.e2ee
        .queued_kick_rotations
        .retain(|&(c, _)| c != channel_id);
    sess.e2ee.pending_epoch_rechecks.remove(&channel_id);
    sess.e2ee
        .epoch_proposal_inflight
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
                let _ = tx.send_worker_blocking(BgOpResult::EpochProposalReady {
                    channel_id,
                    proposal: Box::new(proposal),
                    epoch_key,
                });
            }
            Err(e) => {
                let _ = tx.send_worker_blocking(BgOpResult::EpochProposalFailed {
                    channel_id,
                    reason: e.to_string(),
                });
            }
        }
        crate::notify_wakeup_slot(&wakeup);
    });
    true
}

/// Ensures `channel_id` has an active hash-chained epoch with a live `SenderChainState`
/// covering all verified channel peers (used on outgoing text sends/edits and manual rotations).
pub fn ensure_channel_epoch(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    force_rotate: bool,
) -> bool {
    ensure_channel_epoch_impl(sess, channel_id, force_rotate, true)
}

/// Ensures `channel_id` has an active epoch for voice playback/tx without forcing rotation
/// solely because no text `SenderChainState` exists yet.
pub fn ensure_channel_epoch_for_voice(sess: &mut ActiveSession, channel_id: ChannelId) -> bool {
    ensure_channel_epoch_impl(sess, channel_id, false, false)
}

fn ensure_channel_epoch_impl(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    force_rotate: bool,
    require_sender_chain: bool,
) -> bool {
    let Some(ch) = sess.channels.iter().find(|c| c.id == channel_id).cloned() else {
        return false;
    };
    let cur_ep = sess.e2ee.keyring.active_epoch(channel_id);
    let server_latest_ep = sess
        .e2ee
        .epoch_rosters
        .keys()
        .filter(|(c, _)| *c == channel_id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);

    let pending_kick = sess.e2ee.pending_kick_rotations.contains_key(&channel_id);
    let queued_kick = sess
        .e2ee
        .queued_kick_rotations
        .iter()
        .any(|&(c, _)| c == channel_id);
    let exhausted = cur_ep > 0
        && sess
            .e2ee
            .keyring
            .is_text_ratchet_exhausted(channel_id, cur_ep);
    let proactive_rotate = require_sender_chain
        && cur_ep > 0
        && sess
            .e2ee
            .keyring
            .needs_proactive_text_rotation(channel_id, cur_ep);
    let has_sender_chain = !require_sender_chain
        || (cur_ep > 0 && sess.e2ee.keyring.has_live_sender_chain(channel_id, cur_ep));
    let epoch_live_allowed = cur_ep > 0
        && sess.e2ee.keyring.is_epoch_allowed_live(channel_id, cur_ep)
        && !pending_kick
        && !queued_kick
        && !exhausted
        && has_sender_chain;

    let recipients = match authorized_verified_recipients(sess, &ch, None) {
        Ok(r) => r,
        Err(reason) => {
            if !sess.e2ee.epoch_proposal_inflight.contains_key(&channel_id) {
                sess.bg_tx
                    .send_ui(BgOpResult::EpochProposalFailed { channel_id, reason });
                sess.notify_wakeup();
            }
            return false;
        }
    };
    let need_rotate = if force_rotate || cur_ep == 0 || !epoch_live_allowed || proactive_rotate {
        true
    } else if let Some(roster) = sess.e2ee.epoch_rosters.get(&(channel_id, cur_ep)) {
        roster
            .iter()
            .any(|uid| sess.moderation.kicked_users.contains(uid))
            || recipients.iter().any(|(uid, _, _)| !roster.contains(uid))
    } else {
        true
    };

    let have_active_key = epoch_live_allowed
        && cur_ep >= server_latest_ep
        && sess.e2ee.keyring.has_epoch(channel_id, cur_ep);

    if !need_rotate && have_active_key {
        return true;
    }

    if sess.e2ee.epoch_proposal_inflight.contains_key(&channel_id) {
        let entry = sess
            .e2ee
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
        && let Some(&known_ep) = sess.e2ee.known_server_epochs.get(&channel_id)
        && known_ep > 0
    {
        send_epoch_sync_request(sess, channel_id, known_ep);
        return false;
    }
    let prev_hash = if prev == 0 {
        [0u8; 32]
    } else if let Some(h) = sess.e2ee.epoch_hashes.get(&(channel_id, prev)) {
        *h
    } else {
        let req_ep = sess
            .e2ee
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::state::E2eeSessionState;
    use cescord_crypto::group_keys::ChannelKeyring;
    use cescord_crypto::tofu::PeerTrustDirectory;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    #[test]
    fn track_epoch_meta_entry_evicts_only_rosters_and_keeps_hashes() {
        let (done_tx, done_rx) = tokio::sync::watch::channel(0u64);
        let past = Instant::now() - Duration::from_secs(1);
        let mut e2ee = E2eeSessionState {
            keyring: ChannelKeyring::new(),
            peer_trust: PeerTrustDirectory::default(),
            verified_safety_peers: HashSet::new(),
            prekey_secrets: Vec::new(),
            active_prekey: None,
            active_is_imported: false,
            imported_prekey_ids: HashSet::new(),
            prekey_grace_count: 0,
            prekey_publish_confirmed: true,
            prekey_fast_forwarded_once: false,
            prekey_recovery_halted: false,
            last_prekey_publish_attempt: None,
            strict_ephemeral_fs: false,
            epoch_hashes: HashMap::new(),
            epoch_prev_hashes: HashMap::new(),
            epoch_rosters: HashMap::new(),
            epoch_meta_order: VecDeque::new(),
            session_boot_epochs: HashMap::new(),
            own_sent_epochs_seen: HashSet::new(),
            known_server_epochs: HashMap::from([(2, 550)]),
            proposed_epoch_keys: HashMap::new(),
            pending_epochs: HashMap::new(),
            epoch_bridge_step: HashMap::new(),
            stalled_epoch_bridges: HashMap::new(),
            last_epoch_sync_req: HashMap::new(),
            queued_epoch_syncs: VecDeque::new(),
            last_paced_sync_at: past,
            pending_kick_rotations: HashMap::new(),
            queued_kick_rotations: VecDeque::new(),
            last_paced_rotation_at: past,
            epoch_proposal_inflight: HashMap::new(),
            pending_epoch_rechecks: HashMap::new(),
            persist_lock: Arc::new(StdMutex::new(())),
            persist_gen: 0,
            persist_done_tx: done_tx,
            persist_done_rx: done_rx,
        };
        for ep in 1u64..=550 {
            e2ee.epoch_hashes.insert((2, ep), [ep as u8; 32]);
            e2ee.epoch_prev_hashes
                .insert((2, ep), [(ep.wrapping_sub(1)) as u8; 32]);
            e2ee.epoch_rosters.insert((2, ep), HashSet::from([1, 2]));
            track_epoch_meta_entry(&mut e2ee, 2, ep);
        }
        assert_eq!(e2ee.epoch_hashes.len(), 550);
        assert_eq!(e2ee.epoch_prev_hashes.len(), 550);
        assert_eq!(e2ee.epoch_rosters.len(), MAX_EPOCH_META_CACHE);
        assert!(!e2ee.epoch_rosters.contains_key(&(2, 1)));
        assert!(e2ee.epoch_hashes.contains_key(&(2, 1)));
        assert!(e2ee.epoch_prev_hashes.contains_key(&(2, 1)));
    }
}
