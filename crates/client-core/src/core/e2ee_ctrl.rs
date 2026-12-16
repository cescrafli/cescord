use crate::core::state::ActiveSession;
use crate::store::TofuTrustStore;
use cescord_crypto::group_keys::{
    create_epoch_proposal, group_proposal_hash, open_epoch_proposal,
    verify_epoch_proposal_signature,
};
use cescord_crypto::identity::{compute_safety_number, user_bundle_fingerprint};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_proto::{
    ChannelId, ChannelInfo, ControlClientFrame, PublicIdentityKeys, SignedGroupEpoch, UserId,
    UserPublicBundle,
};
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

const MAX_PENDING_EPOCHS: usize = 128;

pub fn ingest_bundles_into_directory(
    bundles: &[UserPublicBundle],
    dir: &mut PeerTrustDirectory,
    verified_safety: &mut HashSet<UserId>,
    server_addr: &str,
    store: Option<&TofuTrustStore>,
) {
    for b in bundles {
        let uid = b.user_id;
        let decision = dir.ingest_bundle(b.clone());
        match decision {
            TofuDecision::FirstUsePin => {
                if let Some(st) = store {
                    let fp = user_bundle_fingerprint(&b.keys);
                    let _ = st.pin_peer(server_addr, uid, &fp);
                }
            }
            TofuDecision::KeyMismatch { .. } => {
                verified_safety.remove(&uid);
            }
            TofuDecision::VerifiedMatch => {}
        }
    }
}

/// Applies an epoch with strict hash-chain verification:
/// - `from_snapshot = true` allows initial TOFU anchor on the earliest known epoch of a channel
///   with zero local history, and strictly chains every subsequent epoch onward.
/// - `from_snapshot = false` requires `ep == 1` OR `ep - 1` already verified in `epoch_hashes`;
///   out-of-order epochs and missing-proposer-bundle epochs are buffered in `pending_epochs`
///   and missing chains are requested via `RequestChannelEpochs` rather than bypassed.
pub fn apply_signed_epoch(sess: &mut ActiveSession, signed: &SignedGroupEpoch) {
    apply_signed_epoch_with_mode(sess, signed, false);
}

pub fn apply_signed_epoch_with_mode(
    sess: &mut ActiveSession,
    signed: &SignedGroupEpoch,
    from_snapshot: bool,
) {
    let cid = signed.proposal.channel_id;
    let ep = signed.proposal.new_epoch;
    if signed.proposal.expected_prev_epoch.checked_add(1) != Some(ep) {
        return;
    }

    let this_hash = group_proposal_hash(&signed.proposal);
    if let Some(existing_hash) = sess.epoch_hashes.get(&(cid, ep)) {
        if existing_hash != &this_hash {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Server mengirim epoch berbeda (equivocation) pada channel #{cid} epoch #{ep}!"
            ));
        }
        return;
    }

    let max_known_for_channel = sess
        .epoch_hashes
        .keys()
        .filter(|(c, _)| *c == cid)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);

    if ep == 1 {
        if signed.proposal.prev_epoch_hash != [0u8; 32] {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Genesis epoch channel #{cid} memiliki prev_epoch_hash non-nol!"
            ));
            return;
        }
    } else if let Some(expected_prev_hash) = sess.epoch_hashes.get(&(cid, ep - 1)) {
        if *expected_prev_hash != signed.proposal.prev_epoch_hash {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Server fork/equivocation pada channel #{cid} epoch #{ep} (prev_epoch_hash tidak cocok)!"
            ));
            return;
        }
    } else if from_snapshot && max_known_for_channel == 0 {
        // Initial snapshot bootstrap into an established channel with >8 prior epochs:
        // anchor cleanly on this checkpoint; any mismatch across restarts is caught below.
    } else {
        // Strictly refuse skipping `ep - 1`: buffer & request the missing link from the server.
        if sess.pending_epochs.len() < MAX_PENDING_EPOCHS {
            sess.pending_epochs.insert((cid, ep), signed.clone());
        }
        let req_from = if max_known_for_channel == 0 {
            1
        } else {
            max_known_for_channel + 1
        };
        if !sess.epoch_proposal_inflight.contains_key(&cid) {
            sess.conn.send(ControlClientFrame::RequestChannelEpochs {
                channel_id: cid,
                from_epoch: req_from,
            });
        }
        return;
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
        return;
    };

    if verify_epoch_proposal_signature(&signed.proposal, &pk).is_err() {
        sess.equivocation_alerts.push(format!(
            "PERINGATAN KEAMANAN: Tanda tangan proposal epoch channel #{cid} epoch #{ep} tidak valid!"
        ));
        return;
    }

    let roster: HashSet<UserId> = signed
        .proposal
        .envelopes
        .iter()
        .map(|e| e.recipient_id)
        .collect();

    sess.epoch_hashes.insert((cid, ep), this_hash);
    if let Some(ref store) = sess.trust_store {
        let _ = store.save_epoch_hash(&sess.server_addr, cid, ep, &this_hash);
    }
    sess.epoch_rosters.insert((cid, ep), roster);
    sess.pending_epochs.remove(&(cid, ep));

    if let Ok(key) = open_epoch_proposal(&sess.user_identity, sess.me.id, &signed.proposal, &pk) {
        sess.keyring.insert_epoch(key.clone());
        sess.conn.voice_crypto.install_epoch_key(key);
    }

    // Drain any queued subsequent epoch `(cid, ep + 1)` that was waiting for `ep` to link.
    if let Some(next_ep) = ep.checked_add(1)
        && let Some(queued_next) = sess.pending_epochs.remove(&(cid, next_ep))
    {
        apply_signed_epoch_with_mode(sess, &queued_next, from_snapshot);
    }
}

pub fn drain_pending_epochs(sess: &mut ActiveSession) {
    let mut keys: Vec<(ChannelId, u64)> = sess.pending_epochs.keys().copied().collect();
    keys.sort_unstable();
    for k in keys {
        if let Some(ep) = sess.pending_epochs.remove(&k) {
            apply_signed_epoch_with_mode(sess, &ep, false);
        }
    }
}

pub fn authorized_verified_recipients(
    sess: &ActiveSession,
    ch: &ChannelInfo,
    exclude_uid: Option<UserId>,
) -> Vec<(UserId, PublicIdentityKeys)> {
    let mut list = Vec::new();
    let my_id = sess.me.id;
    if exclude_uid != Some(my_id) && ch.allows_user(my_id) {
        list.push((my_id, sess.user_identity.public_keys()));
    }
    for u in &sess.users {
        if u.id == my_id
            || exclude_uid == Some(u.id)
            || sess.kicked_users.contains(&u.id)
            || !ch.allows_user(u.id)
        {
            continue;
        }
        if let Ok(keys) = sess.peer_trust.get_verified_keys(u.id) {
            list.push((u.id, keys.clone()));
        }
    }
    list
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

    let recipients = authorized_verified_recipients(sess, &ch, None);
    let need_rotate = if force_rotate || cur_ep == 0 {
        true
    } else if let Some(roster) = sess.epoch_rosters.get(&(channel_id, cur_ep)) {
        recipients.iter().any(|(uid, _)| !roster.contains(uid))
    } else {
        true
    };

    let have_active_key = cur_ep > 0
        && cur_ep >= server_latest_ep
        && sess.keyring.get_key(channel_id, cur_ep).is_some();

    if !need_rotate && have_active_key {
        return true;
    }

    if sess.epoch_proposal_inflight.contains_key(&channel_id) {
        return false;
    }

    let prev = server_latest_ep.max(cur_ep);
    let prev_hash = if prev == 0 {
        [0u8; 32]
    } else if let Some(h) = sess.epoch_hashes.get(&(channel_id, prev)) {
        *h
    } else {
        sess.conn.send(ControlClientFrame::RequestChannelEpochs {
            channel_id,
            from_epoch: 1,
        });
        return false;
    };

    let Some(next) = prev.checked_add(1) else {
        return false;
    };
    if let Ok((_, proposal)) = create_epoch_proposal(
        &sess.user_identity,
        sess.me.id,
        channel_id,
        prev,
        prev_hash,
        next,
        &recipients,
    ) {
        sess.epoch_proposal_inflight
            .insert(channel_id, Instant::now());
        sess.conn
            .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        return false;
    }

    have_active_key
}

/// Immediately invalidates pre-kick epochs for live traffic across all clients, while
/// electing only the lowest online verified member ID to propose the replacement epoch
/// (eliminating N-way rotation collision storms).
pub fn rotate_channels_excluding_user(sess: &mut ActiveSession, kicked_uid: UserId) {
    let elected_rotator_id = sess
        .users
        .iter()
        .filter(|u| {
            u.online
                && u.id != kicked_uid
                && !sess.kicked_users.contains(&u.id)
                && (u.id == sess.me.id || sess.peer_trust.get_verified_keys(u.id).is_ok())
        })
        .map(|u| u.id)
        .min()
        .unwrap_or(sess.me.id);

    let active_channels: Vec<ChannelInfo> = sess
        .channels
        .iter()
        .filter(|c| c.allows_user(sess.me.id))
        .cloned()
        .collect();

    for ch in active_channels {
        let latest = sess
            .epoch_rosters
            .keys()
            .filter(|(cid, _)| *cid == ch.id)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        if latest == 0 {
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
        // All online clients immediately cut off pre-kick epochs for live traffic & clear replay windows.
        sess.keyring.raise_min_live_epoch(ch.id, next);
        sess.conn.voice_crypto.raise_min_live_epoch(ch.id, next);

        if elected_rotator_id != sess.me.id {
            continue;
        }
        let Some(prev_hash) = sess.epoch_hashes.get(&(ch.id, latest)).copied() else {
            continue;
        };
        let recipients = authorized_verified_recipients(sess, &ch, Some(kicked_uid));
        if let Ok((_, proposal)) = create_epoch_proposal(
            &sess.user_identity,
            sess.me.id,
            ch.id,
            latest,
            prev_hash,
            next,
            &recipients,
        ) {
            sess.epoch_proposal_inflight.insert(ch.id, Instant::now());
            sess.conn
                .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        }
    }
}

pub fn accept_peer_tofu_conflict(sess: &mut ActiveSession, data_root: &Path, user_id: UserId) {
    sess.verified_safety_peers.remove(&user_id);
    if let Some(new_fp) = sess.peer_trust.accept_conflict(user_id) {
        if let Some(ref st) = sess.trust_store {
            let _ = st.pin_peer(&sess.server_addr, user_id, &new_fp);
        } else if let Ok(st) = TofuTrustStore::open(&data_root.join("client")) {
            let _ = st.pin_peer(&sess.server_addr, user_id, &new_fp);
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
        st.mark_safety_verified(&sess.server_addr, peer_id, &fp)?;
    } else {
        let store = TofuTrustStore::open(&data_root.join("client"))?;
        store.mark_safety_verified(&sess.server_addr, peer_id, &fp)?;
    }
    sess.verified_safety_peers.insert(peer_id);
    Ok(())
}
