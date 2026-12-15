use crate::core::state::ActiveSession;
use crate::store::TofuTrustStore;
use cescord_crypto::group_keys::{
    ChannelEpochKey, ChannelKeyring, create_epoch_proposal, group_proposal_hash,
    open_epoch_proposal, verify_epoch_proposal_signature,
};
use cescord_crypto::identity::{compute_safety_number, user_bundle_fingerprint};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_proto::{
    ChannelId, ChannelInfo, ControlClientFrame, PublicIdentityKeys, SignedGroupEpoch, UserId,
    UserPublicBundle,
};
use std::collections::HashSet;
use std::path::Path;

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

/// Verifies server hash-chain continuity (`prev_epoch_hash`) before installing the Epoch Key.
/// Rejects split-brain or equivocated proposals and logs an alert if a malicious server lies.
pub fn apply_signed_epoch(sess: &mut ActiveSession, signed: &SignedGroupEpoch) {
    let cid = signed.proposal.channel_id;
    let ep = signed.proposal.new_epoch;
    if ep != signed.proposal.expected_prev_epoch.saturating_add(1) {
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

    if ep == 1 {
        if signed.proposal.prev_epoch_hash != [0u8; 32] {
            sess.equivocation_alerts.push(format!(
                "PERINGATAN KEAMANAN: Genesis epoch channel #{cid} memiliki prev_epoch_hash non-nol!"
            ));
            return;
        }
    } else if let Some(expected_prev_hash) = sess.epoch_hashes.get(&(cid, ep - 1))
        && *expected_prev_hash != signed.proposal.prev_epoch_hash
    {
        sess.equivocation_alerts.push(format!(
            "PERINGATAN KEAMANAN: Server fork/equivocation pada channel #{cid} epoch #{ep} (prev_epoch_hash tidak cocok)!"
        ));
        return;
    }

    let proposer_id = signed.proposal.proposer_id;
    let proposer_keys = if proposer_id == sess.me.id {
        Some(sess.user_identity.public_keys())
    } else {
        sess.peer_trust.get_verified_keys(proposer_id).ok().cloned()
    };

    let Some(pk) = proposer_keys else {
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

    // Always track hash-chain & roster once authenticated, even if this client wasn't in that past epoch's roster.
    sess.epoch_hashes.insert((cid, ep), this_hash);
    sess.epoch_rosters.insert((cid, ep), roster);

    if let Ok(key) = open_epoch_proposal(&sess.user_identity, sess.me.id, &signed.proposal, &pk) {
        sess.keyring.insert_epoch(key.clone());
        sess.conn.voice_crypto.install_epoch_key(key);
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

    if sess.epoch_proposal_inflight.contains(&channel_id) {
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

    let next = prev + 1;
    if let Ok((_, proposal)) = create_epoch_proposal(
        &sess.user_identity,
        sess.me.id,
        channel_id,
        prev,
        prev_hash,
        next,
        &recipients,
    ) {
        sess.epoch_proposal_inflight.insert(channel_id);
        sess.conn
            .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        return false;
    }

    have_active_key
}

/// Immediately invalidates pre-kick epochs for live traffic (`min_live_epoch`) and rotates affected channels.
pub fn rotate_channels_excluding_user(sess: &mut ActiveSession, kicked_uid: UserId) {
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
        let next = latest + 1;
        // Post-kick live traffic (text & UDP voice) MUST NOT decrypt/accept pre-kick epochs.
        sess.keyring.raise_min_live_epoch(ch.id, next);
        sess.conn.voice_crypto.raise_min_live_epoch(ch.id, next);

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
            sess.epoch_proposal_inflight.insert(ch.id);
            sess.conn
                .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        }
    }
}

pub fn accept_peer_tofu_conflict(sess: &mut ActiveSession, data_root: &Path, user_id: UserId) {
    sess.verified_safety_peers.remove(&user_id);
    if let Some(new_fp) = sess.peer_trust.accept_conflict(user_id)
        && let Ok(store) = TofuTrustStore::open(&data_root.join("client"))
    {
        let _ = store.pin_peer(&sess.server_addr, user_id, &new_fp);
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
    let store = TofuTrustStore::open(&data_root.join("client"))?;
    store.mark_safety_verified(&sess.server_addr, peer_id, &fp)?;
    sess.verified_safety_peers.insert(peer_id);
    Ok(())
}

pub fn current_epoch_key(
    keyring: &ChannelKeyring,
    channel_id: ChannelId,
) -> Option<ChannelEpochKey> {
    keyring.active_key(channel_id).cloned()
}
