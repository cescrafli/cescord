use crate::storage::StorageError;
use crate::storage::schema::{
    BANNED_USERS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE,
    StoredPrekeyTimestamps, StoredUser, USER_BUNDLES_TABLE, USER_PREKEY_TIMESTAMPS_TABLE,
    USERS_TABLE, encode_row, now_unix_ms,
};
use cescord_crypto::group_keys::{group_proposal_hash, verify_epoch_proposal_signature};
use cescord_crypto::identity::user_bundle_fingerprint;
use cescord_proto::codec::validate_v9_epoch_proposal;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EpochId, GroupEpochProposal, MAX_MEMBERS_PER_EPOCH, Role,
    SignedGroupEpoch, UserPublicBundle, WrappedMemberKey,
};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::{BTreeSet, HashSet};

const PREKEY_INFLIGHT_GRACE_MS: u64 = 24 * 3600 * 1000;

fn verify_recipient_envelope_bundle(
    env: &WrappedMemberKey,
    bundle: &UserPublicBundle,
    server_ts: Option<&StoredPrekeyTimestamps>,
    now_ms: u64,
) -> Result<(), StorageError> {
    let expected_fp = user_bundle_fingerprint(&bundle.keys);
    if env.recipient_fp != expected_fp {
        return Err(StorageError::Validation(
            "Epoch envelope recipient_fp does not match registered user identity bundle.".into(),
        ));
    }
    let Some(ref spk) = bundle.signed_prekey else {
        return Err(StorageError::Validation(
            "Epoch envelope targets a user without an active signed prekey.".into(),
        ));
    };
    let matches_active = env.recipient_prekey_id == spk.prekey_id;
    // Fail closed for legacy rows without server-recorded timestamps: never trust client `spk.created_at_ms`.
    let matches_grace_prev = server_ts.is_some_and(|ts| {
        ts.active_prekey_id == spk.prekey_id
            && ts.prev_prekey_id == Some(env.recipient_prekey_id)
            && ts
                .prev_retired_at_ms
                .is_some_and(|ret| now_ms.saturating_sub(ret) < PREKEY_INFLIGHT_GRACE_MS)
    });
    if !matches_active && !matches_grace_prev {
        return Err(StorageError::Validation(
            "Epoch envelope recipient_prekey_id does not match recipient active or grace prekey."
                .into(),
        ));
    }
    Ok(())
}

pub struct EpochsRepo<'a> {
    pub(crate) db: &'a Database,
}

#[derive(Debug)]
pub enum EpochCasOutcome {
    Confirmed(SignedGroupEpoch),
    Collision(SignedGroupEpoch),
    ChainMismatch(String),
}

impl<'a> EpochsRepo<'a> {
    /// Atomically validates proposer signature, hash-chain linkage (`prev_epoch_hash`),
    /// recipient identity fingerprints and active/grace prekey IDs, role/ban anti-lockout
    /// invariants, channel existence/membership, and CAS `expected -> new`.
    pub fn propose_epoch_cas(
        &self,
        proposal: GroupEpochProposal,
    ) -> Result<EpochCasOutcome, StorageError> {
        validate_v9_epoch_proposal(&proposal)?;
        let now_ms = now_unix_ms();

        // Phase 1 (read-only): validate membership, recipient bundles/prekeys, bans, and
        // CPU-heavy ML-DSA-65 signature OUTSIDE the global `redb` write transaction lock.
        let proposed_members = {
            let read_txn = self.db.begin_read()?;
            let channels = read_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels.get(proposal.channel_id)?.ok_or_else(|| {
                StorageError::ChannelNotFound("Channel not found for epoch rotation.".into())
            })?;
            let ch: ChannelInfo = postcard::from_bytes(raw.value())?;
            if !ch.allows_user(proposal.proposer_id) {
                return Err(StorageError::Unauthorized(
                    "Proposer does not have access to this channel.".into(),
                ));
            }

            let users_tbl = read_txn.open_table(USERS_TABLE)?;
            let bundles_tbl = read_txn.open_table(USER_BUNDLES_TABLE)?;
            let pk_ts_tbl = read_txn.open_table(USER_PREKEY_TIMESTAMPS_TABLE)?;
            let banned_tbl = read_txn.open_table(BANNED_USERS_TABLE)?;

            if banned_tbl.get(proposal.proposer_id)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Banned accounts cannot propose epoch rotations.".into(),
                ));
            }
            if users_tbl.get(proposal.proposer_id)?.is_none() {
                return Err(StorageError::Unauthorized(
                    "Epoch proposer account does not exist.".into(),
                ));
            }

            let mut proposed_members = HashSet::with_capacity(proposal.envelopes.len());
            for env in &proposal.envelopes {
                if !proposed_members.insert(env.recipient_id) {
                    return Err(StorageError::Validation(
                        "Duplicate recipient_id in epoch proposal.".into(),
                    ));
                }
                if !ch.allows_user(env.recipient_id) {
                    return Err(StorageError::Unauthorized(
                        "Epoch proposal includes a non-DM participant.".into(),
                    ));
                }
                if users_tbl.get(env.recipient_id)?.is_none() {
                    return Err(StorageError::Validation(
                        "Epoch recipient account does not exist.".into(),
                    ));
                }
                if banned_tbl.get(env.recipient_id)?.is_some() {
                    return Err(StorageError::Validation(
                        "Epoch proposal cannot include a banned user.".into(),
                    ));
                }
                let raw_b = bundles_tbl.get(env.recipient_id)?.ok_or_else(|| {
                    StorageError::Validation("Epoch recipient public key bundle not found.".into())
                })?;
                let r_bundle: UserPublicBundle = postcard::from_bytes(raw_b.value())?;
                let ts_opt = pk_ts_tbl
                    .get(env.recipient_id)?
                    .and_then(|g| postcard::from_bytes::<StoredPrekeyTimestamps>(g.value()).ok());
                verify_recipient_envelope_bundle(env, &r_bundle, ts_opt.as_ref(), now_ms)?;
            }
            if !proposed_members.contains(&proposal.proposer_id) {
                return Err(StorageError::Validation(
                    "Proposer must include themselves in the epoch roster.".into(),
                ));
            }

            let proposer_bundle: UserPublicBundle = {
                let raw = bundles_tbl.get(proposal.proposer_id)?.ok_or_else(|| {
                    StorageError::Validation("Proposer public key bundle not found.".into())
                })?;
                postcard::from_bytes(raw.value())?
            };
            verify_epoch_proposal_signature(&proposal, &proposer_bundle.keys)?;
            proposed_members
        };

        // Phase 2 (write tx): re-verify channel existence, live proposer role, bans,
        // recipient fingerprints & prekey IDs, and commit CAS atomically.
        let write_txn = self.db.begin_write()?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels.get(proposal.channel_id)?.ok_or_else(|| {
                StorageError::ChannelNotFound("Channel was deleted during epoch rotation.".into())
            })?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(proposal.proposer_id) {
            return Err(StorageError::Unauthorized(
                "Proposer no longer has access to this channel.".into(),
            ));
        }

        let users_tbl = write_txn.open_table(USERS_TABLE)?;
        let bundles_tbl = write_txn.open_table(USER_BUNDLES_TABLE)?;
        let pk_ts_tbl = write_txn.open_table(USER_PREKEY_TIMESTAMPS_TABLE)?;
        let banned_tbl = write_txn.open_table(BANNED_USERS_TABLE)?;
        if banned_tbl.get(proposal.proposer_id)?.is_some() {
            return Err(StorageError::Unauthorized(
                "Banned accounts cannot propose epoch rotations.".into(),
            ));
        }
        let live_proposer: StoredUser = {
            let raw = users_tbl.get(proposal.proposer_id)?.ok_or_else(|| {
                StorageError::Unauthorized("Epoch proposer account no longer exists.".into())
            })?;
            postcard::from_bytes(raw.value())?
        };
        for env in &proposal.envelopes {
            let uid = env.recipient_id;
            if banned_tbl.get(uid)?.is_some() {
                return Err(StorageError::Validation(
                    "Epoch proposal cannot include a banned user.".into(),
                ));
            }
            let raw_b = bundles_tbl.get(uid)?.ok_or_else(|| {
                StorageError::Validation("Epoch recipient public key bundle not found.".into())
            })?;
            let r_bundle: UserPublicBundle = postcard::from_bytes(raw_b.value())?;
            let ts_opt = pk_ts_tbl
                .get(uid)?
                .and_then(|g| postcard::from_bytes::<StoredPrekeyTimestamps>(g.value()).ok());
            verify_recipient_envelope_bundle(env, &r_bundle, ts_opt.as_ref(), now_ms)?;
        }

        let mut active_tbl = write_txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE)?;
        let mut epochs_tbl = write_txn.open_table(CHANNEL_EPOCHS_TABLE)?;

        let current_epoch = active_tbl
            .get(proposal.channel_id)?
            .map(|g| g.value())
            .unwrap_or(0);

        if current_epoch != proposal.expected_prev_epoch {
            if current_epoch == 0 {
                return Err(StorageError::Validation(
                    "Channel has no active epoch yet (expected_prev_epoch must be 0).".into(),
                ));
            }
            let active_raw = epochs_tbl
                .get((proposal.channel_id, current_epoch))?
                .ok_or_else(|| {
                    StorageError::Redb("Active epoch row missing from database.".into())
                })?;
            let active: SignedGroupEpoch = postcard::from_bytes(active_raw.value())?;
            return Ok(EpochCasOutcome::Collision(active));
        }

        if current_epoch == 0 {
            if proposal.prev_epoch_hash != [0u8; 32] {
                return Ok(EpochCasOutcome::ChainMismatch(
                    "Genesis Epoch 1 must have a zero prev_epoch_hash.".into(),
                ));
            }
            // Prevent locking out Owner or active members with verified prekeys on genesis Epoch 1,
            // while exempting legacy migrated users whose `signed_prekey` is still `None`.
            if ch.kind != ChannelKind::DirectMessage {
                let is_mod = live_proposer.role.can_moderate_messages();
                let mut required_count = 0usize;
                for entry in users_tbl.iter()? {
                    let (uid_g, u_raw) = entry?;
                    let uid = uid_g.value();
                    if banned_tbl.get(uid)?.is_some() {
                        continue;
                    }
                    let has_prekey = bundles_tbl
                        .get(uid)?
                        .and_then(|g| postcard::from_bytes::<UserPublicBundle>(g.value()).ok())
                        .is_some_and(|b| b.signed_prekey.is_some());
                    if !has_prekey {
                        continue;
                    }
                    let u: StoredUser = postcard::from_bytes(u_raw.value())?;
                    if u.role == Role::Owner && !proposed_members.contains(&uid) {
                        return Err(StorageError::Unauthorized(
                            "Owner cannot be excluded when creating the initial channel epoch."
                                .into(),
                        ));
                    }
                    if !is_mod {
                        required_count += 1;
                        if required_count <= MAX_MEMBERS_PER_EPOCH
                            && !proposed_members.contains(&uid)
                        {
                            return Err(StorageError::Unauthorized(
                                "Members cannot exclude active peers when creating the initial channel epoch."
                                    .into(),
                            ));
                        }
                    }
                }
            }
        } else {
            let active_raw = epochs_tbl
                .get((proposal.channel_id, current_epoch))?
                .ok_or_else(|| {
                    StorageError::Redb("Active epoch row missing for chain verification.".into())
                })?;
            let active: SignedGroupEpoch = postcard::from_bytes(active_raw.value())?;
            let expected_hash = group_proposal_hash(&active.proposal);
            if proposal.prev_epoch_hash != expected_hash {
                return Ok(EpochCasOutcome::ChainMismatch(
                    "prev_epoch_hash does not match the previous active epoch digest.".into(),
                ));
            }

            if ch.kind != ChannelKind::DirectMessage {
                let is_mod = live_proposer.role.can_moderate_messages();
                for prev_env in &active.proposal.envelopes {
                    let prev_uid = prev_env.recipient_id;
                    if proposed_members.contains(&prev_uid) {
                        continue;
                    }
                    if banned_tbl.get(prev_uid)?.is_some() {
                        continue;
                    }
                    let Some(u_raw) = users_tbl.get(prev_uid)? else {
                        continue;
                    };
                    let prev_user: StoredUser = postcard::from_bytes(u_raw.value())?;
                    if prev_user.role == Role::Owner {
                        return Err(StorageError::Unauthorized(
                            "Owner cannot be removed from a channel key rotation.".into(),
                        ));
                    }
                    if !is_mod {
                        return Err(StorageError::Unauthorized(
                            "Only Owner or Moderator can remove active members during key rotation."
                                .into(),
                        ));
                    }
                }
            }
        }

        drop(users_tbl);
        drop(bundles_tbl);
        drop(pk_ts_tbl);
        drop(banned_tbl);

        let signed = SignedGroupEpoch {
            confirmed_at_ms: now_ms,
            proposal,
        };
        let cid = signed.proposal.channel_id;
        let ep = signed.proposal.new_epoch;
        let encoded = encode_row(&signed)?;
        epochs_tbl.insert((cid, ep), encoded.as_slice())?;
        active_tbl.insert(cid, ep)?;
        drop(epochs_tbl);
        drop(active_tbl);
        write_txn.commit()?;
        Ok(EpochCasOutcome::Confirmed(signed))
    }

    pub fn latest_channel_epoch_id(
        &self,
        channel_id: ChannelId,
    ) -> Result<Option<EpochId>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let active_tbl = read_txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE)?;
        Ok(active_tbl.get(channel_id)?.map(|g| g.value()))
    }

    pub fn latest_channel_epoch(
        &self,
        channel_id: ChannelId,
    ) -> Result<Option<SignedGroupEpoch>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let active_tbl = read_txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE)?;
        let Some(ep_guard) = active_tbl.get(channel_id)? else {
            return Ok(None);
        };
        let ep = ep_guard.value();
        let epochs_tbl = read_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
        let Some(raw) = epochs_tbl.get((channel_id, ep))? else {
            return Ok(None);
        };
        let signed: SignedGroupEpoch = postcard::from_bytes(raw.value())?;
        Ok(Some(signed))
    }

    pub fn load_specific_epochs(
        &self,
        channel_id: ChannelId,
        epoch_ids: &BTreeSet<EpochId>,
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        self.load_specific_epochs_byte_bounded(channel_id, epoch_ids, usize::MAX)
    }

    pub fn load_specific_epochs_byte_bounded(
        &self,
        channel_id: ChannelId,
        epoch_ids: &BTreeSet<EpochId>,
        max_bytes: usize,
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        if epoch_ids.is_empty() {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read()?;
        let epochs_tbl = read_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for &ep in epoch_ids.iter().rev() {
            if let Some(raw) = epochs_tbl.get((channel_id, ep))? {
                let row_len = raw.value().len() + 32;
                if !out.is_empty() && total_bytes.saturating_add(row_len) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(row_len);
                out.push(postcard::from_bytes(raw.value())?);
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn load_channel_epochs(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        self.load_channel_epochs_bounded(channel_id, from_epoch, usize::MAX)
    }

    pub fn load_channel_epochs_bounded(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
        max_count: usize,
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        self.load_channel_epochs_byte_bounded(channel_id, from_epoch, usize::MAX, max_count)
    }

    pub fn load_channel_epochs_byte_bounded(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
        max_bytes: usize,
        max_count: usize,
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let epochs_tbl = read_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
        let range = epochs_tbl.range((channel_id, from_epoch)..=(channel_id, u64::MAX))?;
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for entry in range.take(max_count.max(1)) {
            let (_, val) = entry?;
            let row_len = val.value().len() + 32;
            if !out.is_empty() && total_bytes.saturating_add(row_len) > max_bytes {
                break;
            }
            total_bytes = total_bytes.saturating_add(row_len);
            out.push(postcard::from_bytes(val.value())?);
        }
        Ok(out)
    }

    pub fn load_epochs_for_channels(
        &self,
        channel_ids: &[ChannelId],
    ) -> Result<Vec<SignedGroupEpoch>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let epochs_tbl = read_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
        let mut out = Vec::new();
        for &cid in channel_ids {
            let range = epochs_tbl.range((cid, 0)..=(cid, u64::MAX))?;
            for entry in range {
                let (_, val) = entry?;
                out.push(postcard::from_bytes(val.value())?);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ServerStorage;
    use crate::storage::migrations::ensure_migrated_and_seeded;
    use crate::storage::schema::META_TABLE;
    use cescord_crypto::auth::sign_auth_proof;
    use cescord_crypto::group_keys::create_epoch_proposal;
    use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cescord_srv_unit_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn server_prekey_grace_ignores_client_u64_max_and_fails_closed_when_missing() {
        let dir = tmp_dir("pk_grace");
        let (storage, _) = ServerStorage::open(&dir, "GraceTest".into(), 60_000).unwrap();
        let alice = HybridUserIdentity::generate().unwrap();
        let now = now_unix_ms();
        let (_, spk1) = generate_signed_prekey(&alice, 1, now).unwrap();
        let proof = sign_auth_proof(&alice, &[1u8; 32], "register:alice");
        let (alice_prof, tok, _) = storage
            .users()
            .register_user(
                "alice",
                "Alice",
                "StrongPass!1",
                "",
                true,
                [245, 195, 65],
                &alice.public_keys(),
                &spk1,
                &[1u8; 32],
                &proof,
            )
            .unwrap();

        // Rotate Alice to prekey #2 claiming client-signed created_at_ms = u64::MAX.
        let (_, spk2_max) = generate_signed_prekey(&alice, 2, u64::MAX).unwrap();
        storage
            .users()
            .update_signed_prekey(alice_prof.id, spk2_max.clone())
            .unwrap();

        // Immediately after rotation, prekey #1 is inside the 24h server-recorded grace window.
        let (_, prop_grace_ok) = create_epoch_proposal(
            &alice,
            alice_prof.id,
            2,
            0,
            [0u8; 32],
            1,
            &[(alice_prof.id, alice.public_keys(), spk1.clone())],
        )
        .unwrap();
        assert!(matches!(
            storage.epochs().propose_epoch_cas(prop_grace_ok),
            Ok(EpochCasOutcome::Confirmed(_))
        ));

        // Backdate server's `prev_retired_at_ms` past 24h -> prekey #1 MUST be rejected even with `spk2.created_at_ms == u64::MAX`.
        {
            let wtx = storage.db.begin_write().unwrap();
            {
                let mut tbl = wtx.open_table(USER_PREKEY_TIMESTAMPS_TABLE).unwrap();
                let expired = StoredPrekeyTimestamps {
                    active_prekey_id: 2,
                    active_published_at_ms: now.saturating_sub(PREKEY_INFLIGHT_GRACE_MS + 10_000),
                    prev_prekey_id: Some(1),
                    prev_retired_at_ms: Some(now.saturating_sub(PREKEY_INFLIGHT_GRACE_MS + 10_000)),
                };
                tbl.insert(alice_prof.id, encode_row(&expired).unwrap().as_slice())
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let ep1 = storage.epochs().latest_channel_epoch(2).unwrap().unwrap();
        let prev_hash = group_proposal_hash(&ep1.proposal);
        let (_, prop_expired) = create_epoch_proposal(
            &alice,
            alice_prof.id,
            2,
            1,
            prev_hash,
            2,
            &[(alice_prof.id, alice.public_keys(), spk1.clone())],
        )
        .unwrap();
        assert!(
            storage.epochs().propose_epoch_cas(prop_expired).is_err(),
            "expired server grace window must reject prekey #1 despite spk.created_at_ms == u64::MAX"
        );

        // Delete server timestamp row entirely -> must fail closed for prekey #1 while allowing active prekey #2.
        {
            let wtx = storage.db.begin_write().unwrap();
            {
                let mut tbl = wtx.open_table(USER_PREKEY_TIMESTAMPS_TABLE).unwrap();
                tbl.remove(alice_prof.id).unwrap();
            }
            wtx.commit().unwrap();
        }
        let (_, prop_missing_ts) = create_epoch_proposal(
            &alice,
            alice_prof.id,
            2,
            1,
            prev_hash,
            2,
            &[(alice_prof.id, alice.public_keys(), spk1)],
        )
        .unwrap();
        assert!(storage.epochs().propose_epoch_cas(prop_missing_ts).is_err());

        let (_, prop_active_ok) = create_epoch_proposal(
            &alice,
            alice_prof.id,
            2,
            1,
            prev_hash,
            2,
            &[(alice_prof.id, alice.public_keys(), spk2_max)],
        )
        .unwrap();
        assert!(matches!(
            storage.epochs().propose_epoch_cas(prop_active_ok),
            Ok(EpochCasOutcome::Confirmed(_))
        ));

        // Atomic ban + revoke: register Bob, ban him, and verify both token and password logins fail.
        let bob = HybridUserIdentity::generate().unwrap();
        let (_, bob_spk) = generate_signed_prekey(&bob, 1, now).unwrap();
        let invite = storage.users().get_invite_code().unwrap();
        let bob_reg = sign_auth_proof(&bob, &[2u8; 32], "register:bob");
        let (bob_prof, bob_tok, _) = storage
            .users()
            .register_user(
                "bob",
                "Bob",
                "StrongPass!2",
                &invite,
                false,
                [90, 200, 120],
                &bob.public_keys(),
                &bob_spk,
                &[2u8; 32],
                &bob_reg,
            )
            .unwrap();
        storage
            .users()
            .ban_and_revoke_user_authorized(bob_prof.id, Role::Owner, "Alice", "atomic test")
            .unwrap();
        let bob_tok_proof = sign_auth_proof(&bob, &[3u8; 32], "token:bob");
        assert!(
            storage
                .users()
                .login_token_signed(bob_tok.as_bytes(), &[3u8; 32], &bob_tok_proof)
                .is_err()
        );
        let bob_pw_proof = sign_auth_proof(&bob, &[4u8; 32], "login:bob");
        assert!(
            storage
                .users()
                .login_password_signed("bob", "StrongPass!2", &[4u8; 32], &bob_pw_proof)
                .is_err()
        );
        // Active login admissibility rejects banned accounts and superseded tokens.
        assert!(
            storage
                .users()
                .verify_active_login_admissible(bob_prof.id, bob_tok.as_bytes())
                .is_err()
        );
        assert!(
            storage
                .users()
                .verify_active_login_admissible(alice_prof.id, tok.as_bytes())
                .is_ok()
        );
        assert!(
            storage
                .users()
                .verify_active_login_admissible(alice_prof.id, &[0xAAu8; 32])
                .is_err()
        );
        drop(storage);

        // Corrupt 2-byte and v0 `schema_version` must return clear corruption errors, not "v0 is newer".
        let bad_db_path = dir.join("corrupt.redb");
        let bad_db = Database::create(&bad_db_path).unwrap();
        {
            let wtx = bad_db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(META_TABLE).unwrap();
                meta.insert("schema_version", [9u8, 0u8].as_slice())
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let err = ensure_migrated_and_seeded(&bad_db, "Bad").unwrap_err();
        assert!(err.contains("corrupted"), "unexpected error: {err}");
        {
            let wtx = bad_db.begin_write().unwrap();
            {
                let mut meta = wtx.open_table(META_TABLE).unwrap();
                meta.insert("schema_version", 0u32.to_le_bytes().as_slice())
                    .unwrap();
            }
            wtx.commit().unwrap();
        }
        let err_v0 = ensure_migrated_and_seeded(&bad_db, "Bad").unwrap_err();
        assert!(
            err_v0.contains("corrupted"),
            "unexpected v0 error: {err_v0}"
        );
        drop(bad_db);
        let _ = fs::remove_dir_all(&dir);
    }
}
