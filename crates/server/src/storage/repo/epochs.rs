use crate::storage::schema::{
    BANNED_USERS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE,
    StoredUser, USER_BUNDLES_TABLE, USERS_TABLE, encode_row, now_unix_ms,
};
use cescord_crypto::group_keys::{group_proposal_hash, verify_epoch_proposal_signature};
use cescord_proto::codec::validate_v9_epoch_proposal;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EpochId, GroupEpochProposal, MAX_MEMBERS_PER_EPOCH, Role,
    SignedGroupEpoch, UserPublicBundle,
};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::{BTreeSet, HashSet};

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
    /// role/ban anti-lockout invariants, channel existence/membership, and CAS `expected -> new`.
    pub fn propose_epoch_cas(
        &self,
        proposal: GroupEpochProposal,
    ) -> Result<EpochCasOutcome, String> {
        validate_v9_epoch_proposal(&proposal).map_err(|e| e.to_string())?;

        // Phase 1 (read-only): validate membership, bans, and CPU-heavy ML-DSA-65 signature
        // OUTSIDE the global `redb` write transaction lock.
        let proposed_members = {
            let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
            let channels = read_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(proposal.channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found for epoch rotation.".to_string())?;
            let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            if !ch.allows_user(proposal.proposer_id) {
                return Err("Proposer does not have access to this channel.".into());
            }

            let users_tbl = read_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let banned_tbl = read_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;

            if banned_tbl
                .get(proposal.proposer_id)
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err("Banned accounts cannot propose epoch rotations.".into());
            }
            if users_tbl
                .get(proposal.proposer_id)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return Err("Epoch proposer account does not exist.".into());
            }

            let mut proposed_members = HashSet::with_capacity(proposal.envelopes.len());
            for env in &proposal.envelopes {
                if !proposed_members.insert(env.recipient_id) {
                    return Err("Duplicate recipient_id in epoch proposal.".into());
                }
                if !ch.allows_user(env.recipient_id) {
                    return Err("Epoch proposal includes a non-DM participant.".into());
                }
                if users_tbl
                    .get(env.recipient_id)
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    return Err("Epoch recipient account does not exist.".into());
                }
                if banned_tbl
                    .get(env.recipient_id)
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    return Err("Epoch proposal cannot include a banned user.".into());
                }
            }
            if !proposed_members.contains(&proposal.proposer_id) {
                return Err("Proposer must include themselves in the epoch roster.".into());
            }

            let proposer_bundle: UserPublicBundle = {
                let bundles = read_txn
                    .open_table(USER_BUNDLES_TABLE)
                    .map_err(|e| e.to_string())?;
                let raw = bundles
                    .get(proposal.proposer_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Proposer public key bundle not found.".to_string())?;
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
            };
            verify_epoch_proposal_signature(&proposal, &proposer_bundle.keys)
                .map_err(|e| e.to_string())?;
            proposed_members
        };

        // Phase 2 (write tx): re-verify channel existence, live proposer role, bans, and commit CAS.
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(proposal.channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel was deleted during epoch rotation.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(proposal.proposer_id) {
            return Err("Proposer no longer has access to this channel.".into());
        }

        let users_tbl = write_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let bundles_tbl = write_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let banned_tbl = write_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        if banned_tbl
            .get(proposal.proposer_id)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("Banned accounts cannot propose epoch rotations.".into());
        }
        let live_proposer: StoredUser = {
            let raw = users_tbl
                .get(proposal.proposer_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Epoch proposer account no longer exists.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        for &uid in &proposed_members {
            if banned_tbl.get(uid).map_err(|e| e.to_string())?.is_some() {
                return Err("Epoch proposal cannot include a banned user.".into());
            }
        }

        let mut active_tbl = write_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;
        let mut epochs_tbl = write_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;

        let current_epoch = active_tbl
            .get(proposal.channel_id)
            .map_err(|e| e.to_string())?
            .map(|g| g.value())
            .unwrap_or(0);

        if current_epoch != proposal.expected_prev_epoch {
            if current_epoch == 0 {
                return Err(
                    "Channel has no active epoch yet (expected_prev_epoch must be 0).".into(),
                );
            }
            let active_raw = epochs_tbl
                .get((proposal.channel_id, current_epoch))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Active epoch row missing from database.".to_string())?;
            let active: SignedGroupEpoch =
                postcard::from_bytes(active_raw.value()).map_err(|e| e.to_string())?;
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
                for entry in users_tbl.iter().map_err(|e| e.to_string())? {
                    let (uid_g, u_raw) = entry.map_err(|e| e.to_string())?;
                    let uid = uid_g.value();
                    if banned_tbl.get(uid).map_err(|e| e.to_string())?.is_some() {
                        continue;
                    }
                    let has_prekey = bundles_tbl
                        .get(uid)
                        .map_err(|e| e.to_string())?
                        .and_then(|g| postcard::from_bytes::<UserPublicBundle>(g.value()).ok())
                        .is_some_and(|b| b.signed_prekey.is_some());
                    if !has_prekey {
                        continue;
                    }
                    let u: StoredUser =
                        postcard::from_bytes(u_raw.value()).map_err(|e| e.to_string())?;
                    if u.role == Role::Owner && !proposed_members.contains(&uid) {
                        return Err(
                            "Owner cannot be excluded when creating the initial channel epoch."
                                .into(),
                        );
                    }
                    if !is_mod {
                        required_count += 1;
                        if required_count <= MAX_MEMBERS_PER_EPOCH
                            && !proposed_members.contains(&uid)
                        {
                            return Err(
                                "Members cannot exclude active peers when creating the initial channel epoch."
                                    .into(),
                            );
                        }
                    }
                }
            }
        } else {
            let active_raw = epochs_tbl
                .get((proposal.channel_id, current_epoch))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Active epoch row missing for chain verification.".to_string())?;
            let active: SignedGroupEpoch =
                postcard::from_bytes(active_raw.value()).map_err(|e| e.to_string())?;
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
                    if banned_tbl
                        .get(prev_uid)
                        .map_err(|e| e.to_string())?
                        .is_some()
                    {
                        continue;
                    }
                    let Some(u_raw) = users_tbl.get(prev_uid).map_err(|e| e.to_string())? else {
                        continue;
                    };
                    let prev_user: StoredUser =
                        postcard::from_bytes(u_raw.value()).map_err(|e| e.to_string())?;
                    if prev_user.role == Role::Owner {
                        return Err("Owner cannot be removed from a channel key rotation.".into());
                    }
                    if !is_mod {
                        return Err(
                            "Only Owner or Moderator can remove active members during key rotation."
                                .into(),
                        );
                    }
                }
            }
        }

        drop(users_tbl);
        drop(bundles_tbl);
        drop(banned_tbl);

        let signed = SignedGroupEpoch {
            confirmed_at_ms: now_unix_ms(),
            proposal,
        };
        let cid = signed.proposal.channel_id;
        let ep = signed.proposal.new_epoch;
        let encoded = encode_row(&signed)?;
        epochs_tbl
            .insert((cid, ep), encoded.as_slice())
            .map_err(|e| e.to_string())?;
        active_tbl.insert(cid, ep).map_err(|e| e.to_string())?;
        drop(epochs_tbl);
        drop(active_tbl);
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(EpochCasOutcome::Confirmed(signed))
    }

    pub fn latest_channel_epoch_id(
        &self,
        channel_id: ChannelId,
    ) -> Result<Option<EpochId>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let active_tbl = read_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;
        Ok(active_tbl
            .get(channel_id)
            .map_err(|e| e.to_string())?
            .map(|g| g.value()))
    }

    pub fn latest_channel_epoch(
        &self,
        channel_id: ChannelId,
    ) -> Result<Option<SignedGroupEpoch>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let active_tbl = read_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(ep_guard) = active_tbl.get(channel_id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let ep = ep_guard.value();
        let epochs_tbl = read_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = epochs_tbl
            .get((channel_id, ep))
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let signed: SignedGroupEpoch =
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(signed))
    }

    pub fn load_specific_epochs(
        &self,
        channel_id: ChannelId,
        epoch_ids: &BTreeSet<EpochId>,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        self.load_specific_epochs_byte_bounded(channel_id, epoch_ids, usize::MAX)
    }

    pub fn load_specific_epochs_byte_bounded(
        &self,
        channel_id: ChannelId,
        epoch_ids: &BTreeSet<EpochId>,
        max_bytes: usize,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        if epoch_ids.is_empty() {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let epochs_tbl = read_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for &ep in epoch_ids.iter().rev() {
            if let Some(raw) = epochs_tbl
                .get((channel_id, ep))
                .map_err(|e| e.to_string())?
            {
                let row_len = raw.value().len() + 32;
                if !out.is_empty() && total_bytes.saturating_add(row_len) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(row_len);
                out.push(postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?);
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn load_channel_epochs(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        self.load_channel_epochs_bounded(channel_id, from_epoch, usize::MAX)
    }

    pub fn load_channel_epochs_bounded(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
        max_count: usize,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        self.load_channel_epochs_byte_bounded(channel_id, from_epoch, usize::MAX, max_count)
    }

    pub fn load_channel_epochs_byte_bounded(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
        max_bytes: usize,
        max_count: usize,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let epochs_tbl = read_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let range = epochs_tbl
            .range((channel_id, from_epoch)..=(channel_id, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for entry in range.take(max_count.max(1)) {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let row_len = val.value().len() + 32;
            if !out.is_empty() && total_bytes.saturating_add(row_len) > max_bytes {
                break;
            }
            total_bytes = total_bytes.saturating_add(row_len);
            out.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn load_epochs_for_channels(
        &self,
        channel_ids: &[ChannelId],
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let epochs_tbl = read_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for &cid in channel_ids {
            let range = epochs_tbl
                .range((cid, 0)..=(cid, u64::MAX))
                .map_err(|e| e.to_string())?;
            for entry in range {
                let (_, val) = entry.map_err(|e| e.to_string())?;
                out.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
            }
        }
        Ok(out)
    }
}
