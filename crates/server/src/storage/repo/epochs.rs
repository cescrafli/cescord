use crate::storage::schema::{
    BANNED_USERS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE,
    StoredUser, USER_BUNDLES_TABLE, USERS_TABLE, encode_row, now_unix_ms,
};
use cescord_crypto::group_keys::{group_proposal_hash, verify_epoch_proposal_signature};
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
    /// role/ban anti-lockout invariants, channel membership, and CAS `expected_prev_epoch -> new_epoch`.
    pub fn propose_epoch_cas(
        &self,
        proposal: GroupEpochProposal,
    ) -> Result<EpochCasOutcome, String> {
        if proposal.expected_prev_epoch.checked_add(1) != Some(proposal.new_epoch) {
            return Err("Nomor epoch harus meningkat tepat +1 tanpa overflow.".into());
        }
        if proposal.envelopes.is_empty() || proposal.envelopes.len() > MAX_MEMBERS_PER_EPOCH {
            return Err("Jumlah penerima epoch di luar batas.".into());
        }

        // Phase 1 (read-only): validate membership, bans, and CPU-heavy ML-DSA-65 signature
        // OUTSIDE the global `redb` write transaction lock.
        let (ch, proposer_user, proposed_members) = {
            let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
            let channels = read_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(proposal.channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel tidak ditemukan untuk rotasi epoch.".to_string())?;
            let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            if !ch.allows_user(proposal.proposer_id) {
                return Err("Pengusul epoch tidak memiliki akses ke channel ini.".into());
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
                return Err("Akun yang diblokir tidak boleh mengusulkan rotasi epoch.".into());
            }
            let proposer_user: StoredUser = {
                let raw = users_tbl
                    .get(proposal.proposer_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Pengusul epoch tidak terdaftar.".to_string())?;
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
            };

            let mut proposed_members = HashSet::with_capacity(proposal.envelopes.len());
            for env in &proposal.envelopes {
                if !proposed_members.insert(env.recipient_id) {
                    return Err("Duplikat recipient_id di dalam proposal epoch.".into());
                }
                if !ch.allows_user(env.recipient_id) {
                    return Err(
                        "Proposal epoch mencoba membungkus kunci untuk user non-anggota DM.".into(),
                    );
                }
                if users_tbl
                    .get(env.recipient_id)
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    return Err("Penerima kunci epoch tidak terdaftar di server.".into());
                }
                if banned_tbl
                    .get(env.recipient_id)
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    return Err(
                        "Proposal epoch tidak boleh menyertakan pengguna yang diblokir.".into(),
                    );
                }
            }
            if !proposed_members.contains(&proposal.proposer_id) {
                return Err("Pengusul wajib menyertakan dirinya sendiri di dalam epoch.".into());
            }

            let proposer_bundle: UserPublicBundle = {
                let bundles = read_txn
                    .open_table(USER_BUNDLES_TABLE)
                    .map_err(|e| e.to_string())?;
                let raw = bundles
                    .get(proposal.proposer_id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Bundle kunci publik pengusul tidak terdaftar.".to_string())?;
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
            };
            verify_epoch_proposal_signature(&proposal, &proposer_bundle.keys)?;
            (ch, proposer_user, proposed_members)
        };

        // Phase 2 (write tx): re-check live bans/owners and atomically commit CAS `expected -> new`.
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let users_tbl = write_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let banned_tbl = write_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        if banned_tbl
            .get(proposal.proposer_id)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("Akun yang diblokir tidak boleh mengusulkan rotasi epoch.".into());
        }
        for &uid in &proposed_members {
            if banned_tbl.get(uid).map_err(|e| e.to_string())?.is_some() {
                return Err(
                    "Proposal epoch tidak boleh menyertakan pengguna yang diblokir.".into(),
                );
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
                    "Channel belum memiliki epoch aktif (wajib mulai dari expected_prev_epoch = 0)."
                        .into(),
                );
            }
            let active_raw = epochs_tbl
                .get((proposal.channel_id, current_epoch))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Epoch aktif hilang dari tabel.".to_string())?;
            let active: SignedGroupEpoch =
                postcard::from_bytes(active_raw.value()).map_err(|e| e.to_string())?;
            return Ok(EpochCasOutcome::Collision(active));
        }

        if current_epoch == 0 {
            if proposal.prev_epoch_hash != [0u8; 32] {
                return Ok(EpochCasOutcome::ChainMismatch(
                    "Epoch 1 wajib memiliki prev_epoch_hash nol.".into(),
                ));
            }
            // Prevent locking out Owner (even by Hansip) or active members (by Warga) on genesis Epoch 1.
            if ch.kind != ChannelKind::DirectMessage {
                let is_mod = proposer_user.role.can_moderate_messages();
                let mut required_count = 0usize;
                for entry in users_tbl.iter().map_err(|e| e.to_string())? {
                    let (uid_g, u_raw) = entry.map_err(|e| e.to_string())?;
                    let uid = uid_g.value();
                    if banned_tbl.get(uid).map_err(|e| e.to_string())?.is_some() {
                        continue;
                    }
                    let u: StoredUser =
                        postcard::from_bytes(u_raw.value()).map_err(|e| e.to_string())?;
                    if u.role == Role::KetuaTongkrongan && !proposed_members.contains(&uid) {
                        return Err(
                            "Tidak diizinkan mengeluarkan Ketua Tongkrongan saat membuat epoch awal channel."
                                .into(),
                        );
                    }
                    if !is_mod {
                        required_count += 1;
                        if required_count <= MAX_MEMBERS_PER_EPOCH
                            && !proposed_members.contains(&uid)
                        {
                            return Err(
                                "Warga tidak diizinkan mengecualikan anggota aktif saat membuat epoch awal channel."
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
                .ok_or_else(|| "Epoch aktif hilang untuk verifikasi rantai.".to_string())?;
            let active: SignedGroupEpoch =
                postcard::from_bytes(active_raw.value()).map_err(|e| e.to_string())?;
            let expected_hash = group_proposal_hash(&active.proposal);
            if proposal.prev_epoch_hash != expected_hash {
                return Ok(EpochCasOutcome::ChainMismatch(
                    "prev_epoch_hash tidak cocok dengan hash epoch aktif sebelumnya.".into(),
                ));
            }

            // Anti-lockout invariant on guild channels:
            // - `Warga` cannot drop any non-banned member from the previous epoch.
            // - Nobody can drop a non-banned `KetuaTongkrongan` from the previous epoch.
            if ch.kind != ChannelKind::DirectMessage {
                let is_mod = proposer_user.role.can_moderate_messages();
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
                    if prev_user.role == Role::KetuaTongkrongan {
                        return Err(
                            "Tidak diizinkan mengeluarkan Ketua Tongkrongan dari rotasi kunci channel."
                                .into(),
                        );
                    }
                    if !is_mod {
                        return Err(
                            "Hanya Moderator/Owner yang boleh mengeluarkan anggota aktif dari rotasi kunci."
                                .into(),
                        );
                    }
                }
            }
        }

        drop(users_tbl);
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

    /// Loads specific historical epochs from newest downward up to `max_bytes`, preserving ascending output
    /// and always returning at least 1 epoch when `epoch_ids` resolves to stored rows.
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

    /// Loads epochs starting from `from_epoch`, stopping cleanly at `max_bytes` (always returning >= 1).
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
