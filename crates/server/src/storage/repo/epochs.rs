use crate::storage::schema::{
    CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE, USER_BUNDLES_TABLE,
    now_unix_ms,
};
use cescord_crypto::group_keys::{group_proposal_hash, verify_epoch_proposal_signature};
use cescord_proto::{
    ChannelId, ChannelInfo, EpochId, GroupEpochProposal, SignedGroupEpoch, UserPublicBundle,
};
use redb::{Database, ReadableDatabase, ReadableTable};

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
    /// channel membership, and Compare-And-Swap `expected_prev_epoch -> new_epoch`.
    pub fn propose_epoch_cas(
        &self,
        proposal: GroupEpochProposal,
    ) -> Result<EpochCasOutcome, String> {
        if proposal.new_epoch != proposal.expected_prev_epoch.saturating_add(1) {
            return Err("Nomor epoch harus meningkat +1.".into());
        }

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(proposal.channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel tidak ditemukan untuk rotasi epoch.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(proposal.proposer_id) {
            return Err("Pengusul epoch tidak memiliki akses ke channel ini.".into());
        }
        for env in &proposal.envelopes {
            if !ch.allows_user(env.recipient_id) {
                return Err(
                    "Proposal epoch mencoba membungkus kunci untuk user non-anggota DM.".into(),
                );
            }
        }

        let proposer_bundle: UserPublicBundle = {
            let bundles = write_txn
                .open_table(USER_BUNDLES_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = bundles
                .get(proposal.proposer_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Bundle kunci publik pengusul tidak terdaftar.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        verify_epoch_proposal_signature(&proposal, &proposer_bundle.keys)?;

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
        }

        let signed = SignedGroupEpoch {
            confirmed_at_ms: now_unix_ms(),
            proposal,
        };
        let cid = signed.proposal.channel_id;
        let ep = signed.proposal.new_epoch;
        epochs_tbl
            .insert(
                (cid, ep),
                postcard::to_allocvec(&signed).unwrap().as_slice(),
            )
            .map_err(|e| e.to_string())?;
        active_tbl.insert(cid, ep).map_err(|e| e.to_string())?;
        drop(epochs_tbl);
        drop(active_tbl);
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(EpochCasOutcome::Confirmed(signed))
    }

    pub fn load_channel_epochs(
        &self,
        channel_id: ChannelId,
        from_epoch: EpochId,
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let epochs_tbl = read_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let range = epochs_tbl
            .range((channel_id, from_epoch)..=(channel_id, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in range {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            out.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn load_epochs_for_channels(
        &self,
        channel_ids: &[ChannelId],
    ) -> Result<Vec<SignedGroupEpoch>, String> {
        let mut out = Vec::new();
        for &cid in channel_ids {
            out.extend(self.load_channel_epochs(cid, 1)?);
        }
        Ok(out)
    }
}
