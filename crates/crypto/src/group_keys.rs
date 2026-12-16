use crate::auth::random_bytes;
use crate::identity::{
    HybridUserIdentity, user_bundle_fingerprint, validate_public_identity_keys,
    verify_user_hybrid_signature,
};
use blake3::Hasher;
use cescord_proto::codec::validate_epoch_proposal;
use cescord_proto::{
    ChannelId, EpochId, GroupEpochProposal, MAX_MEMBERS_PER_EPOCH, PublicIdentityKeys, UserId,
    WrappedMemberKey,
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use ml_kem::{
    Ciphertext, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Encapsulate},
};
use std::collections::{HashMap, HashSet};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DOMAIN_GROUP_WRAP: &str = "CesCord-v3-GroupKeyWrap-X25519-MLKEM768";
const DOMAIN_GROUP_PROP: &str = "CesCord-v3-GroupEpochProposal-Sig";
const DOMAIN_ROSTER: &str = "CesCord-v3-ChannelRoster";

/// End-to-End Encrypted channel symmetric key material bound to `(channel_id, epoch)`.
/// Never known by the CesCord server.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelEpochKey {
    pub channel_id: ChannelId,
    pub epoch: EpochId,
    secret: [u8; 32],
}

impl ChannelEpochKey {
    pub fn from_raw(channel_id: ChannelId, epoch: EpochId, secret: [u8; 32]) -> Self {
        Self {
            channel_id,
            epoch,
            secret,
        }
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut h = Hasher::new_derive_key("CesCord-v3-EpochDigest");
        h.update(&self.channel_id.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&self.secret);
        *h.finalize().as_bytes()
    }

    /// Derives isolated 256-bit sender key bound strictly to `(epoch_key, sender_id, sender_instance_id)`.
    pub fn derive_sender_key(
        &self,
        domain: &str,
        sender_id: UserId,
        sender_instance_id: u64,
    ) -> Zeroizing<[u8; 32]> {
        let mut h = Hasher::new_derive_key(domain);
        h.update(&self.secret);
        h.update(&self.channel_id.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&sender_id.to_le_bytes());
        h.update(&sender_instance_id.to_le_bytes());
        Zeroizing::new(*h.finalize().as_bytes())
    }
}

/// Computes canonical deterministic hash of sorted `(recipient_id, recipient_fp)` pairs.
pub fn compute_roster_hash(recipients: &[(UserId, [u8; 32])]) -> [u8; 32] {
    let mut sorted = recipients.to_vec();
    sorted.sort_by_key(|(uid, _)| *uid);
    let mut h = Hasher::new_derive_key(DOMAIN_ROSTER);
    h.update(&(sorted.len() as u32).to_le_bytes());
    for (uid, fp) in sorted {
        h.update(&uid.to_le_bytes());
        h.update(&fp);
    }
    *h.finalize().as_bytes()
}

fn wrap_aad(
    channel_id: ChannelId,
    epoch: EpochId,
    proposer_id: UserId,
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(&channel_id.to_le_bytes());
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(&proposer_id.to_le_bytes());
    aad.extend_from_slice(&recipient_id.to_le_bytes());
    aad.extend_from_slice(recipient_fp);
    aad
}

fn combine_wrap_key(
    ss_classic: &[u8; 32],
    ss_pqc: &[u8; 32],
    sender_epk: &[u8; 32],
    mlkem_ct: &[u8],
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = Hasher::new_derive_key(DOMAIN_GROUP_WRAP);
    h.update(ss_classic);
    h.update(ss_pqc);
    h.update(sender_epk);
    h.update(&(mlkem_ct.len() as u32).to_le_bytes());
    h.update(mlkem_ct);
    h.update(aad);
    Zeroizing::new(*h.finalize().as_bytes())
}

fn wrap_nonce(epoch: EpochId) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&epoch.to_le_bytes());
    Nonce::from(bytes)
}

fn proposal_signing_digest(prop: &GroupEpochProposal) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_GROUP_PROP);
    h.update(&prop.channel_id.to_le_bytes());
    h.update(&prop.expected_prev_epoch.to_le_bytes());
    h.update(&prop.prev_epoch_hash);
    h.update(&prop.new_epoch.to_le_bytes());
    h.update(&prop.proposer_id.to_le_bytes());
    h.update(&prop.proposer_fp);
    h.update(&prop.roster_hash);
    h.update(&(prop.envelopes.len() as u32).to_le_bytes());
    for env in &prop.envelopes {
        h.update(&env.recipient_id.to_le_bytes());
        h.update(&env.recipient_fp);
        h.update(&env.sender_x25519_epk);
        h.update(&(env.mlkem768_ct.len() as u32).to_le_bytes());
        h.update(&env.mlkem768_ct);
        h.update(&(env.wrapped_epoch_secret.len() as u32).to_le_bytes());
        h.update(&env.wrapped_epoch_secret);
    }
    *h.finalize().as_bytes()
}

/// Canonical cryptographic digest of a confirmed `GroupEpochProposal` for anti-equivocation hash chaining.
pub fn group_proposal_hash(prop: &GroupEpochProposal) -> [u8; 32] {
    let body = proposal_signing_digest(prop);
    let mut h = Hasher::new_derive_key("CesCord-v4-EpochChainHash");
    h.update(&body);
    h.update(&(prop.ed25519_sig.len() as u32).to_le_bytes());
    h.update(&prop.ed25519_sig);
    h.update(&(prop.mldsa65_sig.len() as u32).to_le_bytes());
    h.update(&prop.mldsa65_sig);
    *h.finalize().as_bytes()
}

/// Generates a fresh 256-bit `ChannelEpochKey`, wraps it via Hybrid KEM (`X25519 + ML-KEM-768`)
/// for every authorized recipient, binds it to `prev_epoch_hash`, and dual-signs with `Ed25519 + ML-DSA-65`.
pub fn create_epoch_proposal(
    proposer: &HybridUserIdentity,
    proposer_id: UserId,
    channel_id: ChannelId,
    expected_prev_epoch: EpochId,
    prev_epoch_hash: [u8; 32],
    new_epoch: EpochId,
    recipients: &[(UserId, PublicIdentityKeys)],
) -> Result<(ChannelEpochKey, GroupEpochProposal), String> {
    if expected_prev_epoch.checked_add(1) != Some(new_epoch) {
        return Err("Epoch baru harus berurutan (+1 dari epoch sebelumnya tanpa overflow).".into());
    }
    if (expected_prev_epoch == 0 && prev_epoch_hash != [0u8; 32])
        || (expected_prev_epoch > 0 && prev_epoch_hash == [0u8; 32])
    {
        return Err("prev_epoch_hash tidak konsisten dengan nomor expected_prev_epoch.".into());
    }
    if recipients.is_empty() || recipients.len() > MAX_MEMBERS_PER_EPOCH {
        return Err("Daftar penerima kunci grup kosong atau melebihi batas.".into());
    }

    let secret = random_bytes::<32>()?;
    let epoch_key = ChannelEpochKey::from_raw(channel_id, new_epoch, secret);

    let mut seen = HashSet::new();
    let mut roster_pairs = Vec::with_capacity(recipients.len());
    let mut envelopes = Vec::with_capacity(recipients.len());

    for (uid, r_keys) in recipients {
        if !seen.insert(*uid) {
            return Err(format!("Duplikat UID {uid} dalam proposal roster."));
        }
        validate_public_identity_keys(r_keys)?;
        let recipient_fp = user_bundle_fingerprint(r_keys);
        roster_pairs.push((*uid, recipient_fp));

        let sender_epk_sk = EphemeralSecret::random();
        let sender_epk = X25519PublicKey::from(&sender_epk_sk).to_bytes();
        let recv_x25519_pk = X25519PublicKey::from(r_keys.x25519_pk);
        let shared = sender_epk_sk.diffie_hellman(&recv_x25519_pk);
        if !shared.was_contributory() {
            return Err(format!("X25519 shared secret nol untuk penerima #{uid}."));
        }
        let ss_classic = Zeroizing::new(*shared.as_bytes());

        let ek_arr =
            ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(r_keys.mlkem768_ek.as_slice())
                .map_err(|_| "Panjang kunci ML-KEM-768 penerima tidak valid.".to_string())?;
        let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| "Kunci ML-KEM-768 penerima ditolak FIPS 203.".to_string())?;
        let (mlkem_ct, ss_pqc_arr) = mlkem_ek.encapsulate();
        let mut ss_pqc = Zeroizing::new([0u8; 32]);
        ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

        let aad = wrap_aad(channel_id, new_epoch, proposer_id, *uid, &recipient_fp);
        let wrap_key =
            combine_wrap_key(&ss_classic, &ss_pqc, &sender_epk, mlkem_ct.as_slice(), &aad);
        let wrapped_epoch_secret = ChaCha20Poly1305::new((&*wrap_key).into())
            .encrypt(
                &wrap_nonce(new_epoch),
                Payload {
                    msg: &epoch_key.secret,
                    aad: &aad,
                },
            )
            .map_err(|_| "Gagal membungkus kunci epoch grup.".to_string())?;

        envelopes.push(WrappedMemberKey {
            recipient_id: *uid,
            recipient_fp,
            sender_x25519_epk: sender_epk,
            mlkem768_ct: mlkem_ct.as_slice().to_vec(),
            wrapped_epoch_secret,
        });
    }

    let mut proposal = GroupEpochProposal {
        channel_id,
        expected_prev_epoch,
        prev_epoch_hash,
        new_epoch,
        proposer_id,
        proposer_fp: proposer.fingerprint(),
        roster_hash: compute_roster_hash(&roster_pairs),
        envelopes,
        ed25519_sig: Vec::new(),
        mldsa65_sig: Vec::new(),
    };
    let digest = proposal_signing_digest(&proposal);
    let (ed_sig, pq_sig) = proposer.sign_hybrid(&digest);
    proposal.ed25519_sig = ed_sig;
    proposal.mldsa65_sig = pq_sig;

    Ok((epoch_key, proposal))
}

/// Validates proposal dual-signature, chain linkage invariant, envelope uniqueness, & roster binding.
pub fn verify_epoch_proposal_signature(
    proposal: &GroupEpochProposal,
    proposer_keys: &PublicIdentityKeys,
) -> Result<(), String> {
    validate_epoch_proposal(proposal)?;
    if (proposal.expected_prev_epoch == 0 && proposal.prev_epoch_hash != [0u8; 32])
        || (proposal.expected_prev_epoch > 0 && proposal.prev_epoch_hash == [0u8; 32])
    {
        return Err("Rantai prev_epoch_hash pada proposal tidak valid.".into());
    }
    if user_bundle_fingerprint(proposer_keys) != proposal.proposer_fp {
        return Err("Fingerprint pengusul proposal epoch tidak cocok dengan bundle kunci.".into());
    }
    let roster_pairs: Vec<(UserId, [u8; 32])> = proposal
        .envelopes
        .iter()
        .map(|e| (e.recipient_id, e.recipient_fp))
        .collect();
    if compute_roster_hash(&roster_pairs) != proposal.roster_hash {
        return Err("Roster hash pada proposal epoch tidak cocok dengan amplop penerima.".into());
    }
    let digest = proposal_signing_digest(proposal);
    verify_user_hybrid_signature(
        proposer_keys,
        &digest,
        &proposal.ed25519_sig,
        &proposal.mldsa65_sig,
    )
}

/// Verifies `proposal` dual-signature, matches recipient key, decapsulates X25519 + ML-KEM-768,
/// and recovers the `ChannelEpochKey` if this member was included in the authorized roster.
pub fn open_epoch_proposal(
    recipient: &HybridUserIdentity,
    recipient_id: UserId,
    proposal: &GroupEpochProposal,
    proposer_keys: &PublicIdentityKeys,
) -> Result<ChannelEpochKey, String> {
    verify_epoch_proposal_signature(proposal, proposer_keys)?;

    let my_fp = recipient.fingerprint();
    let env = proposal
        .envelopes
        .iter()
        .find(|e| e.recipient_id == recipient_id && e.recipient_fp == my_fp)
        .ok_or_else(|| {
            "Anda tidak termasuk dalam amplop penerima epoch ini (atau di-kick).".to_string()
        })?;

    let static_x = recipient.x25519_secret();
    let sender_epk = X25519PublicKey::from(env.sender_x25519_epk);
    let shared = static_x.diffie_hellman(&sender_epk);
    if !shared.was_contributory() {
        return Err("X25519 shared secret nol saat membuka kunci epoch.".into());
    }
    let ss_classic = Zeroizing::new(*shared.as_bytes());

    let ct = Ciphertext::<MlKem768>::try_from(env.mlkem768_ct.as_slice())
        .map_err(|_| "Panjang ciphertext ML-KEM-768 amplop tidak valid.".to_string())?;
    let dk = recipient.mlkem_decapsulation_key();
    let ss_pqc_arr = dk.decapsulate(&ct);
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

    let aad = wrap_aad(
        proposal.channel_id,
        proposal.new_epoch,
        proposal.proposer_id,
        recipient_id,
        &my_fp,
    );
    let wrap_key = combine_wrap_key(
        &ss_classic,
        &ss_pqc,
        &env.sender_x25519_epk,
        &env.mlkem768_ct,
        &aad,
    );
    let plain_secret = Zeroizing::new(
        ChaCha20Poly1305::new((&*wrap_key).into())
            .decrypt(
                &wrap_nonce(proposal.new_epoch),
                Payload {
                    msg: &env.wrapped_epoch_secret,
                    aad: &aad,
                },
            )
            .map_err(|_| "Autentikasi/dekripsi kunci epoch grup gagal.".to_string())?,
    );
    if plain_secret.len() != 32 {
        return Err("Panjang secret kunci epoch bukan 32 byte.".into());
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&plain_secret);
    Ok(ChannelEpochKey::from_raw(
        proposal.channel_id,
        proposal.new_epoch,
        secret,
    ))
}

/// Sliding 128-sequence bitmap replay detector committed only after signature + AEAD verification.
#[derive(Clone, Default)]
pub struct ReplayWindow {
    max_seq: u64,
    bitmap: u128,
    initialized: bool,
}

impl ReplayWindow {
    pub fn check_candidate(&self, seq: u64) -> bool {
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 128 {
            return false;
        }
        (self.bitmap & (1u128 << diff)) == 0
    }

    pub fn commit(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 128 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
        } else {
            let diff = self.max_seq - seq;
            if diff < 128 {
                self.bitmap |= 1u128 << diff;
            }
        }
    }
}

/// Hard cap per `(channel_id, epoch, sender_id)` preventing unauthenticated `sender_instance_id` memory exhaustion.
pub const MAX_INSTANCES_PER_SENDER_EPOCH: usize = 4;

pub type ReplayMap = HashMap<(ChannelId, EpochId, UserId, u64), ReplayWindow>;

pub fn check_replay_map(
    map: &ReplayMap,
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
) -> bool {
    map.get(&(channel_id, epoch, sender_id, sender_instance_id))
        .is_none_or(|rw| rw.check_candidate(seq))
}

pub fn commit_replay_map(
    map: &mut ReplayMap,
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
) {
    let key = (channel_id, epoch, sender_id, sender_instance_id);
    if !map.contains_key(&key) {
        let same_sender_count = map
            .keys()
            .filter(|(c, e, s, _)| *c == channel_id && *e == epoch && *s == sender_id)
            .count();
        if same_sender_count >= MAX_INSTANCES_PER_SENDER_EPOCH
            && let Some(evict_key) = map
                .iter()
                .filter(|((c, e, s, _), _)| *c == channel_id && *e == epoch && *s == sender_id)
                .min_by_key(|(_, rw)| rw.max_seq)
                .map(|(k, _)| *k)
        {
            map.remove(&evict_key);
        }
    }
    map.entry(key).or_default().commit(seq);
}

/// Client-side E2EE keyring managing active & historical `ChannelEpochKey`s, post-kick epoch floors,
/// fresh per-session `sender_instance_id`, and bounded replay windows.
pub struct ChannelKeyring {
    sender_instance_id: u64,
    keys: HashMap<(ChannelId, EpochId), ChannelEpochKey>,
    active_epoch: HashMap<ChannelId, EpochId>,
    min_live_epoch: HashMap<ChannelId, EpochId>,
    tx_text_seq: HashMap<(ChannelId, EpochId), u64>,
    tx_voice_seq: HashMap<(ChannelId, EpochId), u64>,
    live_text_replay: ReplayMap,
    live_voice_replay: ReplayMap,
}

impl Default for ChannelKeyring {
    fn default() -> Self {
        Self::new().expect("OS CSPRNG gagal saat menginisialisasi ChannelKeyring")
    }
}

impl ChannelKeyring {
    pub fn new() -> Result<Self, String> {
        let buf = crate::identity::csprng_bytes::<8>()?;
        Ok(Self {
            sender_instance_id: u64::from_le_bytes(buf),
            keys: HashMap::new(),
            active_epoch: HashMap::new(),
            min_live_epoch: HashMap::new(),
            tx_text_seq: HashMap::new(),
            tx_voice_seq: HashMap::new(),
            live_text_replay: HashMap::new(),
            live_voice_replay: HashMap::new(),
        })
    }
    pub fn sender_instance_id(&self) -> u64 {
        self.sender_instance_id
    }

    pub fn insert_epoch(&mut self, key: ChannelEpochKey) {
        let cid = key.channel_id;
        let ep = key.epoch;
        self.keys.insert((cid, ep), key);
        let cur = self.active_epoch.entry(cid).or_insert(0);
        if ep > *cur {
            *cur = ep;
        }
    }

    pub fn raise_min_live_epoch(&mut self, channel_id: ChannelId, min_epoch: EpochId) {
        let entry = self.min_live_epoch.entry(channel_id).or_insert(0);
        let updated = (*entry).max(min_epoch);
        *entry = updated;
        self.prune_replay_below(channel_id, updated);
    }

    pub fn prune_replay_below(&mut self, channel_id: ChannelId, min_keep_epoch: EpochId) {
        self.live_text_replay
            .retain(|(cid, ep, _, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.live_voice_replay
            .retain(|(cid, ep, _, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_text_seq
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_voice_seq
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
    }

    pub fn min_live_epoch(&self, channel_id: ChannelId) -> EpochId {
        self.min_live_epoch.get(&channel_id).copied().unwrap_or(0)
    }

    pub fn is_epoch_allowed_live(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        epoch >= self.min_live_epoch(channel_id)
    }

    pub fn active_epoch(&self, channel_id: ChannelId) -> EpochId {
        self.active_epoch.get(&channel_id).copied().unwrap_or(0)
    }

    pub fn active_key(&self, channel_id: ChannelId) -> Option<&ChannelEpochKey> {
        let ep = self.active_epoch(channel_id);
        if ep == 0 {
            return None;
        }
        self.keys.get(&(channel_id, ep))
    }

    pub fn get_key(&self, channel_id: ChannelId, epoch: EpochId) -> Option<&ChannelEpochKey> {
        self.keys.get(&(channel_id, epoch))
    }

    pub fn next_text_seq(&mut self, channel_id: ChannelId, epoch: EpochId) -> Result<u64, String> {
        let entry = self.tx_text_seq.entry((channel_id, epoch)).or_insert(0);
        let seq = *entry;
        *entry = entry.checked_add(1).ok_or_else(|| {
            "Batas u64 sequence teks tercapai; rotasi epoch diperlukan.".to_string()
        })?;
        Ok(seq)
    }

    pub fn next_voice_seq(&mut self, channel_id: ChannelId, epoch: EpochId) -> Result<u64, String> {
        let entry = self.tx_voice_seq.entry((channel_id, epoch)).or_insert(0);
        let seq = *entry;
        *entry = entry.checked_add(1).ok_or_else(|| {
            "Batas u64 sequence suara tercapai; rotasi epoch diperlukan.".to_string()
        })?;
        Ok(seq)
    }

    pub fn check_text_replay(
        &self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
        sender_instance_id: u64,
        seq: u64,
    ) -> bool {
        check_replay_map(
            &self.live_text_replay,
            channel_id,
            epoch,
            sender_id,
            sender_instance_id,
            seq,
        )
    }

    pub fn commit_text_replay(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
        sender_instance_id: u64,
        seq: u64,
    ) {
        commit_replay_map(
            &mut self.live_text_replay,
            channel_id,
            epoch,
            sender_id,
            sender_instance_id,
            seq,
        );
    }

    pub fn check_voice_replay(
        &self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
        sender_instance_id: u64,
        seq: u64,
    ) -> bool {
        check_replay_map(
            &self.live_voice_replay,
            channel_id,
            epoch,
            sender_id,
            sender_instance_id,
            seq,
        )
    }

    pub fn commit_voice_replay(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
        sender_instance_id: u64,
        seq: u64,
    ) {
        commit_replay_map(
            &mut self.live_voice_replay,
            channel_id,
            epoch,
            sender_id,
            sender_instance_id,
            seq,
        );
    }
}
