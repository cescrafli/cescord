use crate::auth::random_bytes;
use crate::error::CryptoError;
use crate::identity::{
    HybridSignedPrekeySecret, HybridUserIdentity, user_bundle_fingerprint,
    validate_public_identity_keys, verify_signed_prekey, verify_user_hybrid_signature,
};
use blake3::Hasher;
use cescord_proto::codec::validate_v9_epoch_proposal;
use cescord_proto::{
    ChannelId, EpochId, GroupEpochProposal, MAX_MEMBERS_PER_EPOCH, MAX_RATCHET_STEPS_PER_EPOCH,
    PublicIdentityKeys, SOFT_ROTATE_RATCHET_THRESHOLD, SignedPrekeyBundle, UserId,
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

const DOMAIN_GROUP_WRAP_V9: &str = "CesCord-v9-GroupKeyWrap-X25519-MLKEM768";
const DOMAIN_GROUP_PROP_V9: &str = "CesCord-v9-GroupEpochProposal-Sig";
const DOMAIN_ROSTER: &str = "CesCord-v3-ChannelRoster";
const DOMAIN_TEXT_CHAIN_INIT: &str = "CesCord-v9-TextChainInit";
const DOMAIN_VOICE_EPOCH_ROOT: &str = "CesCord-v9-GroupVoiceEpochRoot";
pub const MAX_SKIPPED_RATCHET_KEYS: usize = 64;

/// Witness type ensuring signature, roster, and chain checks run once before unwrapping.
#[derive(Clone, Copy)]
pub struct VerifiedEpochProposal<'a> {
    proposal: &'a GroupEpochProposal,
}

impl<'a> VerifiedEpochProposal<'a> {
    pub fn proposal(&self) -> &'a GroupEpochProposal {
        self.proposal
    }
}

/// Isolated voice subkey derived once from `ChannelEpochKey` so raw text roots never linger in RAM.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VoiceEpochKey {
    pub channel_id: ChannelId,
    pub epoch: EpochId,
    secret: [u8; 32],
}

impl VoiceEpochKey {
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
        let out = Zeroizing::new(*h.finalize().as_bytes());
        h.reset();
        out
    }
}

/// End-to-End Encrypted channel root key material bound to `(channel_id, epoch)`.
/// Dropped and zeroized immediately after seeding per-member ratchets and `VoiceEpochKey`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelEpochKey {
    pub channel_id: ChannelId,
    pub epoch: EpochId,
    secret: [u8; 32],
}

impl ChannelEpochKey {
    pub fn from_raw(channel_id: ChannelId, epoch: EpochId, mut secret: [u8; 32]) -> Self {
        let out = Self {
            channel_id,
            epoch,
            secret,
        };
        secret.zeroize();
        out
    }

    pub fn from_zeroizing(
        channel_id: ChannelId,
        epoch: EpochId,
        secret: Zeroizing<[u8; 32]>,
    ) -> Self {
        Self {
            channel_id,
            epoch,
            secret: *secret,
        }
    }

    pub fn export_secret_zeroizing(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret)
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut h = Hasher::new_derive_key("CesCord-v3-EpochDigest");
        h.update(&self.channel_id.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&self.secret);
        let out = *h.finalize().as_bytes();
        h.reset();
        out
    }

    /// Derives the isolated root key for UDP voice traffic in this epoch.
    pub fn derive_voice_epoch_key(&self) -> VoiceEpochKey {
        let mut h = Hasher::new_derive_key(DOMAIN_VOICE_EPOCH_ROOT);
        h.update(&self.secret);
        h.update(&self.channel_id.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        let secret = *h.finalize().as_bytes();
        h.reset();
        VoiceEpochKey {
            channel_id: self.channel_id,
            epoch: self.epoch,
            secret,
        }
    }

    /// Derives initial root chain key for a member's bounded symmetric text ratchet (`v9`).
    pub fn init_text_chain_key(&self, sender_id: UserId) -> Zeroizing<[u8; 32]> {
        let mut h = Hasher::new_derive_key(DOMAIN_TEXT_CHAIN_INIT);
        h.update(&self.secret);
        h.update(&self.channel_id.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&sender_id.to_le_bytes());
        let out = Zeroizing::new(*h.finalize().as_bytes());
        h.reset();
        out
    }
}

/// Advances one forward-secure BLAKE3 keyed ratchet step (`b"msg"` and `b"next"`),
/// returning `(message_key, next_chain_key)`.
pub fn ratchet_text_step(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut hm = Hasher::new_keyed(chain_key);
    hm.update(b"msg");
    let msg_key = Zeroizing::new(*hm.finalize().as_bytes());
    hm.reset();

    let mut hc = Hasher::new_keyed(chain_key);
    hc.update(b"next");
    let next_ck = Zeroizing::new(*hc.finalize().as_bytes());
    hc.reset();

    (msg_key, next_ck)
}

/// Derives message key at `target_seq` (`< MAX_RATCHET_STEPS_PER_EPOCH`) without allocating history vectors.
pub fn derive_text_message_key_at(
    epoch_key: &ChannelEpochKey,
    sender_id: UserId,
    target_seq: u64,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if target_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
        return Err(CryptoError::RatchetExhausted(
            "message ratchet counter reached 4096 limit",
        ));
    }
    let mut ck = epoch_key.init_text_chain_key(sender_id);
    for step in 0..=target_seq {
        let (msg_key, next_ck) = ratchet_text_step(&ck);
        ck = next_ck;
        if step == target_seq {
            return Ok(msg_key);
        }
    }
    unreachable!("loop covers target_seq")
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SenderChainState {
    next_seq: u64,
    chain_key: Zeroizing<[u8; 32]>,
}

/// Staged state transition returned by `ReceiverChainState::preview_key` and committed ONLY after AEAD passes.
pub struct ReceiverChainProgress {
    seq: u64,
    new_next_seq: u64,
    new_chain_key: Option<Zeroizing<[u8; 32]>>,
    new_skipped: Vec<(u64, Zeroizing<[u8; 32]>)>,
    consumed_skipped: bool,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ReceiverChainState {
    next_seq: u64,
    chain_key: Zeroizing<[u8; 32]>,
    #[zeroize(skip)]
    skipped: HashMap<u64, Zeroizing<[u8; 32]>>,
}

impl ReceiverChainState {
    pub fn new(init_chain_key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            next_seq: 0,
            chain_key: init_chain_key,
            skipped: HashMap::new(),
        }
    }

    pub fn preview_key(
        &self,
        seq: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, ReceiverChainProgress), CryptoError> {
        if seq >= MAX_RATCHET_STEPS_PER_EPOCH {
            return Err(CryptoError::RatchetExhausted(
                "message sequence exceeds per-epoch ratchet limit (4096)",
            ));
        }
        if seq < self.next_seq {
            let Some(k) = self.skipped.get(&seq) else {
                return Err(CryptoError::Replay(
                    "duplicate text sequence or consumed key already deleted",
                ));
            };
            return Ok((
                Zeroizing::new(**k),
                ReceiverChainProgress {
                    seq,
                    new_next_seq: self.next_seq,
                    new_chain_key: None,
                    new_skipped: Vec::new(),
                    consumed_skipped: true,
                },
            ));
        }

        let mut ck = Zeroizing::new(*self.chain_key);
        let mut skipped_buf = Vec::new();
        for s in self.next_seq..=seq {
            let (mk, next_ck) = ratchet_text_step(&ck);
            ck = next_ck;
            if s == seq {
                return Ok((
                    mk,
                    ReceiverChainProgress {
                        seq,
                        new_next_seq: seq + 1,
                        new_chain_key: Some(ck),
                        new_skipped: skipped_buf,
                        consumed_skipped: false,
                    },
                ));
            }
            if seq - s <= MAX_SKIPPED_RATCHET_KEYS as u64 {
                skipped_buf.push((s, mk));
            }
        }
        unreachable!("loop terminates at s == seq")
    }

    pub fn commit_progress(&mut self, progress: ReceiverChainProgress) {
        if progress.consumed_skipped {
            self.skipped.remove(&progress.seq);
            return;
        }
        self.next_seq = progress.new_next_seq;
        if let Some(ck) = progress.new_chain_key {
            self.chain_key = ck;
        }
        for (s, k) in progress.new_skipped {
            self.skipped.insert(s, k);
        }
        if self.skipped.len() > MAX_SKIPPED_RATCHET_KEYS {
            let min_keep = self
                .next_seq
                .saturating_sub(MAX_SKIPPED_RATCHET_KEYS as u64);
            self.skipped.retain(|&s, _| s >= min_keep);
        }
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

fn wrap_aad_v9(
    channel_id: ChannelId,
    epoch: EpochId,
    proposer_id: UserId,
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
    recipient_prekey_id: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(80);
    aad.extend_from_slice(b"CCORDGK9");
    aad.extend_from_slice(&channel_id.to_le_bytes());
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(&proposer_id.to_le_bytes());
    aad.extend_from_slice(&recipient_id.to_le_bytes());
    aad.extend_from_slice(recipient_fp);
    aad.extend_from_slice(&recipient_prekey_id.to_le_bytes());
    aad
}

fn combine_wrap_key(
    ss_classic: &[u8; 32],
    ss_pqc: &[u8; 32],
    sender_epk: &[u8; 32],
    mlkem_ct: &[u8],
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = Hasher::new_derive_key(DOMAIN_GROUP_WRAP_V9);
    h.update(ss_classic);
    h.update(ss_pqc);
    h.update(sender_epk);
    h.update(&(mlkem_ct.len() as u32).to_le_bytes());
    h.update(mlkem_ct);
    h.update(aad);
    let key = Zeroizing::new(*h.finalize().as_bytes());
    h.reset();
    key
}

fn wrap_nonce(epoch: EpochId) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&epoch.to_le_bytes());
    Nonce::from(bytes)
}

fn proposal_signing_digest(prop: &GroupEpochProposal) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_GROUP_PROP_V9);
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
        h.update(&env.recipient_prekey_id.to_le_bytes());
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

/// Generates a fresh 256-bit `ChannelEpochKey`, verifies each member's rotating `SignedPrekeyBundle`,
/// wraps the epoch key via Hybrid KEM (`X25519 + ML-KEM-768`) bound to `recipient_prekey_id`,
/// chains to `prev_epoch_hash`, and dual-signs with `Ed25519 + ML-DSA-65`.
pub fn create_epoch_proposal(
    proposer: &HybridUserIdentity,
    proposer_id: UserId,
    channel_id: ChannelId,
    expected_prev_epoch: EpochId,
    prev_epoch_hash: [u8; 32],
    new_epoch: EpochId,
    recipients: &[(UserId, PublicIdentityKeys, SignedPrekeyBundle)],
) -> Result<(ChannelEpochKey, GroupEpochProposal), CryptoError> {
    if expected_prev_epoch.checked_add(1) != Some(new_epoch) {
        return Err(CryptoError::InvalidProposal(
            "new_epoch must increment expected_prev_epoch by exactly 1".into(),
        ));
    }
    if (expected_prev_epoch == 0 && prev_epoch_hash != [0u8; 32])
        || (expected_prev_epoch > 0 && prev_epoch_hash == [0u8; 32])
    {
        return Err(CryptoError::InvalidProposal(
            "prev_epoch_hash is inconsistent with expected_prev_epoch".into(),
        ));
    }
    if recipients.is_empty() || recipients.len() > MAX_MEMBERS_PER_EPOCH {
        return Err(CryptoError::InvalidProposal(
            "recipient list is empty or exceeds MAX_MEMBERS_PER_EPOCH".into(),
        ));
    }

    let secret = Zeroizing::new(random_bytes::<32>()?);
    let epoch_key = ChannelEpochKey::from_zeroizing(channel_id, new_epoch, secret);

    let mut seen = HashSet::new();
    let mut roster_pairs = Vec::with_capacity(recipients.len());
    let mut envelopes = Vec::with_capacity(recipients.len());

    for (uid, r_keys, r_spk) in recipients {
        if !seen.insert(*uid) {
            return Err(CryptoError::InvalidProposal(format!(
                "duplicate recipient UID {uid}"
            )));
        }
        validate_public_identity_keys(r_keys)?;
        verify_signed_prekey(r_keys, r_spk)?;
        let recipient_fp = user_bundle_fingerprint(r_keys);
        roster_pairs.push((*uid, recipient_fp));

        let sender_epk_sk = EphemeralSecret::random();
        let sender_epk = X25519PublicKey::from(&sender_epk_sk).to_bytes();
        let recv_x25519_pk = X25519PublicKey::from(r_spk.x25519_pk);
        let shared = sender_epk_sk.diffie_hellman(&recv_x25519_pk);
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKey(
                "non-contributory X25519 shared secret for recipient prekey",
            ));
        }
        let ss_classic = Zeroizing::new(*shared.as_bytes());

        let ek_arr =
            ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(r_spk.mlkem768_ek.as_slice())
                .map_err(|_| {
                    CryptoError::InvalidKey("invalid recipient ML-KEM-768 prekey length")
                })?;
        let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| CryptoError::InvalidKey("recipient ML-KEM-768 prekey failed FIPS 203"))?;
        let (mlkem_ct, ss_pqc_arr) = mlkem_ek.encapsulate();
        let mut ss_pqc = Zeroizing::new([0u8; 32]);
        ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

        let aad = wrap_aad_v9(
            channel_id,
            new_epoch,
            proposer_id,
            *uid,
            &recipient_fp,
            r_spk.prekey_id,
        );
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
            .map_err(|_| CryptoError::Aead("failed to wrap group epoch secret"))?;

        envelopes.push(WrappedMemberKey {
            recipient_id: *uid,
            recipient_fp,
            recipient_prekey_id: r_spk.prekey_id,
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

/// Validates proposal dual-signature, chain linkage invariant, envelope uniqueness, & roster binding
/// in a single cryptographic verification pass.
pub fn verify_epoch_proposal_signature<'a>(
    proposal: &'a GroupEpochProposal,
    proposer_keys: &PublicIdentityKeys,
) -> Result<VerifiedEpochProposal<'a>, CryptoError> {
    validate_v9_epoch_proposal(proposal)?;
    if (proposal.expected_prev_epoch == 0 && proposal.prev_epoch_hash != [0u8; 32])
        || (proposal.expected_prev_epoch > 0 && proposal.prev_epoch_hash == [0u8; 32])
    {
        return Err(CryptoError::InvalidProposal(
            "invalid prev_epoch_hash chain linkage".into(),
        ));
    }
    if user_bundle_fingerprint(proposer_keys) != proposal.proposer_fp {
        return Err(CryptoError::InvalidProposal(
            "proposer fingerprint does not match key bundle".into(),
        ));
    }
    let roster_pairs: Vec<(UserId, [u8; 32])> = proposal
        .envelopes
        .iter()
        .map(|e| (e.recipient_id, e.recipient_fp))
        .collect();
    if compute_roster_hash(&roster_pairs) != proposal.roster_hash {
        return Err(CryptoError::InvalidProposal(
            "roster hash mismatch against proposal envelopes".into(),
        ));
    }
    let digest = proposal_signing_digest(proposal);
    verify_user_hybrid_signature(
        proposer_keys,
        &digest,
        &proposal.ed25519_sig,
        &proposal.mldsa65_sig,
    )?;
    Ok(VerifiedEpochProposal { proposal })
}

/// Unwraps a pre-verified v9 epoch proposal using the matching rotating `HybridSignedPrekeySecret`.
pub fn unwrap_verified_epoch_proposal(
    verified: VerifiedEpochProposal<'_>,
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
    prekeys: &[&HybridSignedPrekeySecret],
) -> Result<ChannelEpochKey, CryptoError> {
    let proposal = verified.proposal;
    let env = proposal
        .envelopes
        .iter()
        .find(|e| e.recipient_id == recipient_id && e.recipient_fp == *recipient_fp)
        .ok_or_else(|| {
            CryptoError::MissingState(
                "not included in epoch recipient envelopes (excluded or kicked)".into(),
            )
        })?;

    let pk_secret = prekeys
        .iter()
        .copied()
        .find(|pk| pk.prekey_id == env.recipient_prekey_id)
        .ok_or_else(|| {
            CryptoError::MissingState(format!(
                "private prekey #{} has been purged or is absent on this device",
                env.recipient_prekey_id
            ))
        })?;
    let prekey_x = pk_secret.x25519_secret();
    let sender_epk = X25519PublicKey::from(env.sender_x25519_epk);
    let shared = prekey_x.diffie_hellman(&sender_epk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 shared secret while unwrapping epoch",
        ));
    }
    let ss_classic = Zeroizing::new(*shared.as_bytes());
    let ct = Ciphertext::<MlKem768>::try_from(env.mlkem768_ct.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 envelope ciphertext length"))?;
    let ss_pqc_arr = pk_secret.mlkem_decapsulation_key().decapsulate(&ct);
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());
    let aad = wrap_aad_v9(
        proposal.channel_id,
        proposal.new_epoch,
        proposal.proposer_id,
        recipient_id,
        recipient_fp,
        env.recipient_prekey_id,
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
            .map_err(|_| CryptoError::Aead("group epoch secret decryption failed"))?,
    );
    if plain_secret.len() != 32 {
        return Err(CryptoError::InvalidKey("epoch secret must be 32 bytes"));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&plain_secret);
    Ok(ChannelEpochKey::from_zeroizing(
        proposal.channel_id,
        proposal.new_epoch,
        secret,
    ))
}

/// Verifies `proposal` dual-signature once and unwraps using `prekeys`.
pub fn open_epoch_proposal(
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
    proposal: &GroupEpochProposal,
    proposer_keys: &PublicIdentityKeys,
    prekeys: &[&HybridSignedPrekeySecret],
) -> Result<ChannelEpochKey, CryptoError> {
    let verified = verify_epoch_proposal_signature(proposal, proposer_keys)?;
    unwrap_verified_epoch_proposal(verified, recipient_id, recipient_fp, prekeys)
}

/// Sliding 128-sequence bitmap replay detector committed only after signature + AEAD verification.
#[derive(Clone, Default)]
pub struct ReplayWindow {
    initialized: bool,
    highest: u64,
    mask_lo: u64,
    mask_hi: u64,
    last_activity_tick: u64,
}

impl ReplayWindow {
    pub fn check_candidate(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        let delta = self.highest - seq;
        if delta >= 128 {
            return false;
        }
        if delta < 64 {
            (self.mask_lo & (1u64 << delta)) == 0
        } else {
            (self.mask_hi & (1u64 << (delta - 64))) == 0
        }
    }

    pub fn commit(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.mask_lo = 1;
            self.mask_hi = 0;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 128 {
                self.mask_lo = 1;
                self.mask_hi = 0;
            } else if shift >= 64 {
                self.mask_hi = self.mask_lo << (shift - 64);
                self.mask_lo = 1;
            } else {
                self.mask_hi = (self.mask_hi << shift) | (self.mask_lo >> (64 - shift));
                self.mask_lo = (self.mask_lo << shift) | 1;
            }
            self.highest = seq;
        } else {
            let delta = self.highest - seq;
            if delta < 64 {
                self.mask_lo |= 1u64 << delta;
            } else if delta < 128 {
                self.mask_hi |= 1u64 << (delta - 64);
            }
        }
    }
}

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
    let key = (channel_id, epoch, sender_id, sender_instance_id);
    if let Some(w) = map.get(&key) {
        return w.check_candidate(seq);
    }
    true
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
    let next_tick = map
        .iter()
        .filter(|((c, e, s, _), _)| *c == channel_id && *e == epoch && *s == sender_id)
        .map(|(_, w)| w.last_activity_tick)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    if !map.contains_key(&key) {
        let count = map
            .keys()
            .filter(|(c, e, s, _)| *c == channel_id && *e == epoch && *s == sender_id)
            .count();
        if count >= MAX_INSTANCES_PER_SENDER_EPOCH
            && let Some(evict) = map
                .iter()
                .filter(|((c, e, s, _), _)| *c == channel_id && *e == epoch && *s == sender_id)
                .min_by_key(|(_, w)| (w.last_activity_tick, w.highest))
                .map(|(k, _)| *k)
        {
            map.remove(&evict);
        }
    }
    let window = map.entry(key).or_default();
    window.last_activity_tick = next_tick;
    window.commit(seq);
}

/// Client-side live E2EE keyring guaranteeing intra-epoch RAM forward secrecy:
/// raw `ChannelEpochKey` secrets are NEVER retained after seeding per-member
/// ratcheted `ReceiverChainState`s, an optional live `SenderChainState`, and `VoiceEpochKey`.
pub struct ChannelKeyring {
    sender_instance_id: u64,
    installed_epochs: HashSet<(ChannelId, EpochId)>,
    voice_keys: HashMap<(ChannelId, EpochId), VoiceEpochKey>,
    active_epoch: HashMap<ChannelId, EpochId>,
    min_live_epoch: HashMap<ChannelId, EpochId>,
    tx_text_chains: HashMap<(ChannelId, EpochId), SenderChainState>,
    tx_voice_seq: HashMap<(ChannelId, EpochId), u64>,
    live_text_ratchets: HashMap<(ChannelId, EpochId, UserId), ReceiverChainState>,
    live_voice_replay: ReplayMap,
}

impl Default for ChannelKeyring {
    fn default() -> Self {
        Self::new().expect("OS CSPRNG failed while initializing ChannelKeyring")
    }
}

impl ChannelKeyring {
    pub fn new() -> Result<Self, CryptoError> {
        let buf = crate::identity::csprng_bytes::<8>()?;
        Ok(Self {
            sender_instance_id: u64::from_le_bytes(buf),
            installed_epochs: HashSet::new(),
            voice_keys: HashMap::new(),
            active_epoch: HashMap::new(),
            min_live_epoch: HashMap::new(),
            tx_text_chains: HashMap::new(),
            tx_voice_seq: HashMap::new(),
            live_text_ratchets: HashMap::new(),
            live_voice_replay: HashMap::new(),
        })
    }

    pub fn sender_instance_id(&self) -> u64 {
        self.sender_instance_id
    }

    /// Consumes `epoch_key`, seeds per-member `ReceiverChainState`s for `roster`, derives an isolated
    /// `VoiceEpochKey`, initializes `SenderChainState` ONLY if `my_live_uid` is `Some(uid)` and `ep >= active`,
    /// and immediately zeroizes `epoch_key` on drop. Returns `None` if `epoch_key` is already below the
    /// active-1 / post-kick pruning floor.
    pub fn install_epoch(
        &mut self,
        epoch_key: ChannelEpochKey,
        roster: &[UserId],
        my_live_uid: Option<UserId>,
    ) -> Option<VoiceEpochKey> {
        let cid = epoch_key.channel_id;
        let ep = epoch_key.epoch;
        let prev_active = self.active_epoch(cid);
        let floor = prev_active.saturating_sub(1).max(self.min_live_epoch(cid));
        if ep < floor {
            return None;
        }
        let voice_key = epoch_key.derive_voice_epoch_key();
        self.voice_keys.insert((cid, ep), voice_key.clone());
        self.installed_epochs.insert((cid, ep));
        for &uid in roster {
            self.live_text_ratchets
                .entry((cid, ep, uid))
                .or_insert_with(|| ReceiverChainState::new(epoch_key.init_text_chain_key(uid)));
        }
        if ep >= prev_active
            && let Some(my_uid) = my_live_uid
        {
            self.tx_text_chains
                .entry((cid, ep))
                .or_insert_with(|| SenderChainState {
                    next_seq: 0,
                    chain_key: epoch_key.init_text_chain_key(my_uid),
                });
        }
        let cur = self.active_epoch.entry(cid).or_insert(0);
        if ep > *cur {
            *cur = ep;
        }
        drop(epoch_key);
        self.prune_to_active_plus_one(cid);
        Some(voice_key)
    }

    pub fn has_epoch(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        self.installed_epochs.contains(&(channel_id, epoch))
    }

    pub fn has_live_sender_chain(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        self.tx_text_chains.contains_key(&(channel_id, epoch))
    }

    pub fn raise_min_live_epoch(&mut self, channel_id: ChannelId, min_epoch: EpochId) {
        let entry = self.min_live_epoch.entry(channel_id).or_insert(0);
        let updated = (*entry).max(min_epoch);
        *entry = updated;
        self.prune_replay_below(channel_id, updated);
    }

    pub fn prune_replay_below(&mut self, channel_id: ChannelId, min_keep_epoch: EpochId) {
        self.installed_epochs
            .retain(|(cid, ep)| *cid != channel_id || *ep >= min_keep_epoch);
        self.voice_keys
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.live_text_ratchets
            .retain(|(cid, ep, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.live_voice_replay
            .retain(|(cid, ep, _, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_text_chains
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_voice_seq
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
    }

    pub fn drop_sender_chain(&mut self, channel_id: ChannelId, epoch: EpochId) {
        self.tx_text_chains.remove(&(channel_id, epoch));
    }

    fn prune_to_active_plus_one(&mut self, channel_id: ChannelId) {
        let active = self.active_epoch(channel_id);
        let floor = active
            .saturating_sub(1)
            .max(self.min_live_epoch(channel_id));
        self.prune_replay_below(channel_id, floor);
        self.tx_text_chains
            .retain(|(cid, ep), _| *cid != channel_id || *ep == active);
    }

    /// Removes all non-active epoch chains and voice subkeys from RAM while keeping the live epoch operational.
    pub fn purge_non_active_epochs(&mut self) {
        let active = &self.active_epoch;
        let is_active = |cid: ChannelId, ep: EpochId| active.get(&cid).copied() == Some(ep);
        self.installed_epochs
            .retain(|&(cid, ep)| is_active(cid, ep));
        self.voice_keys.retain(|&(cid, ep), _| is_active(cid, ep));
        self.live_text_ratchets
            .retain(|&(cid, ep, _), _| is_active(cid, ep));
        self.live_voice_replay
            .retain(|&(cid, ep, _, _), _| is_active(cid, ep));
        self.tx_text_chains
            .retain(|&(cid, ep), _| is_active(cid, ep));
        self.tx_voice_seq.retain(|&(cid, ep), _| is_active(cid, ep));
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

    pub fn active_voice_key(&self, channel_id: ChannelId) -> Option<&VoiceEpochKey> {
        let ep = self.active_epoch(channel_id);
        if ep == 0 {
            return None;
        }
        self.voice_keys.get(&(channel_id, ep))
    }

    pub fn get_voice_key(&self, channel_id: ChannelId, epoch: EpochId) -> Option<&VoiceEpochKey> {
        self.voice_keys.get(&(channel_id, epoch))
    }

    pub fn is_text_ratchet_exhausted(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        self.tx_text_chains
            .get(&(channel_id, epoch))
            .is_some_and(|st| st.next_seq >= MAX_RATCHET_STEPS_PER_EPOCH)
    }

    pub fn needs_proactive_text_rotation(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        self.tx_text_chains
            .get(&(channel_id, epoch))
            .is_some_and(|st| st.next_seq >= SOFT_ROTATE_RATCHET_THRESHOLD)
    }

    /// Advances sender's live symmetric text ratchet for `(channel_id, epoch)` and returns `(seq, msg_key)`,
    /// immediately overwriting the previous chain key in memory.
    pub fn next_text_message_key(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
    ) -> Result<(u64, Zeroizing<[u8; 32]>), CryptoError> {
        let state = self
            .tx_text_chains
            .get_mut(&(channel_id, epoch))
            .ok_or_else(|| {
                CryptoError::MissingState(format!(
                    "live sender chain for channel #{channel_id} epoch #{epoch}"
                ))
            })?;
        if state.next_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
            return Err(CryptoError::RatchetExhausted(
                "message ratchet limit (4096) reached; rotate epoch",
            ));
        }
        let seq = state.next_seq;
        let (msg_key, next_ck) = ratchet_text_step(&state.chain_key);
        state.next_seq = seq + 1;
        state.chain_key = next_ck;
        Ok((seq, msg_key))
    }

    /// Resolves the pre-seeded `ReceiverChainState` for `(channel_id, epoch, sender_id)` without retaining raw roots.
    pub fn live_text_chain_mut(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
    ) -> Result<&mut ReceiverChainState, CryptoError> {
        self.live_text_ratchets
            .get_mut(&(channel_id, epoch, sender_id))
            .ok_or_else(|| {
                CryptoError::MissingState(format!(
                    "receiver chain for channel #{channel_id} epoch #{epoch} user #{sender_id}"
                ))
            })
    }

    pub fn next_voice_seq(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
    ) -> Result<u64, CryptoError> {
        let entry = self.tx_voice_seq.entry((channel_id, epoch)).or_insert(0);
        let seq = *entry;
        *entry = entry.checked_add(1).ok_or(CryptoError::RatchetExhausted(
            "voice sequence u64 counter reached; rotate epoch",
        ))?;
        Ok(seq)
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
