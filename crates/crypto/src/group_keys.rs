use crate::auth::random_bytes;
use crate::identity::{
    HybridSignedPrekeySecret, HybridUserIdentity, user_bundle_fingerprint,
    validate_public_identity_keys, verify_signed_prekey, verify_user_hybrid_signature,
};
use blake3::Hasher;
use cescord_proto::codec::{validate_epoch_proposal, validate_v8_epoch_proposal};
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

const DOMAIN_GROUP_WRAP_V8: &str = "CesCord-v8-GroupKeyWrap-X25519-MLKEM768";
const DOMAIN_GROUP_WRAP_V7: &str = "CesCord-v3-GroupKeyWrap-X25519-MLKEM768";
const DOMAIN_GROUP_PROP_V8: &str = "CesCord-v8-GroupEpochProposal-Sig";
const DOMAIN_GROUP_PROP_V7: &str = "CesCord-v3-GroupEpochProposal-Sig";
const DOMAIN_ROSTER: &str = "CesCord-v3-ChannelRoster";
const DOMAIN_TEXT_CHAIN_INIT: &str = "CesCord-v8-TextChainInit";
const MAX_SKIPPED_RATCHET_KEYS: usize = 64;

/// Witness type ensuring signature + roster + chain verification runs once before unwrapping.
#[derive(Clone, Copy)]
pub struct VerifiedEpochProposal<'a> {
    proposal: &'a GroupEpochProposal,
    legacy_v7: bool,
}

impl<'a> VerifiedEpochProposal<'a> {
    pub fn proposal(&self) -> &'a GroupEpochProposal {
        self.proposal
    }

    pub fn is_legacy_v7(&self) -> bool {
        self.legacy_v7
    }
}

/// End-to-End Encrypted channel symmetric key material bound to `(channel_id, epoch)`.
/// Never known by the CesCord server.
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
        let out = Zeroizing::new(*h.finalize().as_bytes());
        h.reset();
        out
    }

    /// Derives initial root chain key for the bounded symmetric text ratchet (`v8`).
    pub fn init_text_chain_key(
        &self,
        sender_id: UserId,
        sender_instance_id: u64,
    ) -> Zeroizing<[u8; 32]> {
        self.derive_sender_key(DOMAIN_TEXT_CHAIN_INIT, sender_id, sender_instance_id)
    }
}

/// Advances one forward-secure BLAKE3 KDF ratchet step, returning `(message_key, next_chain_key)`.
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
    sender_instance_id: u64,
    target_seq: u64,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if target_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
        return Err(format!(
            "Counter ratchet pesan ({target_seq}) mencapai batas maksimal ({MAX_RATCHET_STEPS_PER_EPOCH})."
        ));
    }
    let mut ck = epoch_key.init_text_chain_key(sender_id, sender_instance_id);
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
    ) -> Result<(Zeroizing<[u8; 32]>, ReceiverChainProgress), String> {
        if seq >= MAX_RATCHET_STEPS_PER_EPOCH {
            return Err(format!(
                "Sequence pesan ({seq}) melampaui batas ratchet epoch ({MAX_RATCHET_STEPS_PER_EPOCH})."
            ));
        }
        if seq < self.next_seq {
            let Some(k) = self.skipped.get(&seq) else {
                return Err(
                    "Replay pesan teks E2EE ditolak (sequence duplikat / kunci sudah dihapus)."
                        .into(),
                );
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

fn wrap_aad_v7(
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

fn wrap_aad_v8(
    channel_id: ChannelId,
    epoch: EpochId,
    proposer_id: UserId,
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
    recipient_prekey_id: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(80);
    aad.extend_from_slice(b"CCORDGK8");
    aad.extend_from_slice(&channel_id.to_le_bytes());
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(&proposer_id.to_le_bytes());
    aad.extend_from_slice(&recipient_id.to_le_bytes());
    aad.extend_from_slice(recipient_fp);
    aad.extend_from_slice(&recipient_prekey_id.to_le_bytes());
    aad
}

fn combine_wrap_key(
    domain: &str,
    ss_classic: &[u8; 32],
    ss_pqc: &[u8; 32],
    sender_epk: &[u8; 32],
    mlkem_ct: &[u8],
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = Hasher::new_derive_key(domain);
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

fn classify_legacy_v7(prop: &GroupEpochProposal) -> Result<bool, String> {
    if prop.envelopes.is_empty() {
        return Err("Daftar amplop proposal epoch kosong.".into());
    }
    let has_zero = prop.envelopes.iter().any(|e| e.recipient_prekey_id == 0);
    let has_nonzero = prop.envelopes.iter().any(|e| e.recipient_prekey_id > 0);
    if has_zero && has_nonzero {
        return Err("Proposal epoch tidak boleh mencampur envelope v7 dan v8.".into());
    }
    Ok(has_zero)
}

fn proposal_signing_digest_mode(prop: &GroupEpochProposal, legacy_v7: bool) -> [u8; 32] {
    let domain = if legacy_v7 {
        DOMAIN_GROUP_PROP_V7
    } else {
        DOMAIN_GROUP_PROP_V8
    };
    let mut h = Hasher::new_derive_key(domain);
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
        if !legacy_v7 {
            h.update(&env.recipient_prekey_id.to_le_bytes());
        }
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
    let legacy_v7 =
        !prop.envelopes.is_empty() && prop.envelopes.iter().all(|e| e.recipient_prekey_id == 0);
    let body = proposal_signing_digest_mode(prop, legacy_v7);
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

    let secret = Zeroizing::new(random_bytes::<32>()?);
    let epoch_key = ChannelEpochKey::from_zeroizing(channel_id, new_epoch, secret);

    let mut seen = HashSet::new();
    let mut roster_pairs = Vec::with_capacity(recipients.len());
    let mut envelopes = Vec::with_capacity(recipients.len());

    for (uid, r_keys, r_spk) in recipients {
        if !seen.insert(*uid) {
            return Err(format!("Duplikat UID {uid} dalam proposal roster."));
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
            return Err(format!("X25519 shared secret nol untuk penerima #{uid}."));
        }
        let ss_classic = Zeroizing::new(*shared.as_bytes());

        let ek_arr =
            ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(r_spk.mlkem768_ek.as_slice())
                .map_err(|_| "Panjang kunci ML-KEM-768 prekey penerima tidak valid.".to_string())?;
        let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| "Kunci ML-KEM-768 prekey penerima ditolak FIPS 203.".to_string())?;
        let (mlkem_ct, ss_pqc_arr) = mlkem_ek.encapsulate();
        let mut ss_pqc = Zeroizing::new([0u8; 32]);
        ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

        let aad = wrap_aad_v8(
            channel_id,
            new_epoch,
            proposer_id,
            *uid,
            &recipient_fp,
            r_spk.prekey_id,
        );
        let wrap_key = combine_wrap_key(
            DOMAIN_GROUP_WRAP_V8,
            &ss_classic,
            &ss_pqc,
            &sender_epk,
            mlkem_ct.as_slice(),
            &aad,
        );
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
    let digest = proposal_signing_digest_mode(&proposal, false);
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
    allow_legacy_v7: bool,
) -> Result<VerifiedEpochProposal<'a>, String> {
    let legacy_v7 = classify_legacy_v7(proposal)?;
    if legacy_v7 && !allow_legacy_v7 {
        return Err("Proposal epoch v8 wajib menggunakan SignedPrekey (prekey_id >= 1).".into());
    }
    if legacy_v7 {
        validate_epoch_proposal(proposal)?;
    } else {
        validate_v8_epoch_proposal(proposal)?;
    }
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
    let digest = proposal_signing_digest_mode(proposal, legacy_v7);
    verify_user_hybrid_signature(
        proposer_keys,
        &digest,
        &proposal.ed25519_sig,
        &proposal.mldsa65_sig,
    )?;
    Ok(VerifiedEpochProposal {
        proposal,
        legacy_v7,
    })
}

/// Unwraps a pre-verified epoch proposal using the matching rotating `HybridSignedPrekeySecret`
/// (avoiding duplicate ML-DSA-65 verification). Static `legacy_identity` is consulted only if
/// `verified.is_legacy_v7()` holds from an upgraded v7 server database.
pub fn unwrap_verified_epoch_proposal(
    verified: VerifiedEpochProposal<'_>,
    recipient_id: UserId,
    recipient_fp: &[u8; 32],
    prekeys: &[&HybridSignedPrekeySecret],
    legacy_identity: Option<&HybridUserIdentity>,
) -> Result<ChannelEpochKey, String> {
    let proposal = verified.proposal;
    let env = proposal
        .envelopes
        .iter()
        .find(|e| e.recipient_id == recipient_id && e.recipient_fp == *recipient_fp)
        .ok_or_else(|| {
            "Anda tidak termasuk dalam amplop penerima epoch ini (atau di-kick).".to_string()
        })?;

    let (ss_classic, ss_pqc, domain, aad) = if verified.legacy_v7 {
        let legacy_id = legacy_identity.ok_or_else(|| {
            "Proposal legacy v7 memerlukan identitas statis fallback.".to_string()
        })?;
        let static_x = legacy_id.x25519_secret();
        let sender_epk = X25519PublicKey::from(env.sender_x25519_epk);
        let shared = static_x.diffie_hellman(&sender_epk);
        if !shared.was_contributory() {
            return Err("X25519 shared secret nol saat membuka kunci epoch.".into());
        }
        let ss_c = Zeroizing::new(*shared.as_bytes());
        let ct = Ciphertext::<MlKem768>::try_from(env.mlkem768_ct.as_slice())
            .map_err(|_| "Panjang ciphertext ML-KEM-768 amplop tidak valid.".to_string())?;
        let ss_pqc_arr = legacy_id.mlkem_decapsulation_key().decapsulate(&ct);
        let mut ss_p = Zeroizing::new([0u8; 32]);
        ss_p.copy_from_slice(ss_pqc_arr.as_slice());
        let aad = wrap_aad_v7(
            proposal.channel_id,
            proposal.new_epoch,
            proposal.proposer_id,
            recipient_id,
            recipient_fp,
        );
        (ss_c, ss_p, DOMAIN_GROUP_WRAP_V7, aad)
    } else {
        let pk_secret = prekeys
            .iter()
            .copied()
            .find(|pk| pk.prekey_id == env.recipient_prekey_id)
            .ok_or_else(|| {
                format!(
                    "Prekey privat #{} sudah dihapus atau tidak dimiliki perangkat ini.",
                    env.recipient_prekey_id
                )
            })?;
        let prekey_x = pk_secret.x25519_secret();
        let sender_epk = X25519PublicKey::from(env.sender_x25519_epk);
        let shared = prekey_x.diffie_hellman(&sender_epk);
        if !shared.was_contributory() {
            return Err("X25519 shared secret nol saat membuka kunci epoch.".into());
        }
        let ss_c = Zeroizing::new(*shared.as_bytes());
        let ct = Ciphertext::<MlKem768>::try_from(env.mlkem768_ct.as_slice())
            .map_err(|_| "Panjang ciphertext ML-KEM-768 amplop tidak valid.".to_string())?;
        let ss_pqc_arr = pk_secret.mlkem_decapsulation_key().decapsulate(&ct);
        let mut ss_p = Zeroizing::new([0u8; 32]);
        ss_p.copy_from_slice(ss_pqc_arr.as_slice());
        let aad = wrap_aad_v8(
            proposal.channel_id,
            proposal.new_epoch,
            proposal.proposer_id,
            recipient_id,
            recipient_fp,
            env.recipient_prekey_id,
        );
        (ss_c, ss_p, DOMAIN_GROUP_WRAP_V8, aad)
    };

    let wrap_key = combine_wrap_key(
        domain,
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
) -> Result<ChannelEpochKey, String> {
    let verified = verify_epoch_proposal_signature(proposal, proposer_keys, false)?;
    unwrap_verified_epoch_proposal(verified, recipient_id, recipient_fp, prekeys, None)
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
/// fresh per-session `sender_instance_id`, bounded forward-ratcheting text chains, & voice replay windows.
pub struct ChannelKeyring {
    sender_instance_id: u64,
    keys: HashMap<(ChannelId, EpochId), ChannelEpochKey>,
    active_epoch: HashMap<ChannelId, EpochId>,
    min_live_epoch: HashMap<ChannelId, EpochId>,
    tx_text_chains: HashMap<(ChannelId, EpochId), SenderChainState>,
    tx_voice_seq: HashMap<(ChannelId, EpochId), u64>,
    live_text_ratchets: HashMap<(ChannelId, EpochId, UserId, u64), ReceiverChainState>,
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
            tx_text_chains: HashMap::new(),
            tx_voice_seq: HashMap::new(),
            live_text_ratchets: HashMap::new(),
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
        self.live_text_ratchets
            .retain(|(cid, ep, _, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.live_voice_replay
            .retain(|(cid, ep, _, _), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_text_chains
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
        self.tx_voice_seq
            .retain(|(cid, ep), _| *cid != channel_id || *ep >= min_keep_epoch);
    }

    /// Removes historical epoch secrets from memory while preserving each channel's active live epoch key.
    pub fn purge_non_active_epochs(&mut self) {
        let active = &self.active_epoch;
        self.keys
            .retain(|&(cid, ep), _| active.get(&cid).copied() == Some(ep));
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

    /// Advances sender's bounded symmetric text ratchet for `(channel_id, epoch)` and returns `(seq, msg_key)`,
    /// immediately overwriting the previous chain state in memory.
    pub fn next_text_message_key(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
    ) -> Result<(u64, Zeroizing<[u8; 32]>), String> {
        let epoch_key = self
            .keys
            .get(&(channel_id, epoch))
            .ok_or_else(|| format!("Kunci epoch channel #{channel_id}#{epoch} tidak tersedia."))?;
        let sender_instance_id = self.sender_instance_id;
        let state = self
            .tx_text_chains
            .entry((channel_id, epoch))
            .or_insert_with(|| SenderChainState {
                next_seq: 0,
                chain_key: epoch_key.init_text_chain_key(sender_id, sender_instance_id),
            });
        if state.next_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
            return Err(
                "Batas ratchet pesan per epoch (4096) tercapai; rotasi epoch diperlukan.".into(),
            );
        }
        let seq = state.next_seq;
        let (msg_key, next_ck) = ratchet_text_step(&state.chain_key);
        state.next_seq = seq + 1;
        state.chain_key = next_ck;
        Ok((seq, msg_key))
    }

    /// Resolves `(ChannelEpochKey, &mut ReceiverChainState)` for live ratcheted decryption,
    /// enforcing the per-sender instance cap (`MAX_INSTANCES_PER_SENDER_EPOCH`).
    pub fn live_text_chain_mut(
        &mut self,
        channel_id: ChannelId,
        epoch: EpochId,
        sender_id: UserId,
        sender_instance_id: u64,
    ) -> Result<(&ChannelEpochKey, &mut ReceiverChainState), String> {
        let epoch_key = self
            .keys
            .get(&(channel_id, epoch))
            .ok_or_else(|| format!("Kunci epoch channel #{channel_id}#{epoch} belum tersedia."))?;
        let rkey = (channel_id, epoch, sender_id, sender_instance_id);
        if !self.live_text_ratchets.contains_key(&rkey) {
            let count = self
                .live_text_ratchets
                .keys()
                .filter(|(c, e, s, _)| *c == channel_id && *e == epoch && *s == sender_id)
                .count();
            if count >= MAX_INSTANCES_PER_SENDER_EPOCH
                && let Some(evict) = self
                    .live_text_ratchets
                    .iter()
                    .filter(|((c, e, s, _), _)| *c == channel_id && *e == epoch && *s == sender_id)
                    .min_by_key(|(_, st)| st.next_seq)
                    .map(|(k, _)| *k)
            {
                self.live_text_ratchets.remove(&evict);
            }
            let init_ck = epoch_key.init_text_chain_key(sender_id, sender_instance_id);
            self.live_text_ratchets
                .insert(rkey, ReceiverChainState::new(init_ck));
        }
        let chain = self
            .live_text_ratchets
            .get_mut(&rkey)
            .expect("inserted right above");
        Ok((epoch_key, chain))
    }

    pub fn next_voice_seq(&mut self, channel_id: ChannelId, epoch: EpochId) -> Result<u64, String> {
        let entry = self.tx_voice_seq.entry((channel_id, epoch)).or_insert(0);
        let seq = *entry;
        *entry = entry.checked_add(1).ok_or_else(|| {
            "Batas u64 sequence suara tercapai; rotasi epoch diperlukan.".to_string()
        })?;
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
