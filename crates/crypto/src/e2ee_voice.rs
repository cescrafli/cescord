use crate::error::CryptoError;
use crate::group_keys::{ReplayWindow, VoiceEpochKey};
use crate::identity::{HybridUserIdentity, verify_user_ed25519_signature};
use blake3::Hasher;
use cescord_proto::codec::{decode_voice_payload, encode_bounded};
use cescord_proto::{
    ChannelId, EpochId, MAX_UDP_PACKET_LEN, UserId, VoiceE2eePacket, VoicePayloadKind,
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const DOMAIN_GROUP_VOICE_KEY: &str = "CesCord-v6-GroupVoiceSenderKey";
const DOMAIN_VOICE_SENDER_SIG: &str = "CesCord-v6-VoiceSenderSig";
pub const UDP_DIR_C2S: [u8; 8] = *b"CCUDPC2S";
pub const UDP_DIR_S2C: [u8; 8] = *b"CCUDPS2C";

const UDP_HEADER_LEN: usize = 16; // session_id(8B) || seq(8B)

// SAFETY INVARIANT: Each UDP handshake derives independent 256-bit C2S/S2C transport keys per
// session and direction (`CCUDPC2S`/`CCUDPS2C`); `session_id as u32` is never reused under the same
// key and `udp_aad` binds the full 64-bit `session_id`.
fn udp_nonce(session_id: u64, seq: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&(session_id as u32).to_le_bytes());
    b[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(b)
}

fn udp_aad(dir_tag: &[u8; 8], session_id: u64, seq: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..8].copy_from_slice(dir_tag);
    aad[8..16].copy_from_slice(&session_id.to_le_bytes());
    aad[16..24].copy_from_slice(&seq.to_le_bytes());
    aad
}

/// Unidirectional outgoing UDP transport AEAD cipher bound to `dir_tag` (zero nonce reuse / zero reflection).
pub struct UdpVoiceSender {
    cipher: ChaCha20Poly1305,
    dir_tag: [u8; 8],
    send_counter: u64,
}

impl UdpVoiceSender {
    pub fn new(cipher: ChaCha20Poly1305, dir_tag: [u8; 8]) -> Self {
        Self {
            cipher,
            dir_tag,
            send_counter: 0,
        }
    }

    pub fn peek_session_id(packet: &[u8]) -> Option<u64> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return None;
        }
        Some(u64::from_le_bytes(packet[..8].try_into().ok()?))
    }

    /// Encodes `session_id (8B) || counter (8B) || AEAD(payload)` authenticated with `dir_tag`.
    pub fn seal_packet(
        &mut self,
        session_id: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let next_seq = self
            .send_counter
            .checked_add(1)
            .ok_or(CryptoError::RatchetExhausted(
                "UDP transport counter exhausted",
            ))?;
        let seq = self.send_counter;

        let aad = udp_aad(&self.dir_tag, session_id, seq);
        let nonce = udp_nonce(session_id, seq);

        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Aead("UDP transport encryption failed"))?;

        if UDP_HEADER_LEN + ct.len() > MAX_UDP_PACKET_LEN {
            return Err(CryptoError::InvalidInput(
                "UDP voice packet exceeds 1200-byte MTU".into(),
            ));
        }

        self.send_counter = next_seq;
        let mut packet = Vec::with_capacity(UDP_HEADER_LEN + ct.len());
        packet.extend_from_slice(&aad[8..24]); // session_id || seq
        packet.extend_from_slice(&ct);
        Ok(packet)
    }
}

/// Unidirectional incoming UDP transport AEAD verifier bound to `dir_tag` and 128-packet replay window.
pub struct UdpVoiceReceiver {
    cipher: ChaCha20Poly1305,
    dir_tag: [u8; 8],
    replay: ReplayWindow,
}

impl UdpVoiceReceiver {
    pub fn new(cipher: ChaCha20Poly1305, dir_tag: [u8; 8]) -> Self {
        Self {
            cipher,
            dir_tag,
            replay: ReplayWindow::default(),
        }
    }

    pub fn open_packet(
        &mut self,
        expected_session_id: u64,
        packet: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return Err(CryptoError::InvalidInput(
                "UDP packet size out of valid bounds".into(),
            ));
        }
        let session_id = u64::from_le_bytes(packet[..8].try_into().unwrap());
        if session_id != expected_session_id {
            return Err(CryptoError::InvalidInput(
                "UDP packet session ID mismatch".into(),
            ));
        }
        let seq = u64::from_le_bytes(packet[8..16].try_into().unwrap());

        if !self.replay.check_candidate(seq) {
            return Err(CryptoError::Replay("duplicate or stale UDP packet"));
        }

        let aad = udp_aad(&self.dir_tag, session_id, seq);
        let nonce = udp_nonce(session_id, seq);

        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet[16..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CryptoError::Aead(
                    "UDP transport authentication failed (wrong direction or tampered)",
                )
            })?;

        self.replay.commit(seq);
        Ok(plaintext)
    }
}

// SAFETY INVARIANT: Each `VoiceEpochKey` is uniquely derived per `(channel_id, full_u64_epoch)`
// and never shared across epochs; `voice_aad` binds the full 64-bit epoch, sender, and instance.
fn voice_nonce(epoch: EpochId, seq: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&(epoch as u32).to_le_bytes());
    b[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(b)
}

fn voice_aad(
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[..8].copy_from_slice(b"CCORDV6!");
    aad[8..16].copy_from_slice(&channel_id.to_le_bytes());
    aad[16..24].copy_from_slice(&epoch.to_le_bytes());
    aad[24..32].copy_from_slice(&sender_id.to_le_bytes());
    aad[32..40].copy_from_slice(&sender_instance_id.to_le_bytes());
    aad[40..48].copy_from_slice(&seq.to_le_bytes());
    aad
}

fn voice_sig_digest(
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_VOICE_SENDER_SIG);
    h.update(&channel_id.to_le_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&sender_id.to_le_bytes());
    h.update(&sender_instance_id.to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&(ciphertext.len() as u32).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

/// Encrypts a voice frame end-to-end using an isolated `VoiceEpochKey` and signs with Ed25519.
pub fn seal_voice_e2ee(
    voice_key: &VoiceEpochKey,
    sender_identity: &HybridUserIdentity,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
    kind: &VoicePayloadKind,
) -> Result<VoiceE2eePacket, CryptoError> {
    let sender_key =
        voice_key.derive_sender_key(DOMAIN_GROUP_VOICE_KEY, sender_id, sender_instance_id);
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let plain = Zeroizing::new(encode_bounded(kind, MAX_UDP_PACKET_LEN - 160)?);
    let nonce = voice_nonce(voice_key.epoch, seq);
    let aad = voice_aad(
        voice_key.channel_id,
        voice_key.epoch,
        sender_id,
        sender_instance_id,
        seq,
    );
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Aead("E2EE voice encryption failed"))?;
    let sig_digest = voice_sig_digest(
        voice_key.channel_id,
        voice_key.epoch,
        sender_id,
        sender_instance_id,
        seq,
        &ciphertext,
    );
    let ed25519_sig = sender_identity.sign_ed25519(&sig_digest);
    Ok(VoiceE2eePacket {
        channel_id: voice_key.channel_id,
        sender_id,
        epoch: voice_key.epoch,
        sender_instance_id,
        seq,
        ciphertext,
        ed25519_sig,
    })
}

/// Verifies sender Ed25519 signature, decrypts AEAD (`CCORDV6!`), and validates voice payload bounds
/// without advancing `replay_guard` on failure.
pub fn open_voice_e2ee_stateless(
    voice_key: &VoiceEpochKey,
    sender_ed25519_vk: &[u8; 32],
    packet: &VoiceE2eePacket,
) -> Result<VoicePayloadKind, CryptoError> {
    if packet.channel_id != voice_key.channel_id || packet.epoch != voice_key.epoch {
        return Err(CryptoError::InvalidInput(
            "voice packet channel or epoch mismatch".into(),
        ));
    }
    let sig_digest = voice_sig_digest(
        packet.channel_id,
        packet.epoch,
        packet.sender_id,
        packet.sender_instance_id,
        packet.seq,
        &packet.ciphertext,
    );
    verify_user_ed25519_signature(sender_ed25519_vk, &sig_digest, &packet.ed25519_sig)?;

    let sender_key = voice_key.derive_sender_key(
        DOMAIN_GROUP_VOICE_KEY,
        packet.sender_id,
        packet.sender_instance_id,
    );
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let nonce = voice_nonce(packet.epoch, packet.seq);
    let aad = voice_aad(
        packet.channel_id,
        packet.epoch,
        packet.sender_id,
        packet.sender_instance_id,
        packet.seq,
    );
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CryptoError::Aead("E2EE voice decryption failed (tampered or wrong key)")
            })?,
    );
    Ok(decode_voice_payload(&plain)?)
}

/// Decrypts an incoming E2EE audio frame and advances `replay_guard` ONLY after signature, AEAD, & payload bounds pass.
pub fn open_voice_e2ee(
    voice_key: &VoiceEpochKey,
    sender_ed25519_vk: &[u8; 32],
    packet: &VoiceE2eePacket,
    replay_guard: &mut ReplayWindow,
) -> Result<VoicePayloadKind, CryptoError> {
    if !replay_guard.check_candidate(packet.seq) {
        return Err(CryptoError::Replay("duplicate or stale E2EE voice packet"));
    }
    let payload = open_voice_e2ee_stateless(voice_key, sender_ed25519_vk, packet)?;
    replay_guard.commit(packet.seq);
    Ok(payload)
}
