use crate::group_keys::{ChannelEpochKey, ReplayWindow};
use cescord_proto::{
    ChannelId, EpochId, MAX_UDP_PACKET_LEN, UserId, VoiceE2eePacket, VoicePayloadKind,
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};

const DOMAIN_GROUP_VOICE_KEY: &str = "CesCord-v3-GroupVoiceSenderKey";

/// UDP transport AEAD cipher between a client and the blind UDP relay server (prevents LAN spoofing).
pub struct UdpVoiceCipher {
    cipher: ChaCha20Poly1305,
    send_counter: u64,
    replay: ReplayWindow,
}

impl UdpVoiceCipher {
    pub fn new(cipher: ChaCha20Poly1305) -> Self {
        Self {
            cipher,
            send_counter: 0,
            replay: ReplayWindow::default(),
        }
    }

    /// Encodes `session_id (8B) || counter (8B) || AEAD(payload)`.
    pub fn seal_packet(&mut self, session_id: u64, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let seq = self.send_counter;
        self.send_counter += 1;

        let mut aad = [0u8; 16];
        aad[..8].copy_from_slice(&session_id.to_le_bytes());
        aad[8..16].copy_from_slice(&seq.to_le_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&(session_id as u32).to_le_bytes());
        nonce_bytes[4..12].copy_from_slice(&seq.to_le_bytes());
        let nonce = Nonce::from(nonce_bytes);

        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "Enkripsi UDP transport gagal.".to_string())?;

        let mut packet = Vec::with_capacity(16 + ct.len());
        packet.extend_from_slice(&aad);
        packet.extend_from_slice(&ct);
        if packet.len() > MAX_UDP_PACKET_LEN {
            return Err("Paket suara UDP melebihi batas MTU 1200 byte.".into());
        }
        Ok(packet)
    }

    pub fn peek_session_id(packet: &[u8]) -> Option<u64> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return None;
        }
        Some(u64::from_le_bytes(packet[..8].try_into().ok()?))
    }

    pub fn open_packet(
        &mut self,
        expected_session_id: u64,
        packet: &[u8],
    ) -> Result<Vec<u8>, String> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return Err("Ukuran paket UDP di luar batas valid.".into());
        }
        let session_id = u64::from_le_bytes(packet[..8].try_into().unwrap());
        if session_id != expected_session_id {
            return Err("Session ID paket UDP tidak cocok.".into());
        }
        let seq = u64::from_le_bytes(packet[8..16].try_into().unwrap());

        if !self.replay.check_candidate(seq) {
            return Err("Paket UDP duplikat atau kedaluwarsa ditolak (anti-replay).".into());
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&(session_id as u32).to_le_bytes());
        nonce_bytes[4..12].copy_from_slice(&seq.to_le_bytes());
        let nonce = Nonce::from(nonce_bytes);

        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet[16..],
                    aad: &packet[..16],
                },
            )
            .map_err(|_| "Autentikasi paket AEAD UDP gagal.".to_string())?;

        self.replay.commit(seq);
        Ok(plaintext)
    }
}

fn voice_nonce(epoch: EpochId, seq: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&(epoch as u32).to_le_bytes());
    b[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(b)
}

fn voice_aad(channel_id: ChannelId, epoch: EpochId, sender_id: UserId, seq: u64) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..8].copy_from_slice(b"CCORDV3A");
    aad[8..16].copy_from_slice(&channel_id.to_le_bytes());
    aad[16..24].copy_from_slice(&epoch.to_le_bytes());
    aad[24..32].copy_from_slice(&sender_id.to_le_bytes());
    aad[32..40].copy_from_slice(&seq.to_le_bytes());
    aad
}

/// Encrypts a voice frame end-to-end under the group's `ChannelEpochKey` so the relay server cannot listen.
pub fn seal_voice_e2ee(
    epoch_key: &ChannelEpochKey,
    sender_id: UserId,
    seq: u64,
    kind: &VoicePayloadKind,
) -> Result<VoiceE2eePacket, String> {
    let sender_key = epoch_key.derive_sender_key(DOMAIN_GROUP_VOICE_KEY, sender_id);
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let plain = postcard::to_allocvec(kind).map_err(|e| format!("Serialize voice E2EE: {e}"))?;
    let nonce = voice_nonce(epoch_key.epoch, seq);
    let aad = voice_aad(epoch_key.channel_id, epoch_key.epoch, sender_id, seq);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| "Enkripsi audio E2EE gagal.".to_string())?;
    Ok(VoiceE2eePacket {
        channel_id: epoch_key.channel_id,
        sender_id,
        epoch: epoch_key.epoch,
        seq,
        ciphertext,
    })
}

/// Decrypts an incoming E2EE audio frame and advances the per-sender replay window ONLY after AEAD passes.
pub fn open_voice_e2ee(
    epoch_key: &ChannelEpochKey,
    packet: &VoiceE2eePacket,
    replay_guard: &mut ReplayWindow,
) -> Result<VoicePayloadKind, String> {
    if packet.channel_id != epoch_key.channel_id || packet.epoch != epoch_key.epoch {
        return Err("Channel atau epoch paket suara E2EE tidak cocok.".into());
    }
    if !replay_guard.check_candidate(packet.seq) {
        return Err("Paket suara E2EE duplikat/kedaluwarsa ditolak.".into());
    }
    let sender_key = epoch_key.derive_sender_key(DOMAIN_GROUP_VOICE_KEY, packet.sender_id);
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let nonce = voice_nonce(packet.epoch, packet.seq);
    let aad = voice_aad(
        packet.channel_id,
        packet.epoch,
        packet.sender_id,
        packet.seq,
    );
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &packet.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "Autentikasi/dekripsi audio E2EE gagal.".to_string())?;
    replay_guard.commit(packet.seq);
    postcard::from_bytes(&plain).map_err(|e| format!("Decode audio E2EE rusak: {e}"))
}
