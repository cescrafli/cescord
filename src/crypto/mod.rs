pub mod auth;
pub mod hybrid_pqc;

use crate::protocol::{MAX_AUTH_FRAME_LEN, MAX_PREAUTH_FRAME_LEN, MAX_UDP_PACKET_LEN};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Rekey automatically after 1,048,576 encrypted TCP frames on one key epoch.
pub const REKEY_INTERVAL_FRAMES: u64 = 1 << 20;

fn make_nonce(epoch: u32, seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..4].copy_from_slice(&epoch.to_le_bytes());
    bytes[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(bytes)
}

fn make_aad(domain: &[u8], epoch: u32, seq: u64) -> [u8; 20] {
    let mut aad = [0u8; 20];
    aad[..8].copy_from_slice(&domain[..8]);
    aad[8..12].copy_from_slice(&epoch.to_le_bytes());
    aad[12..20].copy_from_slice(&seq.to_le_bytes());
    aad
}

/// Writes an unencrypted handshake frame (`<= 16 KiB`) with explicit length prefix.
pub async fn write_preauth_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), String> {
    let payload = postcard::to_allocvec(msg).map_err(|e| format!("Serialize handshake: {e}"))?;
    if payload.len() > MAX_PREAUTH_FRAME_LEN {
        return Err("Handshake frame melebihi batas 16 KiB.".into());
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&len_bytes)
        .await
        .map_err(|e| format!("Tulis panjang handshake: {e}"))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| format!("Tulis payload handshake: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("Flush handshake: {e}"))?;
    Ok(())
}

/// Reads an unencrypted handshake frame (`<= 16 KiB`), rejecting oversized length before allocation.
pub async fn read_preauth_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("Baca panjang handshake: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PREAUTH_FRAME_LEN {
        return Err(format!(
            "Ukuran frame handshake ditolak ({len} byte, maks {MAX_PREAUTH_FRAME_LEN})."
        ));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("Baca payload handshake: {e}"))?;
    postcard::from_bytes(&buf).map_err(|e| format!("Decode handshake rusak: {e}"))
}

/// Directional AEAD stream ratchet state (shared symmetrically between client and server).
pub struct DirectionalStreamState {
    cipher: ChaCha20Poly1305,
    chain_key: Zeroizing<[u8; 32]>,
    epoch: u32,
    seq: u64,
}

impl DirectionalStreamState {
    pub fn new(cipher: ChaCha20Poly1305, chain_key: Zeroizing<[u8; 32]>, label: &str) -> Self {
        let mut h = blake3::Hasher::new_keyed(&chain_key);
        h.update(label.as_bytes());
        let dir_chain = Zeroizing::new(*h.finalize().as_bytes());
        Self {
            cipher,
            chain_key: dir_chain,
            epoch: 0,
            seq: 0,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Advances the directional ratchet to the next 256-bit ChaCha20-Poly1305 key.
    pub fn ratchet(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.seq = 0;

        let mut kh = blake3::Hasher::new_keyed(&self.chain_key);
        kh.update(b"cescord_next_key");
        kh.update(&self.epoch.to_le_bytes());
        let next_key = Zeroizing::new(*kh.finalize().as_bytes());

        let mut ch = blake3::Hasher::new_keyed(&self.chain_key);
        ch.update(b"cescord_next_chain");
        ch.update(&self.epoch.to_le_bytes());
        let next_chain = Zeroizing::new(*ch.finalize().as_bytes());

        self.cipher = ChaCha20Poly1305::new((&*next_key).into());
        self.chain_key = next_chain;
    }

    pub fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if self.seq >= REKEY_INTERVAL_FRAMES {
            self.ratchet();
        }
        let seq = self.seq;
        self.seq += 1;
        let nonce = make_nonce(self.epoch, seq);
        let aad = make_aad(b"CCORDTCP", self.epoch, seq);
        self.cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "Enkripsi ChaCha20-Poly1305 gagal.".to_string())
    }

    pub fn open_bytes(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        if self.seq >= REKEY_INTERVAL_FRAMES {
            self.ratchet();
        }
        let seq = self.seq;
        self.seq += 1;
        let nonce = make_nonce(self.epoch, seq);
        let aad = make_aad(b"CCORDTCP", self.epoch, seq);
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "Autentikasi frame AEAD TCP gagal (tampering/out-of-sync).".to_string())
    }
}

pub struct EncryptedTcpWriter<W> {
    inner: W,
    state: DirectionalStreamState,
}

impl<W: AsyncWrite + Unpin> EncryptedTcpWriter<W> {
    pub fn new(inner: W, cipher: ChaCha20Poly1305, chain_key: Zeroizing<[u8; 32]>, label: &str) -> Self {
        Self {
            inner,
            state: DirectionalStreamState::new(cipher, chain_key, label),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }

    pub fn ratchet(&mut self) {
        self.state.ratchet();
    }

    pub async fn send<T: Serialize>(&mut self, msg: &T) -> Result<(), String> {
        let plain = postcard::to_allocvec(msg).map_err(|e| format!("Serialize frame: {e}"))?;
        if plain.len() > MAX_AUTH_FRAME_LEN {
            return Err("Frame terlalu besar untuk dikirim.".into());
        }
        let ct = self.state.seal_bytes(&plain)?;
        if ct.len() > MAX_AUTH_FRAME_LEN + 32 {
            return Err("Ciphertext melebihi batas.".into());
        }
        self.inner
            .write_all(&(ct.len() as u32).to_le_bytes())
            .await
            .map_err(|e| format!("TCP write len: {e}"))?;
        self.inner
            .write_all(&ct)
            .await
            .map_err(|e| format!("TCP write frame: {e}"))?;
        self.inner
            .flush()
            .await
            .map_err(|e| format!("TCP flush: {e}"))?;
        Ok(())
    }
}

pub struct EncryptedTcpReader<R> {
    inner: R,
    state: DirectionalStreamState,
}

impl<R: AsyncRead + Unpin> EncryptedTcpReader<R> {
    pub fn new(inner: R, cipher: ChaCha20Poly1305, chain_key: Zeroizing<[u8; 32]>, label: &str) -> Self {
        Self {
            inner,
            state: DirectionalStreamState::new(cipher, chain_key, label),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }

    pub fn ratchet(&mut self) {
        self.state.ratchet();
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T, String> {
        let mut len_buf = [0u8; 4];
        self.inner
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("TCP read len: {e}"))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len < 16 || len > MAX_AUTH_FRAME_LEN + 32 {
            return Err(format!("Ukuran frame AEAD ditolak ({len} byte)."));
        }
        let mut ct = vec![0u8; len];
        self.inner
            .read_exact(&mut ct)
            .await
            .map_err(|e| format!("TCP read body: {e}"))?;
        let plain = self.state.open_bytes(&ct)?;
        postcard::from_bytes(&plain).map_err(|e| format!("Decode frame gagal: {e}"))
    }
}

/// UDP ChaCha20-Poly1305 packet protector with 64-packet sliding anti-replay window.
pub struct UdpVoiceCipher {
    cipher: ChaCha20Poly1305,
    send_counter: u64,
    recv_max_seq: u64,
    recv_window: u64,
    has_received: bool,
}

impl UdpVoiceCipher {
    pub fn new(cipher: ChaCha20Poly1305) -> Self {
        Self {
            cipher,
            send_counter: 0,
            recv_max_seq: 0,
            recv_window: 0,
            has_received: false,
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
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "Enkripsi UDP gagal.".to_string())?;

        let mut packet = Vec::with_capacity(16 + ct.len());
        packet.extend_from_slice(&aad);
        packet.extend_from_slice(&ct);
        if packet.len() > MAX_UDP_PACKET_LEN {
            return Err("Paket suara UDP melebihi batas MTU 1200 byte.".into());
        }
        Ok(packet)
    }

    /// Parses `session_id` without decrypting (for server relay lookup).
    pub fn peek_session_id(packet: &[u8]) -> Option<u64> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return None;
        }
        Some(u64::from_le_bytes(packet[..8].try_into().ok()?))
    }

    /// Authenticates and decrypts a UDP voice packet, rejecting duplicates and stale replays.
    pub fn open_packet(&mut self, expected_session_id: u64, packet: &[u8]) -> Result<Vec<u8>, String> {
        if packet.len() < 32 || packet.len() > MAX_UDP_PACKET_LEN {
            return Err("Ukuran paket UDP di luar batas valid.".into());
        }
        let session_id = u64::from_le_bytes(packet[..8].try_into().unwrap());
        if session_id != expected_session_id {
            return Err("Session ID paket UDP tidak cocok.".into());
        }
        let seq = u64::from_le_bytes(packet[8..16].try_into().unwrap());

        if !self.check_replay_candidate(seq) {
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

        // Commit replay window state only AFTER AEAD authentication succeeds.
        self.commit_replay_seq(seq);
        Ok(plaintext)
    }

    fn check_replay_candidate(&self, seq: u64) -> bool {
        if !self.has_received || seq > self.recv_max_seq {
            return true;
        }
        let diff = self.recv_max_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.recv_window & (1u64 << diff)) == 0
    }

    fn commit_replay_seq(&mut self, seq: u64) {
        if !self.has_received {
            self.has_received = true;
            self.recv_max_seq = seq;
            self.recv_window = 1;
            return;
        }
        if seq > self.recv_max_seq {
            let shift = seq - self.recv_max_seq;
            self.recv_window = if shift >= 64 {
                1
            } else {
                (self.recv_window << shift) | 1
            };
            self.recv_max_seq = seq;
        } else {
            let diff = self.recv_max_seq - seq;
            if diff < 64 {
                self.recv_window |= 1u64 << diff;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hybrid_pqc::{
        HybridServerIdentity, client_begin_handshake, client_finish_handshake,
        server_respond_handshake,
    };

    #[test]
    fn hybrid_pqc_handshake_succeeds_and_encrypts_bidirectionally() {
        let id = HybridServerIdentity::generate().unwrap();
        let (c_state, c_hello) = client_begin_handshake().unwrap();
        let (s_hello, s_keys) = server_respond_handshake(&id, &c_hello).unwrap();
        let fp = id.fingerprint();
        let c_keys = client_finish_handshake(c_state, &s_hello, Some(&fp)).unwrap();

        let mut c_tx = DirectionalStreamState::new(c_keys.c2s_tcp_cipher, c_keys.rekey_chain_key.clone(), "c2s");
        let mut s_rx = DirectionalStreamState::new(s_keys.c2s_tcp_cipher, s_keys.rekey_chain_key.clone(), "c2s");

        let ct = c_tx.seal_bytes(b"halo kuantum").unwrap();
        let pt = s_rx.open_bytes(&ct).unwrap();
        assert_eq!(pt, b"halo kuantum");

        // Key ratcheting advances epoch seamlessly on both ends
        c_tx.ratchet();
        s_rx.ratchet();
        let ct2 = c_tx.seal_bytes(b"setelah ratchet").unwrap();
        let pt2 = s_rx.open_bytes(&ct2).unwrap();
        assert_eq!(pt2, b"setelah ratchet");
    }

    #[test]
    fn partial_pqc_signature_tamper_must_fail() {
        let id = HybridServerIdentity::generate().unwrap();
        let (c_state, c_hello) = client_begin_handshake().unwrap();
        let (mut s_hello, _) = server_respond_handshake(&id, &c_hello).unwrap();
        s_hello.mldsa65_sig[10] ^= 0xFF;

        let err = client_finish_handshake(c_state, &s_hello, None)
            .err()
            .expect("Tampered ML-DSA-65 signature must be rejected even if Ed25519 is intact");
        assert!(err.contains("ML-DSA-65"));
    }

    #[test]
    fn partial_classical_signature_tamper_must_fail() {
        let id = HybridServerIdentity::generate().unwrap();
        let (c_state, c_hello) = client_begin_handshake().unwrap();
        let (mut s_hello, _) = server_respond_handshake(&id, &c_hello).unwrap();
        s_hello.ed25519_sig[5] ^= 0xFF;

        let err = client_finish_handshake(c_state, &s_hello, None)
            .err()
            .expect("Tampered Ed25519 signature must be rejected even if ML-DSA-65 is intact");
        assert!(err.contains("Ed25519"));
    }

    #[test]
    fn mlkem_ciphertext_tamper_triggers_implicit_rejection_mismatch() {
        use ml_kem::{MlKem768, kem::{Decapsulate, Encapsulate, Kem}};
        let (dk, ek) = MlKem768::generate_keypair();
        let (mut ct, k_send) = ek.encapsulate();
        ct[42] ^= 0x55;
        let k_recv = dk.decapsulate(&ct);
        assert_ne!(k_send, k_recv, "FIPS 203 implicit rejection must yield distinct key");

        let id = HybridServerIdentity::generate().unwrap();
        let (c_state, c_hello) = client_begin_handshake().unwrap();
        let (s_hello, s_keys) = server_respond_handshake(&id, &c_hello).unwrap();
        let c_keys = client_finish_handshake(c_state, &s_hello, None).unwrap();
        let mut c_tx = DirectionalStreamState::new(c_keys.c2s_tcp_cipher, c_keys.rekey_chain_key, "c2s");
        let mut s_rx = DirectionalStreamState::new(s_keys.c2s_tcp_cipher, s_keys.rekey_chain_key, "c2s");
        let mut aead_ct = c_tx.seal_bytes(b"rahasia").unwrap();
        aead_ct[0] ^= 0x01;
        assert!(s_rx.open_bytes(&aead_ct).is_err());

        // Also test TOFU mismatch rejection
        let (c_state2, c_hello2) = client_begin_handshake().unwrap();
        let (s_hello2, _) = server_respond_handshake(&id, &c_hello2).unwrap();
        let wrong_fp = [0xAAu8; 32];
        assert!(client_finish_handshake(c_state2, &s_hello2, Some(&wrong_fp)).is_err());
    }

    #[test]
    fn udp_replay_window_blocks_duplicates_and_stale_packets() {
        let id = HybridServerIdentity::generate().unwrap();
        let (c_state, c_hello) = client_begin_handshake().unwrap();
        let (s_hello, s_keys) = server_respond_handshake(&id, &c_hello).unwrap();
        let c_keys = client_finish_handshake(c_state, &s_hello, None).unwrap();

        let mut tx = UdpVoiceCipher::new(c_keys.udp_voice_cipher);
        let mut rx = UdpVoiceCipher::new(s_keys.udp_voice_cipher);

        let p0 = tx.seal_packet(7, b"pkt0").unwrap();
        let p1 = tx.seal_packet(7, b"pkt1").unwrap();
        let p2 = tx.seal_packet(7, b"pkt2").unwrap();

        assert_eq!(rx.open_packet(7, &p2).unwrap(), b"pkt2");
        assert_eq!(rx.open_packet(7, &p0).unwrap(), b"pkt0"); // out of order within window OK
        assert!(rx.open_packet(7, &p0).is_err()); // replay rejected!
        assert_eq!(rx.open_packet(7, &p1).unwrap(), b"pkt1");
        assert!(rx.open_packet(99, &p1).is_err()); // wrong session rejected!
    }

    #[test]
    fn argon2id_password_hashing_and_verification() {
        let h = auth::hash_password("bebek-kuantum-123").unwrap();
        assert!(auth::verify_password("bebek-kuantum-123", &h));
        assert!(!auth::verify_password("salah", &h));
    }
}
