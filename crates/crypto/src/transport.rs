use crate::auth::random_bytes;
use crate::error::CryptoError;
use crate::identity::{
    HybridServerIdentity, composite_identity_fingerprint, format_fingerprint_short,
};
use blake3::Hasher;
use cescord_proto::codec::{decode_client_hello, decode_server_hello};
use cescord_proto::{ClientHello, MAX_PREAUTH_FRAME_LEN, PROTOCOL_VERSION, ServerHello};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use ml_kem::{
    Ciphertext, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, Key, KeyExport},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN_TRANSCRIPT: &str = "CesCord-v5-HybridPQC-Transcript";
const DOMAIN_COMBINER: &str = "CesCord-v5-X25519-MLKEM768-MasterSecret";

/// Rekey automatically after 1,048,576 encrypted TCP frames on one key epoch.
pub const REKEY_INTERVAL_FRAMES: u64 = 1 << 20;

/// Session ciphers + rekey chain derived from the Hybrid X25519 + ML-KEM-768 combiner,
/// strictly separating directional C2S and S2C keys for both TCP and UDP transport.
pub struct SessionKeyMaterial {
    pub c2s_tcp_cipher: ChaCha20Poly1305,
    pub s2c_tcp_cipher: ChaCha20Poly1305,
    pub c2s_udp_voice_cipher: ChaCha20Poly1305,
    pub s2c_udp_voice_cipher: ChaCha20Poly1305,
    pub rekey_chain_key: Zeroizing<[u8; 32]>,
    pub server_fingerprint: [u8; 32],
    pub transcript_hash: [u8; 32],
}

pub struct ClientHandshakeState {
    client_hello: ClientHello,
    x25519_sk: Option<EphemeralSecret>,
    mlkem_dk: <MlKem768 as Kem>::DecapsulationKey,
}

impl Drop for ClientHandshakeState {
    fn drop(&mut self) {
        self.x25519_sk.take();
    }
}

pub fn client_begin_handshake() -> Result<(ClientHandshakeState, ClientHello), CryptoError> {
    let client_random = random_bytes::<32>()?;
    let x25519_sk = EphemeralSecret::random();
    let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
    let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
    let mlkem768_ek = mlkem_ek.to_bytes().as_slice().to_vec();

    let hello = ClientHello {
        version: PROTOCOL_VERSION,
        client_random,
        x25519_pk,
        mlkem768_ek,
    };

    Ok((
        ClientHandshakeState {
            client_hello: hello.clone(),
            x25519_sk: Some(x25519_sk),
            mlkem_dk,
        },
        hello,
    ))
}

pub fn server_respond_handshake(
    identity: &HybridServerIdentity,
    client_hello: &ClientHello,
) -> Result<(ServerHello, SessionKeyMaterial), CryptoError> {
    if client_hello.version != PROTOCOL_VERSION {
        return Err(CryptoError::ProtocolVersionMismatch {
            got: client_hello.version,
            expected: PROTOCOL_VERSION,
        });
    }

    let ek_arr =
        Key::<EncapsulationKey<MlKem768>>::try_from(client_hello.mlkem768_ek.as_slice())
            .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 encapsulation key length"))?;
    let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 public key failed FIPS 203 check"))?;

    let server_random = random_bytes::<32>()?;
    let s_x25519_sk = EphemeralSecret::random();
    let s_x25519_pk = X25519PublicKey::from(&s_x25519_sk).to_bytes();

    let c_x25519_pk = X25519PublicKey::from(client_hello.x25519_pk);
    let shared = s_x25519_sk.diffie_hellman(&c_x25519_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 shared secret rejected",
        ));
    }
    let ss_classic = Zeroizing::new(*shared.as_bytes());

    let (mlkem_ct, ss_pqc_arr) = mlkem_ek.encapsulate();
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

    let ed_sk = identity.ed25519_signing_key();
    let ed_vk = identity.cached_ed25519_vk();
    let pq_sk = identity.mldsa65_signing_key();
    let pq_vk = identity.cached_mldsa65_vk();

    let transcript = compute_transcript_hash(
        client_hello,
        PROTOCOL_VERSION,
        &server_random,
        &s_x25519_pk,
        mlkem_ct.as_slice(),
        &ed_vk,
        pq_vk,
    );

    use ed25519_dalek::Signer as _;
    let ed_sig = ed_sk.sign(&transcript).to_bytes().to_vec();
    let pq_sig = pq_sk.sign(&transcript).encode().as_slice().to_vec();

    let server_fp = identity.fingerprint();
    let keys = derive_hybrid_session_keys(
        &ss_classic,
        &client_hello.x25519_pk,
        &s_x25519_pk,
        &ss_pqc,
        mlkem_ct.as_slice(),
        &transcript,
        server_fp,
    );

    let server_hello = ServerHello {
        version: PROTOCOL_VERSION,
        server_random,
        x25519_pk: s_x25519_pk,
        mlkem768_ct: mlkem_ct.as_slice().to_vec(),
        ed25519_vk: ed_vk,
        mldsa65_vk: pq_vk.to_vec(),
        ed25519_sig: ed_sig,
        mldsa65_sig: pq_sig,
    };

    Ok((server_hello, keys))
}

pub fn client_finish_handshake(
    mut state: ClientHandshakeState,
    server_hello: &ServerHello,
    expected_fingerprint: Option<&[u8; 32]>,
) -> Result<SessionKeyMaterial, CryptoError> {
    if server_hello.version != PROTOCOL_VERSION {
        return Err(CryptoError::ProtocolVersionMismatch {
            got: server_hello.version,
            expected: PROTOCOL_VERSION,
        });
    }

    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&server_hello.ed25519_vk)
        .map_err(|_| CryptoError::InvalidKey("invalid server Ed25519 public key"))?;
    let pq_vk_arr = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(
        server_hello.mldsa65_vk.as_slice(),
    )
    .map_err(|_| CryptoError::InvalidKey("invalid server ML-DSA-65 public key length"))?;
    let pq_vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&pq_vk_arr);

    let fingerprint =
        composite_identity_fingerprint(&server_hello.ed25519_vk, &server_hello.mldsa65_vk);
    if let Some(expected) = expected_fingerprint
        && expected != &fingerprint
    {
        return Err(CryptoError::TofuMismatch {
            expected: format_fingerprint_short(expected),
            received: format_fingerprint_short(&fingerprint),
        });
    }

    let transcript = compute_transcript_hash(
        &state.client_hello,
        server_hello.version,
        &server_hello.server_random,
        &server_hello.x25519_pk,
        &server_hello.mlkem768_ct,
        &server_hello.ed25519_vk,
        &server_hello.mldsa65_vk,
    );

    use ed25519_dalek::Verifier as _;
    let ed_sig = ed25519_dalek::Signature::from_slice(&server_hello.ed25519_sig)
        .map_err(|_| CryptoError::SignatureInvalid("malformed server Ed25519 signature"))?;
    ed_vk
        .verify_strict(&transcript, &ed_sig)
        .map_err(|_| CryptoError::SignatureInvalid("server Ed25519 verification failed"))?;

    let pq_sig_arr =
        ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(server_hello.mldsa65_sig.as_slice())
            .map_err(|_| {
                CryptoError::SignatureInvalid("invalid server ML-DSA-65 signature length")
            })?;
    let pq_sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&pq_sig_arr).ok_or(
        CryptoError::SignatureInvalid("malformed server ML-DSA-65 signature"),
    )?;
    pq_vk
        .verify(&transcript, &pq_sig)
        .map_err(|_| CryptoError::SignatureInvalid("server ML-DSA-65 verification failed"))?;

    let x25519_sk = state.x25519_sk.take().ok_or_else(|| {
        CryptoError::MissingState("X25519 handshake state already consumed".into())
    })?;
    let s_x25519_pk = X25519PublicKey::from(server_hello.x25519_pk);
    let shared = x25519_sk.diffie_hellman(&s_x25519_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 shared secret rejected",
        ));
    }
    let ss_classic = Zeroizing::new(*shared.as_bytes());

    let ct = Ciphertext::<MlKem768>::try_from(server_hello.mlkem768_ct.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 ciphertext length"))?;
    let ss_pqc_arr = state.mlkem_dk.decapsulate(&ct);
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

    Ok(derive_hybrid_session_keys(
        &ss_classic,
        &state.client_hello.x25519_pk,
        &server_hello.x25519_pk,
        &ss_pqc,
        &server_hello.mlkem768_ct,
        &transcript,
        fingerprint,
    ))
}

fn compute_transcript_hash(
    client_hello: &ClientHello,
    server_version: u16,
    server_random: &[u8; 32],
    server_x25519_pk: &[u8; 32],
    mlkem768_ct: &[u8],
    ed25519_vk: &[u8; 32],
    mldsa65_vk: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_TRANSCRIPT);
    let update_len_prefixed = |hasher: &mut Hasher, bytes: &[u8]| {
        hasher.update(&(bytes.len() as u32).to_le_bytes());
        hasher.update(bytes);
    };
    h.update(&client_hello.version.to_le_bytes());
    h.update(&client_hello.client_random);
    h.update(&client_hello.x25519_pk);
    update_len_prefixed(&mut h, &client_hello.mlkem768_ek);
    h.update(&server_version.to_le_bytes());
    h.update(server_random);
    h.update(server_x25519_pk);
    update_len_prefixed(&mut h, mlkem768_ct);
    h.update(ed25519_vk);
    update_len_prefixed(&mut h, mldsa65_vk);
    *h.finalize().as_bytes()
}

pub fn derive_hybrid_session_keys(
    ss_classic: &[u8; 32],
    client_x25519_pk: &[u8; 32],
    server_x25519_pk: &[u8; 32],
    ss_pqc: &[u8; 32],
    mlkem_ciphertext: &[u8],
    transcript_hash: &[u8; 32],
    server_fingerprint: [u8; 32],
) -> SessionKeyMaterial {
    let mut combiner = Hasher::new_derive_key(DOMAIN_COMBINER);
    combiner.update(ss_classic);
    combiner.update(client_x25519_pk);
    combiner.update(server_x25519_pk);
    combiner.update(ss_pqc);
    combiner.update(&(mlkem_ciphertext.len() as u32).to_le_bytes());
    combiner.update(mlkem_ciphertext);
    combiner.update(transcript_hash);

    let mut master_arr = *combiner.finalize().as_bytes();
    combiner.reset();
    let master = Zeroizing::new(master_arr);
    master_arr.zeroize();

    let expand = |label: &[u8]| -> Zeroizing<[u8; 32]> {
        let mut kh = Hasher::new_keyed(&master);
        kh.update(label);
        let out = Zeroizing::new(*kh.finalize().as_bytes());
        kh.reset();
        out
    };

    let k_c2s_tcp = expand(b"c2s_tcp_aead_256");
    let k_s2c_tcp = expand(b"s2c_tcp_aead_256");
    let k_c2s_udp = expand(b"c2s_udp_voice_aead_256");
    let k_s2c_udp = expand(b"s2c_udp_voice_aead_256");
    let rekey_chain_key = expand(b"ratchet_rekey_256");

    SessionKeyMaterial {
        c2s_tcp_cipher: ChaCha20Poly1305::new((&*k_c2s_tcp).into()),
        s2c_tcp_cipher: ChaCha20Poly1305::new((&*k_s2c_tcp).into()),
        c2s_udp_voice_cipher: ChaCha20Poly1305::new((&*k_c2s_udp).into()),
        s2c_udp_voice_cipher: ChaCha20Poly1305::new((&*k_s2c_udp).into()),
        rekey_chain_key,
        server_fingerprint,
        transcript_hash: *transcript_hash,
    }
}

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

pub async fn write_preauth_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), CryptoError> {
    let payload = postcard::to_allocvec(msg)
        .map_err(|e| CryptoError::InvalidInput(format!("serialize handshake: {e}")))?;
    if payload.len() > MAX_PREAUTH_FRAME_LEN {
        return Err(CryptoError::InvalidInput(
            "handshake frame exceeds 16 KiB limit".into(),
        ));
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    framed.extend_from_slice(&payload);
    writer
        .write_all(&framed)
        .await
        .map_err(|e| CryptoError::Io(format!("write handshake: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| CryptoError::Io(format!("flush handshake: {e}")))?;
    Ok(())
}

pub fn validate_preauth_frame_len(len_buf: [u8; 4]) -> Result<usize, CryptoError> {
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PREAUTH_FRAME_LEN {
        return Err(CryptoError::InvalidInput(format!(
            "handshake frame length rejected ({len} bytes, max {MAX_PREAUTH_FRAME_LEN})"
        )));
    }
    Ok(len)
}

async fn read_preauth_bytes<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, CryptoError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| CryptoError::Io(format!("read handshake length: {e}")))?;
    let len = validate_preauth_frame_len(len_buf)?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| CryptoError::Io(format!("read handshake payload: {e}")))?;
    Ok(buf)
}

pub async fn read_client_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ClientHello, CryptoError> {
    let buf = read_preauth_bytes(reader).await?;
    Ok(decode_client_hello(&buf)?)
}

pub async fn read_server_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ServerHello, CryptoError> {
    let buf = read_preauth_bytes(reader).await?;
    Ok(decode_server_hello(&buf)?)
}

pub async fn read_preauth_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, CryptoError> {
    let buf = read_preauth_bytes(reader).await?;
    Ok(cescord_proto::codec::decode_bounded(
        &buf,
        MAX_PREAUTH_FRAME_LEN,
    )?)
}

pub struct DirectionalStreamState {
    cipher: ChaCha20Poly1305,
    chain_key: Zeroizing<[u8; 32]>,
    epoch: u32,
    seq: u64,
}

impl DirectionalStreamState {
    pub fn new(cipher: ChaCha20Poly1305, chain_key: Zeroizing<[u8; 32]>, label: &str) -> Self {
        let mut h = Hasher::new_keyed(&chain_key);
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

    pub fn ratchet(&mut self) -> Result<(), CryptoError> {
        self.epoch = self
            .epoch
            .checked_add(1)
            .ok_or(CryptoError::RatchetExhausted(
                "TCP transport rekey epoch u32::MAX exhausted",
            ))?;
        self.seq = 0;

        let mut kh = Hasher::new_keyed(&self.chain_key);
        kh.update(b"cescord_next_key");
        kh.update(&self.epoch.to_le_bytes());
        let next_key = Zeroizing::new(*kh.finalize().as_bytes());
        kh.reset();

        let mut ch = Hasher::new_keyed(&self.chain_key);
        ch.update(b"cescord_next_chain");
        ch.update(&self.epoch.to_le_bytes());
        let next_chain = Zeroizing::new(*ch.finalize().as_bytes());
        ch.reset();

        self.cipher = ChaCha20Poly1305::new((&*next_key).into());
        self.chain_key = next_chain;
        Ok(())
    }

    pub fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.seq >= REKEY_INTERVAL_FRAMES {
            self.ratchet()?;
        }
        let seq = self.seq;
        let nonce = make_nonce(self.epoch, seq);
        let aad = make_aad(b"CCORDTCP", self.epoch, seq);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Aead("TCP ChaCha20-Poly1305 encryption failed"))?;
        self.seq += 1;
        Ok(ct)
    }

    pub fn open_bytes(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if self.seq >= REKEY_INTERVAL_FRAMES {
            self.ratchet()?;
        }
        let seq = self.seq;
        let nonce = make_nonce(self.epoch, seq);
        let aad = make_aad(b"CCORDTCP", self.epoch, seq);
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    CryptoError::Aead("TCP frame authentication failed (tampered or out-of-sync)")
                })?,
        );
        self.seq += 1;
        Ok(plain)
    }
}

pub struct EncryptedTcpWriter<W> {
    inner: W,
    state: DirectionalStreamState,
    max_frame_len: usize,
    write_buf: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> EncryptedTcpWriter<W> {
    pub fn new(
        inner: W,
        cipher: ChaCha20Poly1305,
        chain_key: Zeroizing<[u8; 32]>,
        label: &str,
        max_frame_len: usize,
    ) -> Self {
        Self {
            inner,
            state: DirectionalStreamState::new(cipher, chain_key, label),
            max_frame_len,
            write_buf: Vec::with_capacity(4096),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }

    pub fn ratchet(&mut self) -> Result<(), CryptoError> {
        self.state.ratchet()
    }

    pub async fn send<T: Serialize>(&mut self, msg: &T) -> Result<(), CryptoError> {
        let plain = Zeroizing::new(
            postcard::to_allocvec(msg)
                .map_err(|e| CryptoError::InvalidInput(format!("serialize frame: {e}")))?,
        );
        if plain.len() > self.max_frame_len {
            return Err(CryptoError::InvalidInput("frame exceeds max size".into()));
        }
        let ct = self.state.seal_bytes(&plain)?;
        if ct.len() > self.max_frame_len + 32 {
            return Err(CryptoError::InvalidInput(
                "ciphertext exceeds max size".into(),
            ));
        }
        self.write_buf.clear();
        self.write_buf.reserve(4 + ct.len());
        self.write_buf
            .extend_from_slice(&(ct.len() as u32).to_le_bytes());
        self.write_buf.extend_from_slice(&ct);
        self.inner
            .write_all(&self.write_buf)
            .await
            .map_err(|e| CryptoError::Io(format!("TCP write frame: {e}")))?;
        self.inner
            .flush()
            .await
            .map_err(|e| CryptoError::Io(format!("TCP flush: {e}")))?;
        if self.write_buf.capacity() > 256 * 1024 {
            self.write_buf.shrink_to(64 * 1024);
        }
        Ok(())
    }
}

pub struct EncryptedTcpReader<R> {
    inner: R,
    state: DirectionalStreamState,
    max_frame_len: usize,
}

impl<R: AsyncRead + Unpin> EncryptedTcpReader<R> {
    pub fn new(
        inner: R,
        cipher: ChaCha20Poly1305,
        chain_key: Zeroizing<[u8; 32]>,
        label: &str,
        max_frame_len: usize,
    ) -> Self {
        Self {
            inner,
            state: DirectionalStreamState::new(cipher, chain_key, label),
            max_frame_len,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.state.epoch()
    }

    pub fn ratchet(&mut self) -> Result<(), CryptoError> {
        self.state.ratchet()
    }

    pub async fn recv_raw(&mut self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut len_buf = [0u8; 4];
        self.inner
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| CryptoError::Io(format!("TCP read length: {e}")))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len < 16 || len > self.max_frame_len + 32 {
            return Err(CryptoError::InvalidInput(format!(
                "AEAD frame size rejected ({len} bytes)"
            )));
        }
        let mut ct = vec![0u8; len];
        self.inner
            .read_exact(&mut ct)
            .await
            .map_err(|e| CryptoError::Io(format!("TCP read frame: {e}")))?;
        self.state.open_bytes(&ct)
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T, CryptoError> {
        let raw = self.recv_raw().await?;
        Ok(cescord_proto::codec::decode_bounded(
            &raw,
            self.max_frame_len,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directional_stream_ratchet_refuses_u32_wraparound() {
        let key = Zeroizing::new([0x42u8; 32]);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let mut st = DirectionalStreamState::new(cipher, key, "c2s");
        st.epoch = u32::MAX;
        assert!(matches!(
            st.ratchet(),
            Err(CryptoError::RatchetExhausted(_))
        ));
        assert_eq!(st.epoch(), u32::MAX);
    }
}
