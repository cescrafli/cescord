use crate::crypto::auth::random_bytes;
use crate::protocol::{ClientHello, PROTOCOL_VERSION, ServerHello};
use blake3::Hasher;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature as PqSignature,
    SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey,
};
use ml_kem::{
    Ciphertext, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, Key, KeyExport},
};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DOMAIN_TRANSCRIPT: &str = "CesCord-v1-HybridPQC-Transcript";
const DOMAIN_COMBINER: &str = "CesCord-v1-X25519-MLKEM768-MasterSecret";
const DOMAIN_IDENTITY_FP: &str = "CesCord-v1-ServerCompositeIdentity";

/// Long-term hybrid server identity combining Classical Ed25519 + NIST FIPS 204 ML-DSA-65.
#[derive(ZeroizeOnDrop)]
pub struct HybridServerIdentity {
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
}

impl HybridServerIdentity {
    /// Generates a fresh Ed25519 + ML-DSA-65 identity seed pair.
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            ed_seed: random_bytes::<32>()?,
            pq_seed: random_bytes::<32>()?,
        })
    }

    /// Loads an existing 64-byte identity seed file (`[ed_seed; 32] || [pq_seed; 32]`).
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 64 {
            return Err("Ukuran seed identitas server tidak valid (harus 64 byte).".into());
        }
        let mut ed_seed = [0u8; 32];
        let mut pq_seed = [0u8; 32];
        ed_seed.copy_from_slice(&bytes[..32]);
        pq_seed.copy_from_slice(&bytes[32..64]);
        Ok(Self { ed_seed, pq_seed })
    }

    pub fn to_seed_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.ed_seed);
        out[32..64].copy_from_slice(&self.pq_seed);
        out
    }

    pub fn ed25519_signing_key(&self) -> EdSigningKey {
        EdSigningKey::from_bytes(&self.ed_seed)
    }

    pub fn mldsa65_signing_key(&self) -> PqSigningKey<MlDsa65> {
        let seed = ml_dsa::Seed::try_from(self.pq_seed.as_slice())
            .expect("32-byte ML-DSA seed always fits");
        PqSigningKey::<MlDsa65>::from_seed(&seed)
    }

    /// Returns the 256-bit composite TOFU fingerprint binding both classical and PQC keys.
    pub fn fingerprint(&self) -> [u8; 32] {
        let ed_vk = self.ed25519_signing_key().verifying_key().to_bytes();
        let pq_vk = self.mldsa65_signing_key().verifying_key().encode();
        composite_identity_fingerprint(&ed_vk, pq_vk.as_slice())
    }
}

/// Computes the 256-bit BLAKE3 composite fingerprint of `Ed25519 || ML-DSA-65` verifying keys.
pub fn composite_identity_fingerprint(ed_vk: &[u8; 32], pq_vk_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_IDENTITY_FP);
    h.update(ed_vk);
    h.update(pq_vk_bytes);
    *h.finalize().as_bytes()
}

pub fn format_fingerprint_short(fp: &[u8; 32]) -> String {
    fp[..8]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn format_fingerprint_hex(fp: &[u8; 32]) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

/// Session ciphers + rekey chain derived from the Hybrid X25519 + ML-KEM-768 combiner.
pub struct SessionKeyMaterial {
    pub c2s_tcp_cipher: ChaCha20Poly1305,
    pub s2c_tcp_cipher: ChaCha20Poly1305,
    pub udp_voice_cipher: ChaCha20Poly1305,
    pub rekey_chain_key: Zeroizing<[u8; 32]>,
    pub server_fingerprint: [u8; 32],
}

/// Client-side ephemeral state kept across `ClientHello` -> `ServerHello`.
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

/// Creates a fresh Hybrid `ClientHello` with ephemeral X25519 + NIST ML-KEM-768 keys.
pub fn client_begin_handshake() -> Result<(ClientHandshakeState, ClientHello), String> {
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

/// Server validates `ClientHello`, encapsulates ML-KEM-768, computes X25519, and dual-signs.
pub fn server_respond_handshake(
    identity: &HybridServerIdentity,
    client_hello: &ClientHello,
) -> Result<(ServerHello, SessionKeyMaterial), String> {
    if client_hello.version != PROTOCOL_VERSION {
        return Err(format!(
            "Versi protokol tidak cocok: client={}, server={}",
            client_hello.version, PROTOCOL_VERSION
        ));
    }

    let ek_arr = Key::<EncapsulationKey<MlKem768>>::try_from(client_hello.mlkem768_ek.as_slice())
        .map_err(|_| "Panjang kunci publik ML-KEM-768 tidak valid.".to_string())?;
    let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| "Kunci publik ML-KEM-768 ditolak validasi FIPS 203.".to_string())?;

    let server_random = random_bytes::<32>()?;
    let s_x25519_sk = EphemeralSecret::random();
    let s_x25519_pk = X25519PublicKey::from(&s_x25519_sk).to_bytes();

    let c_x25519_pk = X25519PublicKey::from(client_hello.x25519_pk);
    let ss_classic = Zeroizing::new(*s_x25519_sk.diffie_hellman(&c_x25519_pk).as_bytes());
    if ss_classic.iter().all(|&b| b == 0) {
        return Err("X25519 menghasilkan shared secret nol (titik lemah ditolak).".into());
    }

    let (mlkem_ct, ss_pqc_arr) = mlkem_ek.encapsulate();
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

    let ed_sk = identity.ed25519_signing_key();
    let ed_vk = ed_sk.verifying_key().to_bytes();
    let pq_sk = identity.mldsa65_signing_key();
    let pq_vk_enc = pq_sk.verifying_key().encode();

    let transcript = compute_transcript_hash(
        client_hello,
        &server_random,
        &s_x25519_pk,
        mlkem_ct.as_slice(),
        &ed_vk,
        pq_vk_enc.as_slice(),
    );

    let ed_sig = ed_sk.sign(&transcript).to_bytes().to_vec();
    let pq_sig = pq_sk.sign(&transcript).encode().as_slice().to_vec();

    let server_fp = composite_identity_fingerprint(&ed_vk, pq_vk_enc.as_slice());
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
        mldsa65_vk: pq_vk_enc.as_slice().to_vec(),
        ed25519_sig: ed_sig,
        mldsa65_sig: pq_sig,
    };

    Ok((server_hello, keys))
}

/// Client checks server dual-signature (Ed25519 AND ML-DSA-65) and optional pinned TOFU key.
pub fn client_finish_handshake(
    mut state: ClientHandshakeState,
    server_hello: &ServerHello,
    expected_fingerprint: Option<&[u8; 32]>,
) -> Result<SessionKeyMaterial, String> {
    if server_hello.version != PROTOCOL_VERSION {
        return Err(format!(
            "Versi protokol server tidak cocok: {}",
            server_hello.version
        ));
    }

    let ed_vk = EdVerifyingKey::from_bytes(&server_hello.ed25519_vk)
        .map_err(|_| "Kunci publik Ed25519 server tidak valid.".to_string())?;
    let pq_vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(server_hello.mldsa65_vk.as_slice())
        .map_err(|_| "Panjang kunci publik ML-DSA-65 server tidak valid.".to_string())?;
    let pq_vk = PqVerifyingKey::<MlDsa65>::decode(&pq_vk_arr);

    let fingerprint =
        composite_identity_fingerprint(&server_hello.ed25519_vk, &server_hello.mldsa65_vk);
    if let Some(expected) = expected_fingerprint
        && expected != &fingerprint
    {
        return Err(format!(
            "PERINGATAN KEAMANAN (TOFU): Identitas kunci server berubah! Diharapkan {}, diterima {}.",
            format_fingerprint_short(expected),
            format_fingerprint_short(&fingerprint)
        ));
    }

    let transcript = compute_transcript_hash(
        &state.client_hello,
        &server_hello.server_random,
        &server_hello.x25519_pk,
        &server_hello.mlkem768_ct,
        &server_hello.ed25519_vk,
        &server_hello.mldsa65_vk,
    );

    // Hybrid AND-verification: BOTH Ed25519 and ML-DSA-65 signatures MUST verify.
    let ed_sig = EdSignature::from_slice(&server_hello.ed25519_sig)
        .map_err(|_| "Format tanda tangan Ed25519 tidak valid.".to_string())?;
    ed_vk
        .verify(&transcript, &ed_sig)
        .map_err(|_| "Verifikasi tanda tangan klasik Ed25519 GAGAL.".to_string())?;

    let pq_sig_arr = EncodedSignature::<MlDsa65>::try_from(server_hello.mldsa65_sig.as_slice())
        .map_err(|_| "Panjang tanda tangan ML-DSA-65 tidak valid.".to_string())?;
    let pq_sig = PqSignature::<MlDsa65>::decode(&pq_sig_arr)
        .ok_or_else(|| "Format tanda tangan ML-DSA-65 rusak.".to_string())?;
    pq_vk
        .verify(&transcript, &pq_sig)
        .map_err(|_| "Verifikasi tanda tangan Post-Quantum ML-DSA-65 GAGAL.".to_string())?;

    // Compute classical X25519 shared secret
    let x25519_sk = state
        .x25519_sk
        .take()
        .ok_or_else(|| "State handshake X25519 sudah terpakai.".to_string())?;
    let s_x25519_pk = X25519PublicKey::from(server_hello.x25519_pk);
    let ss_classic = Zeroizing::new(*x25519_sk.diffie_hellman(&s_x25519_pk).as_bytes());
    if ss_classic.iter().all(|&b| b == 0) {
        return Err("X25519 menghasilkan shared secret nol (ditolak).".into());
    }

    // Decapsulate NIST FIPS 203 ML-KEM-768 ciphertext
    let ct = Ciphertext::<MlKem768>::try_from(server_hello.mlkem768_ct.as_slice())
        .map_err(|_| "Panjang ciphertext ML-KEM-768 tidak valid.".to_string())?;
    let ss_pqc_arr = state.mlkem_dk.decapsulate(&ct);
    let mut ss_pqc = Zeroizing::new([0u8; 32]);
    ss_pqc.copy_from_slice(ss_pqc_arr.as_slice());

    let keys = derive_hybrid_session_keys(
        &ss_classic,
        &state.client_hello.x25519_pk,
        &server_hello.x25519_pk,
        &ss_pqc,
        &server_hello.mlkem768_ct,
        &transcript,
        fingerprint,
    );

    Ok(keys)
}

fn compute_transcript_hash(
    client_hello: &ClientHello,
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
    h.update(server_random);
    h.update(server_x25519_pk);
    update_len_prefixed(&mut h, mlkem768_ct);
    h.update(ed25519_vk);
    update_len_prefixed(&mut h, mldsa65_vk);
    *h.finalize().as_bytes()
}

/// Domain-separated IND-CCA2 Hybrid KEM Combiner over BLAKE3.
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
    let master = Zeroizing::new(master_arr);
    master_arr.zeroize();

    let expand = |label: &[u8]| -> Zeroizing<[u8; 32]> {
        let mut kh = Hasher::new_keyed(&master);
        kh.update(label);
        Zeroizing::new(*kh.finalize().as_bytes())
    };

    let k_c2s = expand(b"c2s_tcp_aead_256");
    let k_s2c = expand(b"s2c_tcp_aead_256");
    let k_udp = expand(b"udp_voice_aead_256");
    let rekey_chain_key = expand(b"ratchet_rekey_256");

    SessionKeyMaterial {
        c2s_tcp_cipher: ChaCha20Poly1305::new((&*k_c2s).into()),
        s2c_tcp_cipher: ChaCha20Poly1305::new((&*k_s2c).into()),
        udp_voice_cipher: ChaCha20Poly1305::new((&*k_udp).into()),
        rekey_chain_key,
        server_fingerprint,
    }
}
