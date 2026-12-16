use crate::identity::{
    HybridUserIdentity, csprng_bytes, user_bundle_fingerprint, verify_user_hybrid_signature,
};
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use blake3::Hasher;
use cescord_proto::{AuthProof, MAX_PASSWORD_LEN, PublicIdentityKeys};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const DOMAIN_AUTH_BIND: &str = "CesCord-v3-AuthBind";
const DOMAIN_TOKEN_DIGEST: &str = "CesCord-v1-SessionTokenDigest";
const DOMAIN_PASSWORD_VAULT_AAD: &[u8] = b"CesCord-v5-IdentityVault-PW";
const DOMAIN_SESSION_VAULT_AAD: &[u8] = b"CesCord-v5-SessionVault-Key";

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    csprng_bytes::<N>()
}

/// Hashes a user password with Argon2id (random per-user salt, PHC format, bounded length).
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err("Password harus 1..=128 byte.".into());
    }
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| format!("Gagal hash password Argon2id: {e}"))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC string.
pub fn verify_password(password: &str, stored_phc: &str) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(stored_phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Derives the storage lookup digest of a session token so raw tokens never sit in DB.
pub fn token_digest(token: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Hasher::new_derive_key(DOMAIN_TOKEN_DIGEST);
    hasher.update(token);
    *hasher.finalize().as_bytes()
}

/// Encrypted local storage blob protecting a user's private Hybrid Identity keys at rest.
/// Stores explicit Argon2id parameters so future library upgrades never break vault decryption.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedIdentityVault {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn derive_vault_key(
    secret: &[u8],
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if secret.is_empty() || secret.len() > MAX_PASSWORD_LEN {
        return Err("Secret pembuka vault kunci harus 1..=128 byte.".into());
    }
    if p_cost == 0
        || p_cost > 16
        || t_cost == 0
        || t_cost > 16
        || m_cost_kib < 8 * p_cost
        || m_cost_kib > 256 * 1024
    {
        return Err("Parameter Argon2id vault di luar batas aman.".into());
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("Parameter Argon2id vault tidak valid: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *key)
        .map_err(|e| format!("Derivasi kunci vault Argon2 gagal: {e}"))?;
    Ok(key)
}

pub fn seal_identity_vault(
    identity: &HybridUserIdentity,
    secret: &[u8],
) -> Result<EncryptedIdentityVault, String> {
    let salt = random_bytes::<16>()?;
    let nonce_bytes = random_bytes::<12>()?;
    let m_cost_kib = Params::DEFAULT_M_COST;
    let t_cost = Params::DEFAULT_T_COST;
    let p_cost = Params::DEFAULT_P_COST;
    let key = derive_vault_key(secret, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plain = identity.to_secret_bytes();
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &plain[..],
                aad: DOMAIN_PASSWORD_VAULT_AAD,
            },
        )
        .map_err(|_| "Enkripsi vault identitas user gagal.".to_string())?;
    Ok(EncryptedIdentityVault {
        m_cost_kib,
        t_cost,
        p_cost,
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

pub fn open_identity_vault(
    vault: &EncryptedIdentityVault,
    secret: &[u8],
) -> Result<HybridUserIdentity, String> {
    let key = derive_vault_key(
        secret,
        &vault.salt,
        vault.m_cost_kib,
        vault.t_cost,
        vault.p_cost,
    )?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(vault.nonce),
                Payload {
                    msg: &vault.ciphertext,
                    aad: DOMAIN_PASSWORD_VAULT_AAD,
                },
            )
            .map_err(|_| {
                "Password/kunci pembuka vault identitas lokal salah atau vault korup.".to_string()
            })?,
    );
    HybridUserIdentity::from_secret_bytes(&plain)
}

/// Encrypts a local key vault with a raw 32-byte key protected by the OS keystore.
pub fn seal_vault_with_raw_key(
    identity: &HybridUserIdentity,
    raw_key: &[u8; 32],
) -> Result<EncryptedIdentityVault, String> {
    let salt = random_bytes::<16>()?;
    let nonce_bytes = random_bytes::<12>()?;
    let mut derived = Zeroizing::new([0u8; 32]);
    let mut h = Hasher::new_derive_key("CesCord-v5-SessionVault");
    h.update(raw_key);
    h.update(&salt);
    *derived = *h.finalize().as_bytes();
    let cipher = ChaCha20Poly1305::new((&*derived).into());
    let plain = identity.to_secret_bytes();
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &plain[..],
                aad: DOMAIN_SESSION_VAULT_AAD,
            },
        )
        .map_err(|_| "Enkripsi vault sesi lokal gagal.".to_string())?;
    Ok(EncryptedIdentityVault {
        m_cost_kib: 0,
        t_cost: 0,
        p_cost: 0,
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

pub fn open_vault_with_raw_key(
    vault: &EncryptedIdentityVault,
    raw_key: &[u8; 32],
) -> Result<HybridUserIdentity, String> {
    let mut derived = Zeroizing::new([0u8; 32]);
    let mut h = Hasher::new_derive_key("CesCord-v5-SessionVault");
    h.update(raw_key);
    h.update(&vault.salt);
    *derived = *h.finalize().as_bytes();
    let cipher = ChaCha20Poly1305::new((&*derived).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(vault.nonce),
                Payload {
                    msg: &vault.ciphertext,
                    aad: DOMAIN_SESSION_VAULT_AAD,
                },
            )
            .map_err(|_| "Gagal membuka vault sesi auto-login.".to_string())?,
    );
    HybridUserIdentity::from_secret_bytes(&plain)
}

/// Computes the domain-separated authentication challenge bound to the live handshake transcript.
pub fn compute_auth_challenge(
    transcript_hash: &[u8; 32],
    context_label: &str,
    keys: &PublicIdentityKeys,
) -> [u8; 32] {
    let fp = user_bundle_fingerprint(keys);
    let mut h = Hasher::new_derive_key(DOMAIN_AUTH_BIND);
    h.update(transcript_hash);
    h.update(&(context_label.len() as u32).to_le_bytes());
    h.update(context_label.as_bytes());
    h.update(&fp);
    *h.finalize().as_bytes()
}

/// Signs an authentication request using BOTH Ed25519 and ML-DSA-65 bound to `transcript_hash`.
pub fn sign_auth_proof(
    identity: &HybridUserIdentity,
    transcript_hash: &[u8; 32],
    context_label: &str,
) -> AuthProof {
    let keys = identity.public_keys();
    let challenge = compute_auth_challenge(transcript_hash, context_label, &keys);
    let (ed25519_sig, mldsa65_sig) = identity.sign_hybrid(&challenge);
    AuthProof {
        ed25519_sig,
        mldsa65_sig,
    }
}

/// Verifies BOTH Ed25519 and ML-DSA-65 signatures on a transcript-bound `AuthProof`.
pub fn verify_auth_proof(
    keys: &PublicIdentityKeys,
    transcript_hash: &[u8; 32],
    context_label: &str,
    proof: &AuthProof,
) -> Result<(), String> {
    let challenge = compute_auth_challenge(transcript_hash, context_label, keys);
    verify_user_hybrid_signature(keys, &challenge, &proof.ed25519_sig, &proof.mldsa65_sig)
}
