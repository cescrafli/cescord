use crate::error::CryptoError;
use crate::identity::{
    HybridSignedPrekeySecret, HybridUserIdentity, csprng_bytes, user_bundle_fingerprint,
    verify_user_hybrid_signature,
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
const IDENTITY_BACKUP_MAGIC: &[u8; 8] = b"CCIDBKP9";
const MAX_BACKUP_FILE_LEN: usize = 4096;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    csprng_bytes::<N>()
}

/// Hashes a user password with Argon2id (random per-user salt, PHC format, bounded length).
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(CryptoError::InvalidInput(
            "password must be 1..=128 bytes".into(),
        ));
    }
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| CryptoError::Vault(format!("Argon2id hashing failed: {e}")))?;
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
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if secret.is_empty() || secret.len() > MAX_PASSWORD_LEN {
        return Err(CryptoError::Vault(
            "vault unlock secret must be 1..=128 bytes".into(),
        ));
    }
    if p_cost == 0
        || p_cost > 16
        || t_cost == 0
        || t_cost > 16
        || m_cost_kib < 8 * p_cost
        || m_cost_kib > 256 * 1024
    {
        return Err(CryptoError::Vault(
            "Argon2id vault parameters out of safe bounds".into(),
        ));
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::Vault(format!("invalid Argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *key)
        .map_err(|e| CryptoError::Vault(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

fn seal_argon2_vault_envelope(
    plaintext: &[u8],
    secret: &[u8],
    aad: &[u8],
    aead_err: &'static str,
) -> Result<EncryptedIdentityVault, CryptoError> {
    let salt = random_bytes::<16>()?;
    let nonce_bytes = random_bytes::<12>()?;
    let m_cost_kib = Params::DEFAULT_M_COST;
    let t_cost = Params::DEFAULT_T_COST;
    let p_cost = Params::DEFAULT_P_COST;
    let key = derive_vault_key(secret, &salt, m_cost_kib, t_cost, p_cost)?;
    let ciphertext = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead(aead_err))?;
    Ok(EncryptedIdentityVault {
        m_cost_kib,
        t_cost,
        p_cost,
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

fn open_argon2_vault_envelope(
    env: &EncryptedIdentityVault,
    secret: &[u8],
    aad: &[u8],
    err_msg: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = derive_vault_key(secret, &env.salt, env.m_cost_kib, env.t_cost, env.p_cost)?;
    let plain = ChaCha20Poly1305::new((&*key).into())
        .decrypt(
            &Nonce::from(env.nonce),
            Payload {
                msg: &env.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Vault(err_msg.into()))?;
    Ok(Zeroizing::new(plain))
}

fn seal_tagged_argon2_blob(
    magic: &[u8],
    plaintext: &[u8],
    password: &[u8],
    aead_err: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let env = seal_argon2_vault_envelope(plaintext, password, magic, aead_err)?;
    let encoded =
        postcard::to_allocvec(&env).map_err(|e| CryptoError::Vault(format!("encode: {e}")))?;
    let mut out = Zeroizing::new(Vec::with_capacity(magic.len() + encoded.len()));
    out.extend_from_slice(magic);
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn open_tagged_argon2_blob(
    magic: &[u8],
    blob: &[u8],
    max_len: Option<usize>,
    password: &[u8],
    header_err: &'static str,
    decrypt_err: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < magic.len()
        || max_len.is_some_and(|m| blob.len() > m)
        || !blob.starts_with(magic)
    {
        return Err(CryptoError::Vault(header_err.into()));
    }
    let (env, rest): (EncryptedIdentityVault, &[u8]) =
        postcard::take_from_bytes(&blob[magic.len()..])
            .map_err(|e| CryptoError::Vault(format!("decode failed: {e}")))?;
    if !rest.is_empty() {
        return Err(CryptoError::Vault(
            "encrypted envelope contains trailing bytes".into(),
        ));
    }
    open_argon2_vault_envelope(&env, password, magic, decrypt_err)
}

pub fn seal_identity_vault(
    identity: &HybridUserIdentity,
    secret: &[u8],
) -> Result<EncryptedIdentityVault, CryptoError> {
    let plain = identity.to_secret_bytes();
    seal_argon2_vault_envelope(
        &plain[..],
        secret,
        DOMAIN_PASSWORD_VAULT_AAD,
        "identity vault encryption failed",
    )
}

pub fn open_identity_vault(
    vault: &EncryptedIdentityVault,
    secret: &[u8],
) -> Result<HybridUserIdentity, CryptoError> {
    let plain = open_argon2_vault_envelope(
        vault,
        secret,
        DOMAIN_PASSWORD_VAULT_AAD,
        "wrong password or corrupted identity vault",
    )?;
    HybridUserIdentity::from_secret_bytes(&plain)
}

/// Exports a password-encrypted portable backup bundling `identity` + active `HybridSignedPrekeySecret`
/// so moving an account to another PC preserves its monotonic `prekey_id`.
pub fn export_encrypted_identity_backup(
    identity: &HybridUserIdentity,
    active_prekey: &HybridSignedPrekeySecret,
    password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut plain = Zeroizing::new([0u8; 272]);
    let id_bytes = identity.to_secret_bytes();
    let pk_bytes = active_prekey.to_secret_bytes();
    plain[..160].copy_from_slice(&id_bytes[..]);
    plain[160..272].copy_from_slice(&pk_bytes[..]);
    seal_tagged_argon2_blob(
        IDENTITY_BACKUP_MAGIC,
        &plain[..],
        password,
        "identity backup encryption failed",
    )
}

/// Imports a `.cescord-id` portable backup produced by `export_encrypted_identity_backup`.
pub fn import_encrypted_identity_backup(
    blob: &[u8],
    password: &[u8],
) -> Result<(HybridUserIdentity, HybridSignedPrekeySecret), CryptoError> {
    let plain = open_tagged_argon2_blob(
        IDENTITY_BACKUP_MAGIC,
        blob,
        Some(MAX_BACKUP_FILE_LEN),
        password,
        "invalid identity backup file header",
        "wrong password or corrupted identity backup file",
    )?;
    if plain.len() != 272 {
        return Err(CryptoError::Vault(
            "unexpected identity backup payload length".into(),
        ));
    }
    let identity = HybridUserIdentity::from_secret_bytes(&plain[..160])?;
    let prekey = HybridSignedPrekeySecret::from_secret_bytes(&plain[160..272])?;
    Ok((identity, prekey))
}

const SERVER_KEY_PW_MAGIC: &[u8; 9] = b"CCSRVPW9!";

/// Seals a server identity seed using Argon2id + ChaCha20-Poly1305 (used on Unix when
/// `CESCORD_SERVER_KEY_PASSPHRASE` is configured).
pub fn seal_server_key_with_password(
    seed: &[u8],
    password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    seal_tagged_argon2_blob(
        SERVER_KEY_PW_MAGIC,
        seed,
        password,
        "server key encryption failed",
    )
}

/// Opens a server identity seed sealed by `seal_server_key_with_password`.
pub fn open_server_key_with_password(
    blob: &[u8],
    password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    open_tagged_argon2_blob(
        SERVER_KEY_PW_MAGIC,
        blob,
        None,
        password,
        "invalid encrypted server key header",
        "wrong server key passphrase or corrupted key file",
    )
}

/// Encrypts a local key vault with a raw 32-byte key protected by the OS keystore.
pub fn seal_vault_with_raw_key(
    identity: &HybridUserIdentity,
    raw_key: &[u8; 32],
) -> Result<EncryptedIdentityVault, CryptoError> {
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
        .map_err(|_| CryptoError::Aead("local session vault encryption failed"))?;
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
) -> Result<HybridUserIdentity, CryptoError> {
    if vault.m_cost_kib != 0 || vault.t_cost != 0 || vault.p_cost != 0 {
        return Err(CryptoError::Vault(
            "raw-key session vault must carry zero Argon2id parameters".into(),
        ));
    }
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
            .map_err(|_| CryptoError::Vault("failed to open auto-login session vault".into()))?,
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
) -> Result<(), CryptoError> {
    let challenge = compute_auth_challenge(transcript_hash, context_label, keys);
    verify_user_hybrid_signature(keys, &challenge, &proof.ed25519_sig, &proof.mldsa65_sig)
}
