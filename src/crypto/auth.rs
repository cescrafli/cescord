use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

/// Fills a fixed-size array from OS cryptographic randomness (`getrandom`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(out)
}

/// Hashes a user password with Argon2id (random per-user salt, PHC format).
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("Password tidak boleh kosong.".into());
    }
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| format!("Gagal hash password Argon2id: {e}"))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC string.
pub fn verify_password(password: &str, stored_phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Derives the storage lookup digest of a session token so raw tokens never sit in DB.
pub fn token_digest(token: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("CesCord-v1-SessionTokenDigest");
    hasher.update(token);
    *hasher.finalize().as_bytes()
}
