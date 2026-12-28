use crate::error::CryptoError;
use blake3::Hasher;
use cescord_proto::{PublicIdentityKeys, SignedPrekeyBundle};
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature as PqSignature,
    SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey, signature::Verifier as _,
};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed as MlKemSeed, kem::KeyExport};
use std::sync::Arc;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const DOMAIN_SERVER_FP: &str = "CesCord-v5-ServerCompositeIdentity";
const DOMAIN_USER_FP: &str = "CesCord-v3-UserCompositeIdentity";
const DOMAIN_SIGNED_PREKEY: &str = "CesCord-v8-SignedPrekey";

/// Generates `N` bytes from the OS cryptographic RNG.
pub fn csprng_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(out)
}

/// Computes the 256-bit BLAKE3 composite fingerprint of a server's `Ed25519 || len || ML-DSA-65` keys.
pub fn composite_identity_fingerprint(ed_vk: &[u8; 32], pq_vk_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_SERVER_FP);
    h.update(ed_vk);
    h.update(&(pq_vk_bytes.len() as u32).to_le_bytes());
    h.update(pq_vk_bytes);
    *h.finalize().as_bytes()
}

/// Computes the 256-bit composite Peer TOFU fingerprint binding all 4 public keys of a user.
pub fn user_bundle_fingerprint(keys: &PublicIdentityKeys) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_USER_FP);
    h.update(&keys.ed25519_vk);
    h.update(&(keys.mldsa65_vk.len() as u32).to_le_bytes());
    h.update(&keys.mldsa65_vk);
    h.update(&keys.x25519_pk);
    h.update(&(keys.mlkem768_ek.len() as u32).to_le_bytes());
    h.update(&keys.mlkem768_ek);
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

/// Derives a symmetric 60-digit (12 x 5) out-of-band Safety Number without modulo bias.
pub fn compute_safety_number(fp_a: &[u8; 32], fp_b: &[u8; 32]) -> String {
    let (low, high) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let mut h = Hasher::new_derive_key("CesCord-v5-SafetyNumber-XOF");
    h.update(low);
    h.update(high);
    let mut xof = h.finalize_xof();

    const UNBIASED_CEIL: u32 = (u32::MAX / 100_000) * 100_000;
    let mut groups = Vec::with_capacity(12);
    while groups.len() < 12 {
        let mut buf = [0u8; 4];
        xof.fill(&mut buf);
        let val = u32::from_le_bytes(buf);
        if val < UNBIASED_CEIL {
            groups.push(format!("{:05}", val % 100_000));
        }
    }
    groups.join(" ")
}

// Compile-time guard: `#[zeroize(skip)]` cached private key fields rely on each inner key type's
// own `ZeroizeOnDrop` implementation. Removing the `zeroize` feature flags fails compilation here.
const _: () = {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    fn verify_all() {
        assert_zeroize_on_drop::<EdSigningKey>();
        assert_zeroize_on_drop::<PqSigningKey<MlDsa65>>();
        assert_zeroize_on_drop::<DecapsulationKey<MlKem768>>();
        assert_zeroize_on_drop::<X25519StaticSecret>();
    }
    let _ = verify_all;
};

/// Long-term hybrid server identity combining Classical Ed25519 + NIST FIPS 204 ML-DSA-65.
/// Expanded `ML-DSA-65` signing matrices are cached once at initialization so handshakes avoid seed expansion DoS.
#[derive(ZeroizeOnDrop)]
pub struct HybridServerIdentity {
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
    #[zeroize(skip)]
    cached_ed_vk: [u8; 32],
    #[zeroize(skip)]
    cached_pq_vk: Vec<u8>,
    #[zeroize(skip)]
    cached_fp: [u8; 32],
    #[zeroize(skip)]
    cached_ed_sk: EdSigningKey,
    #[zeroize(skip)]
    cached_pq_sk: Box<PqSigningKey<MlDsa65>>,
}

impl HybridServerIdentity {
    fn from_seeds(ed_seed: [u8; 32], pq_seed: [u8; 32]) -> Self {
        let cached_ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let cached_ed_vk = cached_ed_sk.verifying_key().to_bytes();
        let pq_s =
            ml_dsa::Seed::try_from(pq_seed.as_slice()).expect("32-byte ML-DSA seed always fits");
        let pq_sk = PqSigningKey::<MlDsa65>::from_seed(&pq_s);
        let cached_pq_vk = pq_sk.verifying_key().encode().as_slice().to_vec();
        let cached_fp = composite_identity_fingerprint(&cached_ed_vk, &cached_pq_vk);
        Self {
            ed_seed,
            pq_seed,
            cached_ed_vk,
            cached_pq_vk,
            cached_fp,
            cached_ed_sk,
            cached_pq_sk: Box::new(pq_sk),
        }
    }

    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seeds(
            csprng_bytes::<32>()?,
            csprng_bytes::<32>()?,
        ))
    }

    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidKey(
                "server identity seed must be exactly 64 bytes",
            ));
        }
        let mut ed_seed = [0u8; 32];
        let mut pq_seed = [0u8; 32];
        ed_seed.copy_from_slice(&bytes[..32]);
        pq_seed.copy_from_slice(&bytes[32..64]);
        Ok(Self::from_seeds(ed_seed, pq_seed))
    }

    pub fn to_seed_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.ed_seed);
        out[32..64].copy_from_slice(&self.pq_seed);
        out
    }

    pub fn ed25519_signing_key(&self) -> &EdSigningKey {
        &self.cached_ed_sk
    }

    pub fn mldsa65_signing_key(&self) -> &PqSigningKey<MlDsa65> {
        &self.cached_pq_sk
    }

    pub fn cached_ed25519_vk(&self) -> [u8; 32] {
        self.cached_ed_vk
    }

    pub fn cached_mldsa65_vk(&self) -> &[u8] {
        &self.cached_pq_vk
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.cached_fp
    }
}

/// Long-term E2EE user identity combining signing (`Ed25519 + ML-DSA-65`) and v9 seed compatibility.
/// `Clone` is O(1) via `Arc` without re-expanding `ML-DSA-65` matrices, and the inner secret drops
/// and zeroizes deterministically once the last reference is released. Dead static KEM decapsulation
/// keys are never cached in RAM.
#[derive(Clone)]
pub struct HybridUserIdentity(Arc<HybridUserIdentityInner>);

#[derive(ZeroizeOnDrop)]
struct HybridUserIdentityInner {
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
    x25519_seed: [u8; 32],
    mlkem_seed: [u8; 64],
    #[zeroize(skip)]
    cached_pub: CachedPubKeys,
    #[zeroize(skip)]
    cached_fp: [u8; 32],
    #[zeroize(skip)]
    cached_ed_sk: Box<EdSigningKey>,
    #[zeroize(skip)]
    cached_pq_sk: Box<PqSigningKey<MlDsa65>>,
}

#[derive(Clone)]
struct CachedPubKeys(PublicIdentityKeys);

impl std::fmt::Debug for HybridUserIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridUserIdentity")
            .field("fingerprint", &format_fingerprint_short(&self.0.cached_fp))
            .finish_non_exhaustive()
    }
}

impl HybridUserIdentity {
    fn from_seeds(
        ed_seed: [u8; 32],
        pq_seed: [u8; 32],
        x25519_seed: [u8; 32],
        mlkem_seed: [u8; 64],
    ) -> Self {
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let ed_vk = ed_sk.verifying_key().to_bytes();
        let pq_s = ml_dsa::Seed::try_from(pq_seed.as_slice()).expect("32-byte seed fits");
        let pq_sk = PqSigningKey::<MlDsa65>::from_seed(&pq_s);
        let pq_vk = pq_sk.verifying_key().encode().as_slice().to_vec();
        let x25519_pk = X25519PublicKey::from(&X25519StaticSecret::from(x25519_seed)).to_bytes();
        let mlkem_s = MlKemSeed::try_from(mlkem_seed.as_slice()).expect("64-byte seed fits");
        let mlkem_ek = DecapsulationKey::<MlKem768>::from_seed(mlkem_s)
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .to_vec();

        let pub_keys = PublicIdentityKeys {
            ed25519_vk: ed_vk,
            mldsa65_vk: pq_vk,
            x25519_pk,
            mlkem768_ek: mlkem_ek,
        };
        let cached_fp = user_bundle_fingerprint(&pub_keys);
        Self(Arc::new(HybridUserIdentityInner {
            ed_seed,
            pq_seed,
            x25519_seed,
            mlkem_seed,
            cached_pub: CachedPubKeys(pub_keys),
            cached_fp,
            cached_ed_sk: Box::new(ed_sk),
            cached_pq_sk: Box::new(pq_sk),
        }))
    }

    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seeds(
            csprng_bytes::<32>()?,
            csprng_bytes::<32>()?,
            csprng_bytes::<32>()?,
            csprng_bytes::<64>()?,
        ))
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 160]> {
        let mut out = Zeroizing::new([0u8; 160]);
        out[..32].copy_from_slice(&self.0.ed_seed);
        out[32..64].copy_from_slice(&self.0.pq_seed);
        out[64..96].copy_from_slice(&self.0.x25519_seed);
        out[96..160].copy_from_slice(&self.0.mlkem_seed);
        out
    }

    /// Builds a deterministic identity directly from a fixed 160-byte seed array
    /// (`ed_seed[32] || pq_seed[32] || x25519_seed[32] || mlkem_seed[64]`).
    pub fn from_seed_bytes(bytes: &[u8; 160]) -> Self {
        let mut ed_seed = [0u8; 32];
        let mut pq_seed = [0u8; 32];
        let mut x25519_seed = [0u8; 32];
        let mut mlkem_seed = [0u8; 64];
        ed_seed.copy_from_slice(&bytes[..32]);
        pq_seed.copy_from_slice(&bytes[32..64]);
        x25519_seed.copy_from_slice(&bytes[64..96]);
        mlkem_seed.copy_from_slice(&bytes[96..160]);
        Self::from_seeds(ed_seed, pq_seed, x25519_seed, mlkem_seed)
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: &[u8; 160] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("user identity vault must be 160 bytes"))?;
        Ok(Self::from_seed_bytes(arr))
    }

    pub fn public_keys(&self) -> PublicIdentityKeys {
        self.0.cached_pub.0.clone()
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.0.cached_fp
    }

    pub fn sign_ed25519(&self, message: &[u8]) -> Vec<u8> {
        self.0.cached_ed_sk.sign(message).to_bytes().to_vec()
    }

    /// Dual-signs a message using Classical Ed25519 AND Post-Quantum ML-DSA-65 without re-expanding seeds.
    pub fn sign_hybrid(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let ed_sig = self.0.cached_ed_sk.sign(message).to_bytes().to_vec();
        let pq_sig = self
            .0
            .cached_pq_sk
            .sign(message)
            .encode()
            .as_slice()
            .to_vec();
        (ed_sig, pq_sig)
    }
}

/// Validates that a peer's `PublicIdentityKeys` contains well-formed FIPS 203/204 & Curve25519 keys.
pub fn validate_public_identity_keys(keys: &PublicIdentityKeys) -> Result<(), CryptoError> {
    EdVerifyingKey::from_bytes(&keys.ed25519_vk)
        .map_err(|_| CryptoError::InvalidKey("invalid Ed25519 public key"))?;
    let pq_vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(keys.mldsa65_vk.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid ML-DSA-65 public key length"))?;
    let _pq_decoded = PqVerifyingKey::<MlDsa65>::decode(&pq_vk_arr);
    if keys.x25519_pk.iter().fold(0u8, |acc, &b| acc | b) == 0 {
        return Err(CryptoError::InvalidKey("zero X25519 public key rejected"));
    }
    let ek_arr =
        ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(keys.mlkem768_ek.as_slice())
            .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 public key length"))?;
    EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 public key failed FIPS 203 check"))?;
    Ok(())
}

/// Strictly verifies a non-malleable Ed25519 signature (`verify_strict`) for latency-sensitive paths.
pub fn verify_user_ed25519_signature(
    ed25519_vk: &[u8; 32],
    message: &[u8],
    ed25519_sig: &[u8],
) -> Result<(), CryptoError> {
    let ed_vk = EdVerifyingKey::from_bytes(ed25519_vk)
        .map_err(|_| CryptoError::InvalidKey("invalid Ed25519 public key"))?;
    let ed_sig = EdSignature::from_slice(ed25519_sig)
        .map_err(|_| CryptoError::SignatureInvalid("malformed Ed25519 signature"))?;
    ed_vk
        .verify_strict(message, &ed_sig)
        .map_err(|_| CryptoError::SignatureInvalid("Ed25519 signature verification failed"))
}

/// Strictly verifies BOTH Classical Ed25519 (`verify_strict`) and Post-Quantum ML-DSA-65 signatures.
pub fn verify_user_hybrid_signature(
    keys: &PublicIdentityKeys,
    message: &[u8],
    ed25519_sig: &[u8],
    mldsa65_sig: &[u8],
) -> Result<(), CryptoError> {
    verify_user_ed25519_signature(&keys.ed25519_vk, message, ed25519_sig)?;

    let pq_vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(keys.mldsa65_vk.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid ML-DSA-65 public key length"))?;
    let pq_vk = PqVerifyingKey::<MlDsa65>::decode(&pq_vk_arr);
    let pq_sig_arr = EncodedSignature::<MlDsa65>::try_from(mldsa65_sig)
        .map_err(|_| CryptoError::SignatureInvalid("invalid ML-DSA-65 signature length"))?;
    let pq_sig = PqSignature::<MlDsa65>::decode(&pq_sig_arr).ok_or(
        CryptoError::SignatureInvalid("malformed ML-DSA-65 signature"),
    )?;
    pq_vk
        .verify(message, &pq_sig)
        .map_err(|_| CryptoError::SignatureInvalid("ML-DSA-65 signature verification failed"))
}

fn signed_prekey_digest(
    owner_fp: &[u8; 32],
    prekey_id: u64,
    created_at_ms: u64,
    x25519_pk: &[u8; 32],
    mlkem768_ek: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_SIGNED_PREKEY);
    h.update(owner_fp);
    h.update(&prekey_id.to_le_bytes());
    h.update(&created_at_ms.to_le_bytes());
    h.update(x25519_pk);
    h.update(&(mlkem768_ek.len() as u32).to_le_bytes());
    h.update(mlkem768_ek);
    *h.finalize().as_bytes()
}

/// Ephemeral rotating Hybrid Prekey secret (`X25519 + ML-KEM-768`) zeroized on drop/purge
/// so compromised long-term user identity seeds cannot retroactively unwrap historical epochs.
/// Inner material is `Arc`-wrapped so `Clone` is O(1) without re-expanding ML-KEM-768 keys.
#[derive(ZeroizeOnDrop)]
struct HybridSignedPrekeySecretInner {
    x25519_seed: [u8; 32],
    mlkem_seed: [u8; 64],
    #[zeroize(skip)]
    cached_x25519_pk: [u8; 32],
    #[zeroize(skip)]
    cached_mlkem_ek: Vec<u8>,
    #[zeroize(skip)]
    cached_mlkem_dk: Box<DecapsulationKey<MlKem768>>,
}

#[derive(Clone)]
pub struct HybridSignedPrekeySecret {
    pub prekey_id: u64,
    pub created_at_ms: u64,
    inner: Arc<HybridSignedPrekeySecretInner>,
}

impl std::fmt::Debug for HybridSignedPrekeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSignedPrekeySecret")
            .field("prekey_id", &self.prekey_id)
            .field("created_at_ms", &self.created_at_ms)
            .finish_non_exhaustive()
    }
}

impl HybridSignedPrekeySecret {
    fn from_parts(
        prekey_id: u64,
        created_at_ms: u64,
        x25519_seed: [u8; 32],
        mlkem_seed: [u8; 64],
    ) -> Self {
        let cached_x25519_pk =
            X25519PublicKey::from(&X25519StaticSecret::from(x25519_seed)).to_bytes();
        let mlkem_s = MlKemSeed::try_from(mlkem_seed.as_slice()).expect("64-byte seed fits");
        let cached_mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(mlkem_s);
        let cached_mlkem_ek = cached_mlkem_dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .to_vec();
        Self {
            prekey_id,
            created_at_ms,
            inner: Arc::new(HybridSignedPrekeySecretInner {
                x25519_seed,
                mlkem_seed,
                cached_x25519_pk,
                cached_mlkem_ek,
                cached_mlkem_dk: Box::new(cached_mlkem_dk),
            }),
        }
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 112]> {
        let mut out = Zeroizing::new([0u8; 112]);
        out[..8].copy_from_slice(&self.prekey_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.created_at_ms.to_le_bytes());
        out[16..48].copy_from_slice(&self.inner.x25519_seed);
        out[48..112].copy_from_slice(&self.inner.mlkem_seed);
        out
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: &[u8; 112] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("prekey vault must be 112 bytes"))?;
        let prekey_id = u64::from_le_bytes(arr[..8].try_into().unwrap());
        if prekey_id == 0 {
            return Err(CryptoError::InvalidKey("prekey_id must be >= 1"));
        }
        let created_at_ms = u64::from_le_bytes(arr[8..16].try_into().unwrap());
        if created_at_ms == 0 {
            return Err(CryptoError::InvalidKey("prekey created_at_ms must be > 0"));
        }
        let mut x25519_seed = [0u8; 32];
        let mut mlkem_seed = [0u8; 64];
        x25519_seed.copy_from_slice(&arr[16..48]);
        mlkem_seed.copy_from_slice(&arr[48..112]);
        Ok(Self::from_parts(
            prekey_id,
            created_at_ms,
            x25519_seed,
            mlkem_seed,
        ))
    }

    pub fn x25519_secret(&self) -> X25519StaticSecret {
        X25519StaticSecret::from(self.inner.x25519_seed)
    }

    pub fn mlkem_decapsulation_key(&self) -> &DecapsulationKey<MlKem768> {
        &self.inner.cached_mlkem_dk
    }

    pub fn sign_bundle(&self, owner: &HybridUserIdentity) -> SignedPrekeyBundle {
        let digest = signed_prekey_digest(
            &owner.fingerprint(),
            self.prekey_id,
            self.created_at_ms,
            &self.inner.cached_x25519_pk,
            &self.inner.cached_mlkem_ek,
        );
        let (ed25519_sig, mldsa65_sig) = owner.sign_hybrid(&digest);
        SignedPrekeyBundle {
            prekey_id: self.prekey_id,
            created_at_ms: self.created_at_ms,
            x25519_pk: self.inner.cached_x25519_pk,
            mlkem768_ek: self.inner.cached_mlkem_ek.clone(),
            ed25519_sig,
            mldsa65_sig,
        }
    }
}

/// Generates a fresh rotating Hybrid Signed Prekey (`X25519 + ML-KEM-768`) dual-signed by `identity`.
pub fn generate_signed_prekey(
    identity: &HybridUserIdentity,
    prekey_id: u64,
    created_at_ms: u64,
) -> Result<(HybridSignedPrekeySecret, SignedPrekeyBundle), CryptoError> {
    if prekey_id == 0 {
        return Err(CryptoError::InvalidKey("prekey_id must be >= 1"));
    }
    if created_at_ms == 0 {
        return Err(CryptoError::InvalidKey("created_at_ms must be > 0"));
    }
    let secret = HybridSignedPrekeySecret::from_parts(
        prekey_id,
        created_at_ms,
        csprng_bytes::<32>()?,
        csprng_bytes::<64>()?,
    );
    let bundle = secret.sign_bundle(identity);
    Ok((secret, bundle))
}

/// Verifies `SignedPrekeyBundle` key validity (FIPS 203) and hybrid owner dual signature.
pub fn verify_signed_prekey(
    owner_keys: &PublicIdentityKeys,
    spk: &SignedPrekeyBundle,
) -> Result<(), CryptoError> {
    if spk.prekey_id == 0 {
        return Err(CryptoError::InvalidKey("signed prekey has prekey_id 0"));
    }
    if spk.created_at_ms == 0 {
        return Err(CryptoError::InvalidKey("signed prekey has created_at_ms 0"));
    }
    if spk.x25519_pk.iter().fold(0u8, |acc, &b| acc | b) == 0 {
        return Err(CryptoError::InvalidKey(
            "zero X25519 signed prekey rejected",
        ));
    }
    let ek_arr =
        ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(spk.mlkem768_ek.as_slice())
            .map_err(|_| CryptoError::InvalidKey("invalid signed prekey ML-KEM-768 length"))?;
    EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| CryptoError::InvalidKey("signed prekey ML-KEM-768 failed FIPS 203 check"))?;
    let owner_fp = user_bundle_fingerprint(owner_keys);
    let digest = signed_prekey_digest(
        &owner_fp,
        spk.prekey_id,
        spk.created_at_ms,
        &spk.x25519_pk,
        &spk.mlkem768_ek,
    );
    verify_user_hybrid_signature(owner_keys, &digest, &spk.ed25519_sig, &spk.mldsa65_sig)
}
