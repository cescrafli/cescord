use blake3::Hasher;
use cescord_proto::PublicIdentityKeys;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature as PqSignature,
    SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey,
};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed as MlKemSeed, kem::KeyExport};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DOMAIN_SERVER_FP: &str = "CesCord-v1-ServerCompositeIdentity";
const DOMAIN_USER_FP: &str = "CesCord-v3-UserCompositeIdentity";

/// Generates `N` bytes from the OS cryptographic RNG.
pub fn csprng_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(out)
}

/// Computes the 256-bit BLAKE3 composite fingerprint of a server's `Ed25519 || ML-DSA-65` keys.
pub fn composite_identity_fingerprint(ed_vk: &[u8; 32], pq_vk_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_SERVER_FP);
    h.update(ed_vk);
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

/// Derives a symmetric 60-digit (12 x 5) out-of-band Safety Number comparing two identity fingerprints.
pub fn compute_safety_number(fp_a: &[u8; 32], fp_b: &[u8; 32]) -> String {
    let (low, high) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let mut h1 = Hasher::new_derive_key("CesCord-v4-SafetyNumber-A");
    h1.update(low);
    h1.update(high);
    let d1 = *h1.finalize().as_bytes();

    let mut h2 = Hasher::new_derive_key("CesCord-v4-SafetyNumber-B");
    h2.update(&d1);
    h2.update(low);
    h2.update(high);
    let d2 = *h2.finalize().as_bytes();

    let mut stream = [0u8; 64];
    stream[..32].copy_from_slice(&d1);
    stream[32..64].copy_from_slice(&d2);

    (0..12)
        .map(|i| {
            let chunk = u32::from_le_bytes(stream[i * 4..i * 4 + 4].try_into().unwrap());
            format!("{:05}", chunk % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Long-term hybrid server identity combining Classical Ed25519 + NIST FIPS 204 ML-DSA-65.
#[derive(ZeroizeOnDrop)]
pub struct HybridServerIdentity {
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
}

impl HybridServerIdentity {
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            ed_seed: csprng_bytes::<32>()?,
            pq_seed: csprng_bytes::<32>()?,
        })
    }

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

    pub fn fingerprint(&self) -> [u8; 32] {
        let ed_vk = self.ed25519_signing_key().verifying_key().to_bytes();
        let pq_vk = self.mldsa65_signing_key().verifying_key().encode();
        composite_identity_fingerprint(&ed_vk, pq_vk.as_slice())
    }
}

/// Long-term E2EE user identity combining signing (`Ed25519 + ML-DSA-65`) and KEM (`X25519 + ML-KEM-768`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridUserIdentity {
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
    x25519_seed: [u8; 32],
    mlkem_seed: [u8; 64],
}

impl std::fmt::Debug for HybridUserIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridUserIdentity")
            .field(
                "fingerprint",
                &format_fingerprint_short(&self.fingerprint()),
            )
            .finish_non_exhaustive()
    }
}

impl HybridUserIdentity {
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            ed_seed: csprng_bytes::<32>()?,
            pq_seed: csprng_bytes::<32>()?,
            x25519_seed: csprng_bytes::<32>()?,
            mlkem_seed: csprng_bytes::<64>()?,
        })
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 160]> {
        let mut out = Zeroizing::new([0u8; 160]);
        out[..32].copy_from_slice(&self.ed_seed);
        out[32..64].copy_from_slice(&self.pq_seed);
        out[64..96].copy_from_slice(&self.x25519_seed);
        out[96..160].copy_from_slice(&self.mlkem_seed);
        out
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 160 {
            return Err("Ukuran vault kunci identitas user tidak valid (harus 160 byte).".into());
        }
        let mut id = Self {
            ed_seed: [0u8; 32],
            pq_seed: [0u8; 32],
            x25519_seed: [0u8; 32],
            mlkem_seed: [0u8; 64],
        };
        id.ed_seed.copy_from_slice(&bytes[..32]);
        id.pq_seed.copy_from_slice(&bytes[32..64]);
        id.x25519_seed.copy_from_slice(&bytes[64..96]);
        id.mlkem_seed.copy_from_slice(&bytes[96..160]);
        Ok(id)
    }

    pub fn x25519_secret(&self) -> X25519StaticSecret {
        X25519StaticSecret::from(self.x25519_seed)
    }

    pub fn mlkem_decapsulation_key(&self) -> DecapsulationKey<MlKem768> {
        let seed = MlKemSeed::try_from(self.mlkem_seed.as_slice())
            .expect("64-byte ML-KEM seed always fits");
        DecapsulationKey::<MlKem768>::from_seed(seed)
    }

    pub fn public_keys(&self) -> PublicIdentityKeys {
        let ed_vk = EdSigningKey::from_bytes(&self.ed_seed)
            .verifying_key()
            .to_bytes();
        let pq_seed = ml_dsa::Seed::try_from(self.pq_seed.as_slice()).unwrap();
        let pq_vk = PqSigningKey::<MlDsa65>::from_seed(&pq_seed)
            .verifying_key()
            .encode();
        let x25519_pk = X25519PublicKey::from(&self.x25519_secret()).to_bytes();
        let dk = self.mlkem_decapsulation_key();
        let mlkem768_ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();

        PublicIdentityKeys {
            ed25519_vk: ed_vk,
            mldsa65_vk: pq_vk.as_slice().to_vec(),
            x25519_pk,
            mlkem768_ek,
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        user_bundle_fingerprint(&self.public_keys())
    }

    /// Dual-signs a message using Classical Ed25519 AND Post-Quantum ML-DSA-65.
    pub fn sign_hybrid(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let ed_sk = EdSigningKey::from_bytes(&self.ed_seed);
        let ed_sig = ed_sk.sign(message).to_bytes().to_vec();

        let pq_seed = ml_dsa::Seed::try_from(self.pq_seed.as_slice()).unwrap();
        let pq_sk = PqSigningKey::<MlDsa65>::from_seed(&pq_seed);
        let pq_sig = pq_sk.sign(message).encode().as_slice().to_vec();

        (ed_sig, pq_sig)
    }
}

/// Validates that a peer's `PublicIdentityKeys` contains well-formed FIPS 203/204 & Curve keys.
pub fn validate_public_identity_keys(keys: &PublicIdentityKeys) -> Result<(), String> {
    EdVerifyingKey::from_bytes(&keys.ed25519_vk)
        .map_err(|_| "Kunci publik Ed25519 user tidak valid.".to_string())?;
    let _pq_vk = EncodedVerifyingKey::<MlDsa65>::try_from(keys.mldsa65_vk.as_slice())
        .map_err(|_| "Panjang kunci publik ML-DSA-65 user tidak valid.".to_string())?;
    let ek_arr =
        ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(keys.mlkem768_ek.as_slice())
            .map_err(|_| "Panjang kunci publik ML-KEM-768 user tidak valid.".to_string())?;
    EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| "Kunci publik ML-KEM-768 user ditolak FIPS 203.".to_string())?;
    Ok(())
}

/// Strictly verifies BOTH Classical Ed25519 and Post-Quantum ML-DSA-65 signatures.
pub fn verify_user_hybrid_signature(
    keys: &PublicIdentityKeys,
    message: &[u8],
    ed25519_sig: &[u8],
    mldsa65_sig: &[u8],
) -> Result<(), String> {
    let ed_vk = EdVerifyingKey::from_bytes(&keys.ed25519_vk)
        .map_err(|_| "Kunci publik Ed25519 tidak valid.".to_string())?;
    let ed_sig = EdSignature::from_slice(ed25519_sig)
        .map_err(|_| "Format tanda tangan Ed25519 tidak valid.".to_string())?;
    ed_vk
        .verify(message, &ed_sig)
        .map_err(|_| "Verifikasi tanda tangan klasik Ed25519 GAGAL.".to_string())?;

    let pq_vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(keys.mldsa65_vk.as_slice())
        .map_err(|_| "Panjang kunci publik ML-DSA-65 tidak valid.".to_string())?;
    let pq_vk = PqVerifyingKey::<MlDsa65>::decode(&pq_vk_arr);
    let pq_sig_arr = EncodedSignature::<MlDsa65>::try_from(mldsa65_sig)
        .map_err(|_| "Panjang tanda tangan ML-DSA-65 tidak valid.".to_string())?;
    let pq_sig = PqSignature::<MlDsa65>::decode(&pq_sig_arr)
        .ok_or_else(|| "Format tanda tangan ML-DSA-65 rusak.".to_string())?;
    pq_vk
        .verify(message, &pq_sig)
        .map_err(|_| "Verifikasi tanda tangan Post-Quantum ML-DSA-65 GAGAL.".to_string())?;

    Ok(())
}
