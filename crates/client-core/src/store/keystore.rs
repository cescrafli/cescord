//! OS-backed protection for local auto-login vault keys so secrets never sit plaintext in `redb`.

pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.is_empty() {
        return Err("Secret kosong tidak dapat disegel.".into());
    }
    platform::protect(plaintext)
}

pub fn unprotect_secret(sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.is_empty() {
        return Err("Blob keystore kosong.".into());
    }
    platform::unprotect(sealed)
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::Zeroize;

    const ENTROPY: &[u8] = b"CesCord-Client-DPAPI-v4";

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut plain_copy = plaintext.to_vec();
        let mut entropy_copy = ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain_copy.len() as u32,
            pbData: plain_copy.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_copy.len() as u32,
            pbData: entropy_copy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Synchronous Win32 DPAPI call with valid in/out stack descriptors and immediate `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        plain_copy.zeroize();
        entropy_copy.zeroize();

        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Enkripsi kunci sesi Windows DPAPI gagal.".into());
        }
        let sealed = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(out_blob.pbData as *mut c_void);
            vec
        };
        Ok(sealed)
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_copy = sealed.to_vec();
        let mut entropy_copy = ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: in_copy.len() as u32,
            pbData: in_copy.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_copy.len() as u32,
            pbData: entropy_copy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Synchronous Win32 DPAPI call; output memory is zeroized before `LocalFree`.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        entropy_copy.zeroize();

        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Dekripsi kunci sesi Windows DPAPI ditolak atau korup.".into());
        }
        let plain = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            slice.zeroize();
            let _ = LocalFree(out_blob.pbData as *mut c_void);
            vec
        };
        Ok(plain)
    }
}

#[cfg(not(windows))]
mod platform {
    // shortcut: Non-Windows hosts use machine-user domain-keyed MAC+stream sealing; wire libsecret/Keychain when shipping Linux/macOS binaries.
    use blake3::Hasher;

    fn local_domain_key() -> [u8; 32] {
        let mut h = Hasher::new_derive_key("CesCord-Client-Keystore-Fallback-v4");
        if let Ok(u) = std::env::var("USER") {
            h.update(u.as_bytes());
        }
        if let Ok(home) = std::env::var("HOME") {
            h.update(home.as_bytes());
        }
        *h.finalize().as_bytes()
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let key = local_domain_key();
        let nonce = cescord_crypto::auth::random_bytes::<16>()?;
        let mut xof = Hasher::new_keyed(&key);
        xof.update(&nonce);
        let mut reader = xof.finalize_xof();
        let mut mask = vec![0u8; plaintext.len()];
        reader.fill(&mut mask);

        let ct: Vec<u8> = plaintext
            .iter()
            .zip(mask.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let mut mac_h = Hasher::new_keyed(&key);
        mac_h.update(&nonce);
        mac_h.update(&ct);
        let tag = *mac_h.finalize().as_bytes();

        let mut out = Vec::with_capacity(48 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
        if sealed.len() < 49 {
            return Err("Format blob keystore tidak valid.".into());
        }
        let key = local_domain_key();
        let nonce = &sealed[..16];
        let tag = &sealed[16..48];
        let ct = &sealed[48..];

        let mut mac_h = Hasher::new_keyed(&key);
        mac_h.update(nonce);
        mac_h.update(ct);
        let expected = mac_h.finalize();
        if expected.as_bytes() != tag {
            return Err("Tag integritas keystore gagal.".into());
        }

        let mut xof = Hasher::new_keyed(&key);
        xof.update(nonce);
        let mut reader = xof.finalize_xof();
        let mut mask = vec![0u8; ct.len()];
        reader.fill(&mut mask);
        Ok(ct.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_protect_roundtrip_and_tamper_rejection() {
        let raw = [0x5Au8; 32];
        let mut sealed = protect_secret(&raw).expect("protect secret");
        assert_ne!(sealed.as_slice(), raw.as_slice());

        let opened = unprotect_secret(&sealed).expect("unprotect secret");
        assert_eq!(opened.as_slice(), raw.as_slice());

        let tail = sealed.len() - 1;
        sealed[tail] ^= 0xAA;
        assert!(unprotect_secret(&sealed).is_err());
    }
}
