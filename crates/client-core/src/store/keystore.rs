//! Windows DPAPI protection for local auto-login vault keys and session tokens so secrets never sit plaintext in `redb`.

#[cfg(not(windows))]
compile_error!("CesCord saat ini dikhususkan untuk platform Windows.");

use std::path::Path;

pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.is_empty() {
        return Err("Secret kosong tidak dapat disegel.".into());
    }
    platform::protect(None, plaintext)
}

pub fn unprotect_secret(sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.is_empty() {
        return Err("Blob keystore kosong.".into());
    }
    platform::unprotect(None, sealed)
}

pub fn protect_secret_in(store_dir: &Path, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.is_empty() {
        return Err("Secret kosong tidak dapat disegel.".into());
    }
    platform::protect(Some(store_dir), plaintext)
}

pub fn unprotect_secret_in(store_dir: &Path, sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.is_empty() {
        return Err("Blob keystore kosong.".into());
    }
    platform::unprotect(Some(store_dir), sealed)
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::Zeroize;

    const DPAPI_ENTROPY: &[u8] = b"CesCord-Client-DPAPI-v5";

    pub fn protect(_store_dir: Option<&Path>, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut entropy_copy = DPAPI_ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_copy.len() as u32,
            pbData: entropy_copy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: Synchronous Win32 DPAPI call on initialized stack pointers; `LocalFree` releases output.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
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

    pub fn unprotect(_store_dir: Option<&Path>, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let mut entropy_copy = DPAPI_ENTROPY.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: sealed.len() as u32,
            pbData: sealed.as_ptr() as *mut u8,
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
                ptr::null_mut(),
                ptr::null_mut(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_protect_roundtrip_and_tamper_rejection() {
        let tmp = std::env::temp_dir().join(format!("cescord_ks_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let raw = [0x5Au8; 32];
        let mut sealed = protect_secret_in(&tmp, &raw).expect("protect secret");
        assert_ne!(sealed.as_slice(), raw.as_slice());
        assert_eq!(unprotect_secret_in(&tmp, &sealed).unwrap(), raw);

        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(unprotect_secret_in(&tmp, &sealed).is_err());

        let s2 = protect_secret(&raw).unwrap();
        assert_eq!(unprotect_secret(&s2).unwrap(), raw);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
