//! Windows DPAPI protection for local auto-login vault keys and session tokens so secrets never sit plaintext in `redb`.

#[cfg(not(windows))]
compile_error!("CesCord client keystore targets Windows exclusively.");

use zeroize::Zeroizing;

pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.is_empty() {
        return Err("Cannot seal an empty secret.".into());
    }
    platform::protect(plaintext)
}

pub fn unprotect_secret(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if sealed.is_empty() {
        return Err("Keystore blob is empty.".into());
    }
    platform::unprotect(sealed)
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize, Zeroizing};

    const DPAPI_ENTROPY: &[u8] = b"CesCord-Client-DPAPI-v5";

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let plain_len = u32::try_from(plaintext.len())
            .map_err(|_| "Secret exceeds Windows DPAPI size limit.".to_string())?;
        let mut entropy_copy = Zeroizing::new(DPAPI_ENTROPY.to_vec());
        let entropy_len = u32::try_from(entropy_copy.len())
            .map_err(|_| "DPAPI entropy exceeds size limit.".to_string())?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain_len,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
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

        if ok == 0 || out_blob.pbData.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!("Windows DPAPI encryption failed (error {code})."));
        }
        let sealed = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(out_blob.pbData as *mut c_void);
            vec
        };
        Ok(sealed)
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let sealed_len = u32::try_from(sealed.len())
            .map_err(|_| "Sealed blob exceeds Windows DPAPI size limit.".to_string())?;
        let mut entropy_copy = Zeroizing::new(DPAPI_ENTROPY.to_vec());
        let entropy_len = u32::try_from(entropy_copy.len())
            .map_err(|_| "DPAPI entropy exceeds size limit.".to_string())?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: sealed_len,
            pbData: sealed.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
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

        if ok == 0 || out_blob.pbData.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!(
                "Windows DPAPI decryption rejected or corrupted (error {code})."
            ));
        }
        let plain = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let vec = Zeroizing::new(slice.to_vec());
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
        let raw = [0x5Au8; 32];
        let mut sealed = protect_secret(&raw).expect("protect secret");
        assert_ne!(sealed.as_slice(), raw.as_slice());
        assert_eq!(
            unprotect_secret(&sealed).unwrap().as_slice(),
            raw.as_slice()
        );

        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(unprotect_secret(&sealed).is_err());
    }
}
