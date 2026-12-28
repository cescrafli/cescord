pub mod error;
#[cfg(feature = "fuzzing")]
pub mod fuzz_mem;
pub mod migrations;
pub mod repo;
pub mod schema;

pub use self::error::StorageError;
use self::migrations::ensure_migrated_and_seeded;
use self::repo::{
    blobs::BlobsRepo, epochs::EpochsRepo, messages::MessagesRepo, topology::TopologyRepo,
    users::UsersRepo,
};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{MAX_SNAPSHOT_USERS, ServerSnapshot, UserId, UserProfile};
use redb::Database;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[cfg(windows)]
const DPAPI_KEY_USER_V9_MAGIC: &[u8; 9] = b"CCSRVDP9U";
#[cfg(windows)]
const DPAPI_KEY_LEGACY_V8_USER_MAGIC: &[u8; 9] = b"CCSRVDP8U";
#[cfg(windows)]
const DPAPI_KEY_LEGACY_V8_MACHINE_MAGIC: &[u8; 9] = b"CCSRVDP8M";
#[cfg(windows)]
const DPAPI_KEY_LEGACY_V6_MAGIC: &[u8; 8] = b"CCSRVDP6";
#[cfg(windows)]
const SERVER_DPAPI_ENTROPY_V9: &[u8] = b"CesCord-Server-DPAPI-v9";
#[cfg(windows)]
const SERVER_DPAPI_ENTROPY_LEGACY_V6: &[u8] = b"CesCord-Server-DPAPI-v6";

#[cfg(unix)]
const UNIX_KEY_RAW_MAGIC: &[u8; 9] = b"CCSRVUX9!";
#[cfg(unix)]
const UNIX_KEY_PW_MAGIC: &[u8; 9] = b"CCSRVPW9!";

pub struct ServerStorage {
    db: Database,
    attachments_dir: PathBuf,
    server_name: String,
    max_orphan_blob_bytes_per_user: u64,
    max_total_blob_disk_bytes: u64,
    blob_fs_locks: [Mutex<()>; 16],
}

impl ServerStorage {
    pub fn open(
        data_dir: &Path,
        server_name: String,
        orphan_blob_ttl_ms: u64,
    ) -> Result<(Self, HybridServerIdentity), StorageError> {
        Self::open_with_options(
            data_dir,
            server_name,
            orphan_blob_ttl_ms,
            None,
            32 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
        )
    }

    pub fn open_with_options(
        data_dir: &Path,
        server_name: String,
        orphan_blob_ttl_ms: u64,
        initial_invite_code: Option<String>,
        max_orphan_blob_bytes_per_user: u64,
        max_total_blob_disk_bytes: u64,
    ) -> Result<(Self, HybridServerIdentity), StorageError> {
        fs::create_dir_all(data_dir)?;
        let attachments_dir = data_dir.join("attachments");
        fs::create_dir_all(&attachments_dir)?;

        let identity_path = data_dir.join("server_identity.key");
        let identity =
            load_or_create_server_identity(&identity_path).map_err(StorageError::Crypto)?;

        let mut migrated_pre_v9 = false;
        let v9_path = data_dir.join("cescord_server_v9.redb");
        if !v9_path.exists() {
            let legacy_source = [
                data_dir.join("cescord_server_v8.redb"),
                data_dir.join("cescord_server_v7.redb"),
                data_dir.join("cescord_server_v6.redb"),
                data_dir.join("cescord_server_v5.redb"),
                data_dir.join("cescord_server_v4.redb"),
                data_dir.join("cescord_server_v3.redb"),
                data_dir.join("cescord_server_v2.redb"),
            ]
            .into_iter()
            .find(|p| p.exists());

            if let Some(src) = legacy_source {
                let staging_path = data_dir.join(format!(
                    "cescord_server_v9.redb.migrating.{}",
                    std::process::id()
                ));
                let _ = fs::remove_file(&staging_path);
                fs::copy(&src, &staging_path)?;
                let mig_res = (|| -> Result<(), StorageError> {
                    let staging_db = Database::create(&staging_path)?;
                    ensure_migrated_and_seeded(&staging_db, &server_name)
                        .map_err(StorageError::Redb)?;
                    drop(staging_db);
                    atomic_replace_file(&staging_path, &v9_path)?;
                    Ok(())
                })();
                if let Err(err) = mig_res {
                    let _ = fs::remove_file(&staging_path);
                    return Err(err);
                }
                migrated_pre_v9 = true;
            }
        }

        let db = Database::create(&v9_path)?;
        let did_in_place_migration =
            ensure_migrated_and_seeded(&db, &server_name).map_err(StorageError::Redb)?;
        if (migrated_pre_v9 || did_in_place_migration)
            && let Ok(entries) = fs::read_dir(&attachments_dir)
        {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && (name.ends_with(".bin") || name.contains(".tmp"))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let storage = Self {
            db,
            attachments_dir,
            server_name,
            max_orphan_blob_bytes_per_user,
            max_total_blob_disk_bytes,
            blob_fs_locks: std::array::from_fn(|_| Mutex::new(())),
        };
        if let Some(code) = initial_invite_code {
            storage.users().set_invite_code(&code)?;
        }
        let _ = storage.users().gc_expired_sessions();
        let _ = storage.blobs().gc_orphan_blobs(orphan_blob_ttl_ms);
        Ok((storage, identity))
    }

    pub fn users(&self) -> UsersRepo<'_> {
        UsersRepo { db: &self.db }
    }

    pub fn topology(&self) -> TopologyRepo<'_> {
        TopologyRepo { db: &self.db }
    }

    pub fn messages(&self) -> MessagesRepo<'_> {
        MessagesRepo { db: &self.db }
    }

    pub fn blobs(&self) -> BlobsRepo<'_> {
        BlobsRepo {
            db: &self.db,
            attachments_dir: &self.attachments_dir,
            max_orphan_blob_bytes_per_user: self.max_orphan_blob_bytes_per_user,
            max_total_blob_disk_bytes: self.max_total_blob_disk_bytes,
            blob_fs_locks: &self.blob_fs_locks,
        }
    }

    pub fn epochs(&self) -> EpochsRepo<'_> {
        EpochsRepo { db: &self.db }
    }

    /// Builds a slim `ServerSnapshot` carrying topology, public bundles, and active epoch IDs
    /// without preloading encrypted message bodies so `AuthOk` stays small at scale.
    pub fn build_snapshot_for_user(
        &self,
        for_user_id: UserId,
        live_users: Vec<UserProfile>,
    ) -> Result<ServerSnapshot, StorageError> {
        let guilds = self.topology().list_guilds()?;
        let channels = self.topology().list_channels_for_user(for_user_id)?;
        let peer_bundles = self.users().list_snapshot_bundles(MAX_SNAPSHOT_USERS)?;
        let can_moderate = self
            .users()
            .get_user_profile(for_user_id)?
            .is_some_and(|p| p.role.can_moderate_messages());
        let banned_users = if can_moderate {
            self.users().list_banned_users()?
        } else {
            Vec::new()
        };

        let mut active_channel_epochs = Vec::new();
        for ch in &channels {
            if let Some(active_ep) = self.epochs().latest_channel_epoch_id(ch.id)? {
                active_channel_epochs.push((ch.id, active_ep));
            }
        }

        Ok(ServerSnapshot {
            server_name: self.server_name.clone(),
            guilds,
            channels,
            users: live_users,
            peer_bundles,
            active_channel_epochs,
            banned_users,
        })
    }
}

/// Atomically replaces `dst` with `tmp` without leaving a missing-file window.
#[cfg(windows)]
pub(crate) fn atomic_replace_file(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let src_w: Vec<u16> = tmp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Both `src_w` and `dst_w` are valid null-terminated UTF-16 buffers.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn atomic_replace_file(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(tmp, dst)?;
    if let Some(parent) = dst.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(windows)]
fn seal_server_identity_blob(seed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut sealed = Zeroizing::new(Vec::with_capacity(
        DPAPI_KEY_USER_V9_MAGIC.len() + seed.len() + 256,
    ));
    sealed.extend_from_slice(DPAPI_KEY_USER_V9_MAGIC);
    sealed.extend_from_slice(&dpapi_protect_user(seed)?);
    Ok(sealed)
}

#[cfg(windows)]
fn load_or_create_server_identity(identity_path: &Path) -> Result<HybridServerIdentity, String> {
    if identity_path.exists() {
        let raw = fs::read(identity_path)
            .map_err(|e| format!("Failed to read server_identity.key: {e}"))?;
        let (seed, needs_upgrade) = if raw.starts_with(DPAPI_KEY_USER_V9_MAGIC) {
            (
                Zeroizing::new(dpapi_unprotect(
                    &raw[DPAPI_KEY_USER_V9_MAGIC.len()..],
                    SERVER_DPAPI_ENTROPY_V9,
                )?),
                false,
            )
        } else if raw.starts_with(DPAPI_KEY_LEGACY_V8_USER_MAGIC) {
            (
                Zeroizing::new(dpapi_unprotect(
                    &raw[DPAPI_KEY_LEGACY_V8_USER_MAGIC.len()..],
                    SERVER_DPAPI_ENTROPY_LEGACY_V6,
                )?),
                true,
            )
        } else if raw.starts_with(DPAPI_KEY_LEGACY_V8_MACHINE_MAGIC) {
            (
                Zeroizing::new(dpapi_unprotect(
                    &raw[DPAPI_KEY_LEGACY_V8_MACHINE_MAGIC.len()..],
                    SERVER_DPAPI_ENTROPY_LEGACY_V6,
                )?),
                true,
            )
        } else if raw.starts_with(DPAPI_KEY_LEGACY_V6_MAGIC) {
            (
                Zeroizing::new(dpapi_unprotect(
                    &raw[DPAPI_KEY_LEGACY_V6_MAGIC.len()..],
                    SERVER_DPAPI_ENTROPY_LEGACY_V6,
                )?),
                true,
            )
        } else {
            (Zeroizing::new(raw), true)
        };
        let id = HybridServerIdentity::from_seed_bytes(&seed).map_err(|e| e.to_string())?;
        if needs_upgrade {
            let sealed = seal_server_identity_blob(&seed)?;
            write_secret_file_atomic(identity_path, &sealed)
                .map_err(|e| format!("Failed to upgrade server_identity.key to DPAPI v9: {e}"))?;
        }
        Ok(id)
    } else {
        let id = HybridServerIdentity::generate().map_err(|e| e.to_string())?;
        let seed = id.to_seed_bytes();
        let sealed = seal_server_identity_blob(&*seed)?;
        write_secret_file_atomic(identity_path, &sealed)
            .map_err(|e| format!("Failed to save server_identity.key: {e}"))?;
        Ok(id)
    }
}

/// Creates `path` with a protected owner-only NTFS DACL (`OW`, `SYSTEM`, `Administrators`)
/// before writing any secret key bytes, then atomically replaces `dst`.
#[cfg(windows)]
fn create_exclusive_dacl_temp_file(tmp: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };

    let sddl_w: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = ptr::null_mut();
    // SAFETY: `sddl_w` is null-terminated UTF-16; `sd` is released via `LocalFree` below.
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok_sd == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let tmp_w: Vec<u16> = tmp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: `CREATE_NEW` refuses to clobber pre-existing files and applies `lpSecurityDescriptor` atomically.
    let handle = unsafe {
        CreateFileW(
            tmp_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    unsafe {
        let _ = LocalFree(sd);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `handle` is an exclusively owned valid Windows file handle.
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

#[cfg(windows)]
fn create_unique_dacl_temp_file<F>(
    path: &Path,
    mut next_nonce: F,
) -> std::io::Result<(PathBuf, fs::File)>
where
    F: FnMut() -> std::io::Result<u64>,
{
    const ERROR_FILE_EXISTS: i32 = 80;
    const MAX_ATTEMPTS: usize = 3;
    let pid = std::process::id();
    for attempt in 0..MAX_ATTEMPTS {
        let nonce = next_nonce()?;
        let tmp = path.with_extension(format!("key.tmp.{pid}.{nonce:016x}"));
        match create_exclusive_dacl_temp_file(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err)
                if err.raw_os_error() == Some(ERROR_FILE_EXISTS) && attempt + 1 < MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Exhausted exclusive temp file attempts for server secret.",
    ))
}

#[cfg(windows)]
fn write_secret_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let (tmp, mut f) = create_unique_dacl_temp_file(path, || {
        cescord_crypto::auth::random_bytes::<8>()
            .map(u64::from_le_bytes)
            .map_err(|e| std::io::Error::other(e.to_string()))
    })?;
    let res = (|| -> std::io::Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        atomic_replace_file(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(windows)]
fn dpapi_protect_user(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    use zeroize::Zeroize;

    let mut entropy = SERVER_DPAPI_ENTROPY_V9.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| "server_identity.key exceeds Win32 DPAPI buffer limit.")?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // CurrentUser scope only (`CRYPTPROTECT_LOCAL_MACHINE` is intentionally forbidden).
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
    entropy.zeroize();
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Failed to seal server_identity.key with Windows CurrentUser DPAPI.".into());
    }
    let sealed = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        let _ = LocalFree(out_blob.pbData as *mut std::ffi::c_void);
        out
    };
    Ok(sealed)
}

#[cfg(windows)]
fn dpapi_unprotect(sealed: &[u8], entropy_bytes: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    use zeroize::Zeroize;

    let mut entropy = entropy_bytes.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(sealed.len())
            .map_err(|_| "Sealed server_identity.key exceeds Win32 DPAPI buffer limit.")?,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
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
    entropy.zeroize();
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Failed to unseal DPAPI server_identity.key.".into());
    }
    let plain = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        slice.zeroize();
        let _ = LocalFree(out_blob.pbData as *mut std::ffi::c_void);
        out
    };
    Ok(plain)
}

#[cfg(unix)]
fn seal_unix_server_identity(seed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Ok(pw) = std::env::var("CESCORD_SERVER_KEY_PASSPHRASE").map(Zeroizing::new)
        && !pw.is_empty()
    {
        return cescord_crypto::auth::seal_server_key_with_password(seed, pw.as_bytes())
            .map_err(|e| e.to_string());
    }
    eprintln!(
        "WARNING: CESCORD_SERVER_KEY_PASSPHRASE is not set; storing server_identity.key protected only by 0600 Unix permissions."
    );
    let mut out = Zeroizing::new(Vec::with_capacity(UNIX_KEY_RAW_MAGIC.len() + seed.len()));
    out.extend_from_slice(UNIX_KEY_RAW_MAGIC);
    out.extend_from_slice(seed);
    Ok(out)
}

#[cfg(unix)]
fn load_or_create_server_identity(identity_path: &Path) -> Result<HybridServerIdentity, String> {
    use std::os::unix::fs::PermissionsExt;

    if identity_path.exists() {
        let _ = fs::set_permissions(identity_path, fs::Permissions::from_mode(0o600));
        let raw = Zeroizing::new(
            fs::read(identity_path)
                .map_err(|e| format!("Failed to read server_identity.key: {e}"))?,
        );
        let (seed, needs_upgrade) = if raw.starts_with(UNIX_KEY_PW_MAGIC) {
            let pw = std::env::var("CESCORD_SERVER_KEY_PASSPHRASE")
                .map(Zeroizing::new)
                .map_err(|_| {
                    "CESCORD_SERVER_KEY_PASSPHRASE is required to unlock server_identity.key"
                        .to_string()
                })?;
            (
                cescord_crypto::auth::open_server_key_with_password(&raw, pw.as_bytes())
                    .map_err(|e| e.to_string())?,
                false,
            )
        } else if raw.starts_with(UNIX_KEY_RAW_MAGIC) {
            let s = Zeroizing::new(raw[UNIX_KEY_RAW_MAGIC.len()..].to_vec());
            let want_pw = std::env::var("CESCORD_SERVER_KEY_PASSPHRASE")
                .map(Zeroizing::new)
                .is_ok_and(|p| !p.is_empty());
            (s, want_pw)
        } else {
            (Zeroizing::new(raw.to_vec()), true)
        };
        let id = HybridServerIdentity::from_seed_bytes(&seed).map_err(|e| e.to_string())?;
        if needs_upgrade {
            let sealed = seal_unix_server_identity(&seed)?;
            write_secret_file_atomic(identity_path, &sealed)
                .map_err(|e| format!("Failed to upgrade server_identity.key: {e}"))?;
        }
        Ok(id)
    } else {
        let id = HybridServerIdentity::generate().map_err(|e| e.to_string())?;
        let seed = id.to_seed_bytes();
        let sealed = seal_unix_server_identity(&*seed)?;
        write_secret_file_atomic(identity_path, &sealed)
            .map_err(|e| format!("Failed to save server_identity.key: {e}"))?;
        Ok(id)
    }
}

#[cfg(unix)]
fn write_secret_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let rand_bytes = cescord_crypto::auth::random_bytes::<8>()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let rand_suffix = u64::from_le_bytes(rand_bytes);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), rand_suffix));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        atomic_replace_file(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_create_unique_dacl_temp_file_refuses_clobber_and_retries_only_on_exists() {
        let dir = std::env::temp_dir().join(format!(
            "cescord_win_tmp_guard_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("server_identity.key");
        let pid = std::process::id();
        let colliding = target.with_extension(format!("key.tmp.{pid}.{:016x}", 0x1111u64));
        fs::write(&colliding, b"PREEXISTING").unwrap();

        let err = create_exclusive_dacl_temp_file(&colliding).expect_err("must refuse clobber");
        assert_eq!(err.raw_os_error(), Some(80));
        assert_eq!(fs::read(&colliding).unwrap(), b"PREEXISTING");

        // Three collisions must fail closed without touching the existing file.
        let mut calls = 0usize;
        let fail_res = create_unique_dacl_temp_file(&target, || {
            calls += 1;
            Ok(0x1111u64)
        });
        assert!(fail_res.is_err());
        assert_eq!(calls, 3);
        assert_eq!(fs::read(&colliding).unwrap(), b"PREEXISTING");

        // Collision on attempt 1 followed by free nonce on attempt 2 must succeed cleanly.
        let mut nonces = [0x1111u64, 0x2222u64].into_iter();
        let (created_path, file) =
            create_unique_dacl_temp_file(&target, || Ok(nonces.next().unwrap())).expect("retry ok");
        drop(file);
        assert_eq!(
            created_path,
            target.with_extension(format!("key.tmp.{pid}.{:016x}", 0x2222u64))
        );
        assert_eq!(fs::read(&colliding).unwrap(), b"PREEXISTING");

        let _ = fs::remove_dir_all(&dir);
    }
}
