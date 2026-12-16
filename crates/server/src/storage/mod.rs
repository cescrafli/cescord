pub mod migrations;
pub mod repo;
pub mod schema;

use self::migrations::ensure_migrated_and_seeded;
use self::repo::{
    blobs::BlobsRepo, epochs::EpochsRepo, messages::MessagesRepo, topology::TopologyRepo,
    users::UsersRepo,
};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{ServerSnapshot, UserId, UserProfile};
use redb::Database;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(windows)]
use std::ptr;
#[cfg(windows)]
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
#[cfg(windows)]
use zeroize::Zeroize;

#[cfg(windows)]
const DPAPI_KEY_MAGIC: &[u8; 8] = b"CCSRVDP6";
#[cfg(windows)]
const SERVER_DPAPI_ENTROPY: &[u8] = b"CesCord-Server-DPAPI-v6";

pub struct ServerStorage {
    db: Database,
    attachments_dir: PathBuf,
    server_name: String,
}

impl ServerStorage {
    pub fn open(
        data_dir: &Path,
        server_name: String,
        orphan_blob_ttl_ms: u64,
    ) -> Result<(Self, HybridServerIdentity), String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("Gagal buat direktori data: {e}"))?;
        let attachments_dir = data_dir.join("attachments");
        fs::create_dir_all(&attachments_dir)
            .map_err(|e| format!("Gagal buat direktori attachments: {e}"))?;

        let identity_path = data_dir.join("server_identity.key");
        let identity = load_or_create_server_identity(&identity_path)?;

        let v6_path = data_dir.join("cescord_server_v6.redb");
        if !v6_path.exists() {
            let legacy_source = [
                data_dir.join("cescord_server_v5.redb"),
                data_dir.join("cescord_server_v4.redb"),
                data_dir.join("cescord_server_v3.redb"),
                data_dir.join("cescord_server_v2.redb"),
            ]
            .into_iter()
            .find(|p| p.exists());

            if let Some(src) = legacy_source {
                let staging_path = data_dir.join("cescord_server_v6.redb.migrating");
                let _ = fs::remove_file(&staging_path);
                fs::copy(&src, &staging_path).map_err(|e| {
                    format!("Gagal menyalin database lama untuk migrasi ke v6: {e}")
                })?;
                let mig_res = (|| -> Result<(), String> {
                    let staging_db = Database::create(&staging_path)
                        .map_err(|e| format!("Gagal buka staging redb v6: {e}"))?;
                    ensure_migrated_and_seeded(&staging_db, &server_name)?;
                    drop(staging_db);
                    atomic_replace_file(&staging_path, &v6_path)
                        .map_err(|e| format!("Gagal finalisasi rename redb v6: {e}"))?;
                    Ok(())
                })();
                if let Err(err) = mig_res {
                    let _ = fs::remove_file(&staging_path);
                    return Err(err);
                }
            }
        }

        let db = Database::create(&v6_path).map_err(|e| format!("Gagal buka redb v6: {e}"))?;
        ensure_migrated_and_seeded(&db, &server_name)?;

        let storage = Self {
            db,
            attachments_dir,
            server_name,
        };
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
    ) -> Result<ServerSnapshot, String> {
        let guilds = self.topology().list_guilds()?;
        let channels = self.topology().list_channels_for_user(for_user_id)?;
        let peer_bundles = self.users().list_all_bundles()?;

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
        })
    }
}

/// Atomically replaces `dst` with `tmp` without leaving a missing-file window on Windows.
pub(crate) fn atomic_replace_file(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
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
        // SAFETY: Both `src_w` and `dst_w` are valid null-terminated UTF-16 buffers on the stack.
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
    #[cfg(not(windows))]
    {
        fs::rename(tmp, dst)
    }
}

#[cfg(windows)]
fn load_or_create_server_identity(identity_path: &Path) -> Result<HybridServerIdentity, String> {
    if identity_path.exists() {
        let raw =
            fs::read(identity_path).map_err(|e| format!("Gagal baca server_identity.key: {e}"))?;
        if raw.starts_with(DPAPI_KEY_MAGIC) {
            let seed = Zeroizing::new(dpapi_unprotect(&raw[DPAPI_KEY_MAGIC.len()..])?);
            HybridServerIdentity::from_seed_bytes(&seed)
        } else {
            // Upgrade legacy plaintext 64-byte seed transparently into DPAPI-sealed v6 format.
            let seed = Zeroizing::new(raw);
            let id = HybridServerIdentity::from_seed_bytes(&seed)?;
            let mut sealed =
                Zeroizing::new(Vec::with_capacity(DPAPI_KEY_MAGIC.len() + seed.len() + 256));
            sealed.extend_from_slice(DPAPI_KEY_MAGIC);
            sealed.extend_from_slice(&dpapi_protect(&seed)?);
            write_secret_file_atomic(identity_path, &sealed)
                .map_err(|e| format!("Gagal upgrade DPAPI server_identity.key: {e}"))?;
            Ok(id)
        }
    } else {
        let id = HybridServerIdentity::generate()?;
        let seed = id.to_seed_bytes();
        let mut sealed =
            Zeroizing::new(Vec::with_capacity(DPAPI_KEY_MAGIC.len() + seed.len() + 256));
        sealed.extend_from_slice(DPAPI_KEY_MAGIC);
        sealed.extend_from_slice(&dpapi_protect(&*seed)?);
        write_secret_file_atomic(identity_path, &sealed)
            .map_err(|e| format!("Gagal simpan server_identity.key: {e}"))?;
        Ok(id)
    }
}

#[cfg(not(windows))]
fn load_or_create_server_identity(identity_path: &Path) -> Result<HybridServerIdentity, String> {
    if identity_path.exists() {
        let raw = Zeroizing::new(
            fs::read(identity_path).map_err(|e| format!("Gagal baca server_identity.key: {e}"))?,
        );
        if raw.starts_with(b"CCSRVDP6") {
            return Err("server_identity.key disegel Windows DPAPI dan tidak dapat dibuka di sistem non-Windows.".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(identity_path, fs::Permissions::from_mode(0o600));
        }
        HybridServerIdentity::from_seed_bytes(&raw)
    } else {
        let id = HybridServerIdentity::generate()?;
        let seed = id.to_seed_bytes();
        write_secret_file_atomic(identity_path, &*seed)
            .map_err(|e| format!("Gagal simpan server_identity.key: {e}"))?;
        Ok(id)
    }
}

fn write_secret_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("key.tmp");
    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, data)?;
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
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut entropy = SERVER_DPAPI_ENTROPY.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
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
        return Err("Gagal menyegel server_identity.key dengan Windows DPAPI.".into());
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
fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    let mut entropy = SERVER_DPAPI_ENTROPY.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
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
        return Err("Gagal membuka segel DPAPI server_identity.key.".into());
    }
    let plain = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        // Zero native DPAPI heap allocation before releasing.
        ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        let _ = LocalFree(out_blob.pbData as *mut std::ffi::c_void);
        out
    };
    Ok(plain)
}
