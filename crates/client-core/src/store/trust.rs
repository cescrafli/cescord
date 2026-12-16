use crate::store::keystore::{protect_secret_in, unprotect_secret_in};
use crate::store::migrations::{
    CLIENT_SESSION_TABLE, EPOCH_CHAIN_V6_TABLE, TRUSTED_PEERS_TABLE, TRUSTED_SERVERS_TABLE,
    USER_VAULT_TABLE, VERIFIED_SAFETY_TABLE, ensure_client_migrated,
};
use cescord_crypto::auth::{
    EncryptedIdentityVault, open_identity_vault, open_vault_with_raw_key, random_bytes,
    seal_identity_vault, seal_vault_with_raw_key,
};
use cescord_crypto::identity::{HybridUserIdentity, format_fingerprint_hex};
use cescord_proto::{ChannelId, EpochId, UserId};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedClientSession {
    pub server_addr: String,
    pub server_fp: Option<[u8; 32]>,
    pub username: String,
    /// Sealed by OS keystore (`protect_secret_in`) so auto-login session token never sits plaintext in `redb`.
    pub sealed_token: Vec<u8>,
    pub auto_vault: EncryptedIdentityVault,
    /// Protected by OS keystore rather than stored as raw key bytes.
    pub sealed_auto_key: Vec<u8>,
}

/// Client-local ACID trust, persisted epoch hash chain log, Safety Number registry, and sealed identity vaults.
pub struct TofuTrustStore {
    db: Database,
    store_dir: PathBuf,
}

pub fn fp_scope_key(server_fp: &[u8; 32]) -> String {
    format!("fp:{}", format_fingerprint_hex(server_fp))
}

impl TofuTrustStore {
    pub fn open(client_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(client_dir).map_err(|e| format!("Gagal buat dir client: {e}"))?;
        let v6_path = client_dir.join("client_trust_v6.redb");
        if !v6_path.exists() {
            let legacy_source = [
                client_dir.join("client_trust_v5.redb"),
                client_dir.join("client_trust_v4.redb"),
                client_dir.join("client_trust_v3.redb"),
                client_dir.join("trusted_servers_v2.redb"),
            ]
            .into_iter()
            .find(|p| p.exists());
            if let Some(src) = legacy_source {
                let staging = client_dir.join("client_trust_v6.redb.migrating");
                let _ = fs::remove_file(&staging);
                fs::copy(&src, &staging)
                    .map_err(|e| format!("Gagal salin store client lama ke v6: {e}"))?;
                let mig_res = (|| -> Result<(), String> {
                    let db = Database::create(&staging)
                        .map_err(|e| format!("Gagal buka staging TOFU v6: {e}"))?;
                    ensure_client_migrated(&db)?;
                    drop(db);
                    atomic_replace_file(&staging, &v6_path)
                        .map_err(|e| format!("Gagal finalisasi TOFU v6: {e}"))?;
                    Ok(())
                })();
                if let Err(err) = mig_res {
                    let _ = fs::remove_file(&staging);
                    return Err(err);
                }
            }
        }
        let db = Database::create(&v6_path).map_err(|e| format!("Gagal buka TOFU store: {e}"))?;
        ensure_client_migrated(&db)?;
        Ok(Self {
            db,
            store_dir: client_dir.to_path_buf(),
        })
    }

    pub fn get_pinned(&self, server_addr: &str) -> Result<Option<[u8; 32]>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(TRUSTED_SERVERS_TABLE)
            .map_err(|e| e.to_string())?;
        let res = tbl
            .get(server_addr)
            .map_err(|e| e.to_string())?
            .map(|g| *g.value());
        Ok(res)
    }

    pub fn pin(&self, server_addr: &str, fingerprint: &[u8; 32]) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(TRUSTED_SERVERS_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert(server_addr, fingerprint)
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_pinned_peer(
        &self,
        server_scope: &str,
        user_id: UserId,
    ) -> Result<Option<[u8; 32]>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(TRUSTED_PEERS_TABLE)
            .map_err(|e| e.to_string())?;
        let res = tbl
            .get((server_scope, user_id))
            .map_err(|e| e.to_string())?
            .map(|g| *g.value());
        Ok(res)
    }

    pub fn pin_peer(
        &self,
        server_scope: &str,
        user_id: UserId,
        fp: &[u8; 32],
    ) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(TRUSTED_PEERS_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_scope, user_id), fp)
                .map_err(|e| e.to_string())?;
            // Updating a peer identity key clears prior out-of-band Safety Number verification until re-verified.
            let mut safety = write_txn
                .open_table(VERIFIED_SAFETY_TABLE)
                .map_err(|e| e.to_string())?;
            let _ = safety.remove((server_scope, user_id));
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_all_pinned_peers(
        &self,
        server_scope: &str,
    ) -> Result<Vec<(UserId, [u8; 32])>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(TRUSTED_PEERS_TABLE)
            .map_err(|e| e.to_string())?;
        let range = tbl
            .range((server_scope, 0)..=(server_scope, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in range {
            let (k, v) = entry.map_err(|e| e.to_string())?;
            out.push((k.value().1, *v.value()));
        }
        Ok(out)
    }

    pub fn mark_safety_verified(
        &self,
        server_scope: &str,
        user_id: UserId,
        peer_fp: &[u8; 32],
    ) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(VERIFIED_SAFETY_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_scope, user_id), peer_fp)
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_verified_safety_peers(
        &self,
        server_scope: &str,
        pinned_peers: &[(UserId, [u8; 32])],
    ) -> Result<HashSet<UserId>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(VERIFIED_SAFETY_TABLE)
            .map_err(|e| e.to_string())?;
        let mut verified = HashSet::new();
        for (uid, current_fp) in pinned_peers {
            if let Some(stored) = tbl.get((server_scope, *uid)).map_err(|e| e.to_string())?
                && stored.value() == current_fp
            {
                verified.insert(*uid);
            }
        }
        Ok(verified)
    }

    /// Persists confirmed bidirectional `(prev_epoch_hash || this_hash)` epoch links per `fp:<hex>` scope.
    pub fn save_epoch_chain(
        &self,
        server_scope: &str,
        channel_id: ChannelId,
        epoch_id: EpochId,
        prev_hash: &[u8; 32],
        this_hash: &[u8; 32],
    ) -> Result<(), String> {
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(prev_hash);
        combined[32..].copy_from_slice(this_hash);
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(EPOCH_CHAIN_V6_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_scope, channel_id, epoch_id), &combined)
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn load_epoch_chains(
        &self,
        server_scope: &str,
    ) -> Result<
        (
            HashMap<(ChannelId, EpochId), [u8; 32]>,
            HashMap<(ChannelId, EpochId), [u8; 32]>,
        ),
        String,
    > {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(EPOCH_CHAIN_V6_TABLE)
            .map_err(|e| e.to_string())?;
        let range = tbl
            .range((server_scope, 0, 0)..=(server_scope, u64::MAX, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut hashes = HashMap::new();
        let mut prev_hashes = HashMap::new();
        for entry in range {
            let (k, v) = entry.map_err(|e| e.to_string())?;
            let (_, cid, ep) = k.value();
            let raw = v.value();
            let mut prev = [0u8; 32];
            let mut cur = [0u8; 32];
            prev.copy_from_slice(&raw[..32]);
            cur.copy_from_slice(&raw[32..]);
            prev_hashes.insert((cid, ep), prev);
            hashes.insert((cid, ep), cur);
        }
        Ok((hashes, prev_hashes))
    }

    /// Saves a password-encrypted `HybridUserIdentity` vault under both address and server fingerprint scope
    /// (allowing seamless login even when `--fallback-port` changes the local server port).
    pub fn save_user_vault(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
        identity: &HybridUserIdentity,
    ) -> Result<(), String> {
        let lower = username.trim().to_ascii_lowercase();
        let vault = seal_identity_vault(identity, password.as_bytes())?;
        let encoded =
            postcard::to_allocvec(&vault).map_err(|e| format!("Serialisasi vault gagal: {e}"))?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_addr, lower.as_str()), encoded.as_slice())
                .map_err(|e| e.to_string())?;
            if let Some(fp) = server_fp {
                let fp_key = fp_scope_key(fp);
                tbl.insert((fp_key.as_str(), lower.as_str()), encoded.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Decrypts a stored `HybridUserIdentity` vault, preferring verified server fingerprint scope first.
    pub fn load_user_vault(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
    ) -> Result<HybridUserIdentity, String> {
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(USER_VAULT_TABLE)
            .map_err(|e| e.to_string())?;

        let raw = if let Some(fp) = server_fp {
            if let Some(r) = tbl
                .get((fp_scope_key(fp).as_str(), lower.as_str()))
                .map_err(|e| e.to_string())?
            {
                Some(r)
            } else {
                let pinned_at_addr = read_txn
                    .open_table(TRUSTED_SERVERS_TABLE)
                    .map_err(|e| e.to_string())?
                    .get(server_addr)
                    .map_err(|e| e.to_string())?
                    .map(|g| *g.value());
                // Only fall back to legacy `server_addr`-scoped vaults when no different server fingerprint owns that address.
                if pinned_at_addr.is_none_or(|pinned| pinned == *fp) {
                    tbl.get((server_addr, lower.as_str()))
                        .map_err(|e| e.to_string())?
                } else {
                    None
                }
            }
        } else {
            tbl.get((server_addr, lower.as_str()))
                .map_err(|e| e.to_string())?
        };

        let raw = raw.ok_or_else(|| {
            format!("Vault kunci E2EE lokal untuk @{lower} di {server_addr} belum ada.")
        })?;
        let vault: EncryptedIdentityVault =
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        open_identity_vault(&vault, password.as_bytes())
    }

    pub fn save_last_session(
        &self,
        server_addr: &str,
        server_fp: Option<[u8; 32]>,
        username: &str,
        token: [u8; 32],
        identity: &HybridUserIdentity,
    ) -> Result<(), String> {
        let raw_auto_key = Zeroizing::new(random_bytes::<32>()?);
        let auto_vault = seal_vault_with_raw_key(identity, &raw_auto_key)?;
        let sealed_auto_key = protect_secret_in(&self.store_dir, &*raw_auto_key)?;
        let sealed_token = protect_secret_in(&self.store_dir, &token)?;
        let sess = SavedClientSession {
            server_addr: server_addr.to_string(),
            server_fp,
            username: username.to_string(),
            sealed_token,
            auto_vault,
            sealed_auto_key,
        };
        let encoded = postcard::to_allocvec(&sess)
            .map_err(|e| format!("Serialisasi sesi client gagal: {e}"))?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(CLIENT_SESSION_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert("last", encoded.as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_last_session(&self) -> Result<Option<(SavedClientSession, [u8; 32])>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = tbl.get("last").map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let sess: SavedClientSession =
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        let token_vec = Zeroizing::new(unprotect_secret_in(&self.store_dir, &sess.sealed_token)?);
        let token: [u8; 32] = token_vec
            .as_slice()
            .try_into()
            .map_err(|_| "Panjang token sesi keystore tidak valid.".to_string())?;
        Ok(Some((sess, token)))
    }

    pub fn unlock_saved_identity(
        &self,
        sess: &SavedClientSession,
    ) -> Result<HybridUserIdentity, String> {
        let key_vec = Zeroizing::new(unprotect_secret_in(&self.store_dir, &sess.sealed_auto_key)?);
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            key_vec
                .as_slice()
                .try_into()
                .map_err(|_| "Panjang kunci keystore tidak valid.".to_string())?,
        );
        open_vault_with_raw_key(&sess.auto_vault, &arr)
    }

    pub fn clear_last_session(&self) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(CLIENT_SESSION_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.remove("last").map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Atomically replaces `dst` with `tmp` on Windows without leaving a missing-file window.
fn atomic_replace_file(tmp: &Path, dst: &Path) -> std::io::Result<()> {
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
