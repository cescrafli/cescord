use crate::store::migrations::{
    CLIENT_SESSION_TABLE, TRUSTED_PEERS_TABLE, TRUSTED_SERVERS_TABLE, USER_VAULT_TABLE,
    ensure_client_migrated,
};
use cescord_crypto::auth::{
    EncryptedIdentityVault, open_identity_vault, open_vault_with_raw_key, random_bytes,
    seal_identity_vault, seal_vault_with_raw_key,
};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::UserId;
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedClientSession {
    pub server_addr: String,
    pub username: String,
    pub token: [u8; 32],
    pub auto_vault: EncryptedIdentityVault,
    pub auto_key: [u8; 32],
}

/// Client-local ACID trust & encrypted identity vault store.
pub struct TofuTrustStore {
    db: Database,
}

impl TofuTrustStore {
    pub fn open(client_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(client_dir).map_err(|e| format!("Gagal buat dir client: {e}"))?;
        let v3_path = client_dir.join("client_trust_v3.redb");
        let v2_path = client_dir.join("trusted_servers_v2.redb");
        if !v3_path.exists() && v2_path.exists() {
            fs::copy(&v2_path, &v3_path).map_err(|e| format!("Gagal migrasi store client: {e}"))?;
        }
        let db = Database::create(&v3_path).map_err(|e| format!("Gagal buka TOFU store: {e}"))?;
        ensure_client_migrated(&db)?;
        Ok(Self { db })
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

    pub fn get_pinned_peer(&self, server_addr: &str, user_id: UserId) -> Result<Option<[u8; 32]>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(TRUSTED_PEERS_TABLE)
            .map_err(|e| e.to_string())?;
        let res = tbl
            .get((server_addr, user_id))
            .map_err(|e| e.to_string())?
            .map(|g| *g.value());
        Ok(res)
    }

    pub fn pin_peer(&self, server_addr: &str, user_id: UserId, fp: &[u8; 32]) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(TRUSTED_PEERS_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_addr, user_id), fp)
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_all_pinned_peers(&self, server_addr: &str) -> Result<Vec<(UserId, [u8; 32])>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(TRUSTED_PEERS_TABLE)
            .map_err(|e| e.to_string())?;
        let range = tbl
            .range((server_addr, 0)..=(server_addr, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in range {
            let (k, v) = entry.map_err(|e| e.to_string())?;
            out.push((k.value().1, *v.value()));
        }
        Ok(out)
    }

    /// Saves a password-encrypted `HybridUserIdentity` vault for `(server_addr, username)`.
    pub fn save_user_vault(
        &self,
        server_addr: &str,
        username: &str,
        password: &str,
        identity: &HybridUserIdentity,
    ) -> Result<(), String> {
        let lower = username.trim().to_ascii_lowercase();
        let vault = seal_identity_vault(identity, password.as_bytes())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert((server_addr, lower.as_str()), postcard::to_allocvec(&vault).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Decrypts a stored `HybridUserIdentity` vault for `(server_addr, username)` using `password`.
    pub fn load_user_vault(
        &self,
        server_addr: &str,
        username: &str,
        password: &str,
    ) -> Result<HybridUserIdentity, String> {
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(USER_VAULT_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = tbl
            .get((server_addr, lower.as_str()))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                format!("Vault kunci E2EE lokal untuk @{lower} di {server_addr} belum ada.")
            })?;
        let vault: EncryptedIdentityVault =
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        open_identity_vault(&vault, password.as_bytes())
    }

    pub fn save_last_session(
        &self,
        server_addr: &str,
        username: &str,
        token: [u8; 32],
        identity: &HybridUserIdentity,
    ) -> Result<(), String> {
        let auto_key = random_bytes::<32>()?;
        let auto_vault = seal_vault_with_raw_key(identity, &auto_key)?;
        let sess = SavedClientSession {
            server_addr: server_addr.to_string(),
            username: username.to_string(),
            token,
            auto_vault,
            auto_key,
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(CLIENT_SESSION_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert("last", postcard::to_allocvec(&sess).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_last_session(&self) -> Result<Option<SavedClientSession>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = tbl.get("last").map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let sess = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(sess))
    }

    pub fn unlock_saved_identity(sess: &SavedClientSession) -> Result<HybridUserIdentity, String> {
        open_vault_with_raw_key(&sess.auto_vault, &sess.auto_key)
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
