use crate::store::keystore::{protect_secret, unprotect_secret};
use crate::store::migrations::{
    CLIENT_META_TABLE, CLIENT_SESSION_TABLE, EPOCH_CHAIN_V6_TABLE, EPOCH_SECRETS_DPAPI_TABLE,
    MESSAGE_EDIT_LEDGER_TABLE, PREKEY_RING_DPAPI_TABLE, TRUSTED_PEERS_TABLE, TRUSTED_SERVERS_TABLE,
    USER_VAULT_TABLE, VERIFIED_SAFETY_TABLE, ensure_client_migrated,
};
use cescord_crypto::auth::{
    EncryptedIdentityVault, export_encrypted_identity_backup, import_encrypted_identity_backup,
    open_identity_vault, open_vault_with_raw_key, random_bytes, seal_identity_vault,
    seal_vault_with_raw_key,
};
use cescord_crypto::identity::{
    HybridSignedPrekeySecret, HybridUserIdentity, format_fingerprint_hex, generate_signed_prekey,
};
use cescord_proto::{ChannelId, EpochId, MessageId, SecretToken, SignedPrekeyBundle, UserId};
use redb::{Database, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PREKEY_AUTO_ROTATE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const PREKEY_GRACE_MS: u64 = 24 * 60 * 60 * 1000;
const PREKEY_RING_V2_MAGIC: &[u8; 6] = b"CCPKR2";

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPrekeyEntryV1 {
    prekey_id: u64,
    created_at_ms: u64,
    retired_at_ms: Option<u64>,
    secret_bytes: Vec<u8>,
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPrekeyRingV1 {
    next_prekey_id: u64,
    entries: Vec<StoredPrekeyEntryV1>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPrekeyEntry {
    prekey_id: u64,
    created_at_ms: u64,
    retired_at_ms: Option<u64>,
    is_imported: bool,
    secret_bytes: Vec<u8>,
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPrekeyRing {
    owner_fp: Option<[u8; 32]>,
    next_prekey_id: u64,
    entries: Vec<StoredPrekeyEntry>,
}

fn decode_prekey_ring(plain: &[u8]) -> Result<StoredPrekeyRing, String> {
    if let Some(rest) = plain.strip_prefix(PREKEY_RING_V2_MAGIC) {
        postcard::from_bytes::<StoredPrekeyRing>(rest)
            .map_err(|e| format!("Failed to decode v2 prekey ring: {e}"))
    } else {
        let v1 = postcard::from_bytes::<StoredPrekeyRingV1>(plain)
            .map_err(|e| format!("Failed to decode DPAPI prekey ring: {e}"))?;
        let entries = v1
            .entries
            .iter()
            .map(|e| StoredPrekeyEntry {
                prekey_id: e.prekey_id,
                created_at_ms: e.created_at_ms,
                retired_at_ms: e.retired_at_ms,
                is_imported: false,
                secret_bytes: e.secret_bytes.clone(),
            })
            .collect();
        Ok(StoredPrekeyRing {
            owner_fp: None,
            next_prekey_id: v1.next_prekey_id,
            entries,
        })
    }
}

fn encode_prekey_ring(ring: &StoredPrekeyRing) -> Result<Zeroizing<Vec<u8>>, String> {
    let body = Zeroizing::new(
        postcard::to_allocvec(ring).map_err(|e| format!("Failed to serialize prekey ring: {e}"))?,
    );
    let mut out = Zeroizing::new(Vec::with_capacity(PREKEY_RING_V2_MAGIC.len() + body.len()));
    out.extend_from_slice(PREKEY_RING_V2_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub struct ActivePrekeyRingState {
    pub active_bundle: SignedPrekeyBundle,
    pub secrets: Vec<HybridSignedPrekeySecret>,
    pub rotated_or_created: bool,
    pub active_created_at_ms: u64,
    pub active_is_imported: bool,
    pub imported_prekey_ids: HashSet<u64>,
    pub grace_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultLoadSource {
    Permanent,
    Staging,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochPersistRecord {
    pub channel_id: ChannelId,
    pub epoch_id: EpochId,
    pub prev_hash: [u8; 32],
    pub this_hash: [u8; 32],
    pub secret: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedClientSession {
    pub server_addr: String,
    pub server_fp: Option<[u8; 32]>,
    pub username: String,
    /// Sealed by OS keystore (`protect_secret`) so auto-login session token never sits plaintext in `redb`.
    pub sealed_token: Vec<u8>,
    pub auto_vault: EncryptedIdentityVault,
    /// Protected by OS keystore rather than stored as raw key bytes.
    pub sealed_auto_key: Vec<u8>,
}

/// Client-local ACID trust, persisted epoch hash chain log, Safety Number registry, and sealed identity vaults.
#[derive(Debug)]
pub struct TofuTrustStore {
    db: Database,
}

pub fn fp_scope_key(server_fp: &[u8; 32]) -> String {
    format!("fp:{}", format_fingerprint_hex(server_fp))
}

pub fn staging_scope_key(server_fp: &[u8; 32]) -> String {
    format!("staging:{}", fp_scope_key(server_fp))
}

fn prepare_saved_session_bytes(
    server_addr: &str,
    server_fp: Option<[u8; 32]>,
    username: &str,
    token: &SecretToken,
    identity: &HybridUserIdentity,
) -> Result<Vec<u8>, String> {
    let raw_auto_key = Zeroizing::new(random_bytes::<32>().map_err(|e| e.to_string())?);
    let auto_vault = seal_vault_with_raw_key(identity, &raw_auto_key).map_err(|e| e.to_string())?;
    let sealed_auto_key = protect_secret(&*raw_auto_key)?;
    let sealed_token = protect_secret(token.as_bytes())?;
    let sess = SavedClientSession {
        server_addr: server_addr.to_string(),
        server_fp,
        username: username.to_string(),
        sealed_token,
        auto_vault,
        sealed_auto_key,
    };
    postcard::to_allocvec(&sess).map_err(|e| format!("Failed to serialize client session: {e}"))
}

impl TofuTrustStore {
    pub fn open(client_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(client_dir)
            .map_err(|e| format!("Failed to create client directory: {e}"))?;
        let v8_path = client_dir.join("client_trust_v8.redb");
        if !v8_path.exists() {
            let legacy_source = [
                client_dir.join("client_trust_v7.redb"),
                client_dir.join("client_trust_v6.redb"),
                client_dir.join("client_trust_v5.redb"),
                client_dir.join("client_trust_v4.redb"),
                client_dir.join("client_trust_v3.redb"),
                client_dir.join("trusted_servers_v2.redb"),
            ]
            .into_iter()
            .find(|p| p.exists());
            if let Some(src) = legacy_source {
                let staging = client_dir.join(format!(
                    "client_trust_v8.redb.migrating.{}",
                    std::process::id()
                ));
                let _ = fs::remove_file(&staging);
                fs::copy(&src, &staging)
                    .map_err(|e| format!("Failed to copy legacy client store to v8: {e}"))?;
                let mig_res = (|| -> Result<(), String> {
                    let db = Database::create(&staging)
                        .map_err(|e| format!("Failed to open staging TOFU v8: {e}"))?;
                    ensure_client_migrated(&db)?;
                    drop(db);
                    atomic_replace_file(&staging, &v8_path)
                        .map_err(|e| format!("Failed to finalize TOFU v8: {e}"))?;
                    Ok(())
                })();
                if let Err(err) = mig_res {
                    let _ = fs::remove_file(&staging);
                    return Err(err);
                }
            }
        }
        let db =
            Database::create(&v8_path).map_err(|e| format!("Failed to open TOFU store: {e}"))?;
        ensure_client_migrated(&db)?;
        Ok(Self { db })
    }

    pub fn get_strict_ephemeral_fs(&self, server_scope: &str) -> Result<bool, String> {
        let key = format!("strict_fs:{server_scope}");
        let rtx = self.db.begin_read().map_err(|e| e.to_string())?;
        let meta = rtx
            .open_table(CLIENT_META_TABLE)
            .map_err(|e| e.to_string())?;
        Ok(meta
            .get(key.as_str())
            .map_err(|e| e.to_string())?
            .is_some_and(|g| g.value().first() == Some(&1)))
    }

    pub fn set_strict_ephemeral_fs(&self, server_scope: &str, enabled: bool) -> Result<(), String> {
        let key = format!("strict_fs:{server_scope}");
        let val = [u8::from(enabled)];
        let wtx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut meta = wtx
                .open_table(CLIENT_META_TABLE)
                .map_err(|e| e.to_string())?;
            meta.insert(key.as_str(), val.as_slice())
                .map_err(|e| e.to_string())?;
        }
        wtx.commit().map_err(|e| e.to_string())?;
        Ok(())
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
        self.pin_peers_batch(server_scope, &[(user_id, *fp)])
    }

    pub fn pin_peers_batch(
        &self,
        server_scope: &str,
        updates: &[(UserId, [u8; 32])],
    ) -> Result<(), String> {
        if updates.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(TRUSTED_PEERS_TABLE)
                .map_err(|e| e.to_string())?;
            // Updating a peer identity key clears prior out-of-band Safety Number verification until re-verified.
            let mut safety = write_txn
                .open_table(VERIFIED_SAFETY_TABLE)
                .map_err(|e| e.to_string())?;
            for (user_id, fp) in updates {
                tbl.insert((server_scope, *user_id), fp)
                    .map_err(|e| e.to_string())?;
                safety
                    .remove((server_scope, *user_id))
                    .map_err(|e| e.to_string())?;
            }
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
        self.save_epoch_records_batch(
            server_scope,
            &[EpochPersistRecord {
                channel_id,
                epoch_id,
                prev_hash: *prev_hash,
                this_hash: *this_hash,
                secret: None,
            }],
        )
    }

    pub fn save_epoch_records_batch(
        &self,
        server_scope: &str,
        records: &[EpochPersistRecord],
    ) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let mut prepared = Vec::with_capacity(records.len());
        for rec in records {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&rec.prev_hash);
            combined[32..].copy_from_slice(&rec.this_hash);
            let sealed_secret = match &rec.secret {
                Some(sec) => Some(protect_secret(sec.as_slice())?),
                None => None,
            };
            prepared.push((rec.channel_id, rec.epoch_id, combined, sealed_secret));
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(EPOCH_CHAIN_V6_TABLE)
                .map_err(|e| e.to_string())?;
            let mut sec_tbl = write_txn
                .open_table(EPOCH_SECRETS_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            for (cid, ep, combined, sealed_opt) in &prepared {
                if let Some(existing) = tbl
                    .get((server_scope, *cid, *ep))
                    .map_err(|e| e.to_string())?
                    && existing.value() != combined.as_slice()
                {
                    return Err(format!(
                        "SECURITY ALERT: Refusing to overwrite pinned epoch hash for channel #{cid} epoch #{ep}."
                    ));
                }
                tbl.insert((server_scope, *cid, *ep), combined)
                    .map_err(|e| e.to_string())?;
                if let Some(sealed) = sealed_opt {
                    sec_tbl
                        .insert((server_scope, *cid, *ep), sealed.as_slice())
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn load_epoch_secrets_for_ids(
        &self,
        server_scope: &str,
        keys: &[(ChannelId, EpochId)],
    ) -> Result<HashMap<(ChannelId, EpochId), Zeroizing<[u8; 32]>>, String> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(EPOCH_SECRETS_DPAPI_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = HashMap::new();
        for &(cid, ep) in keys {
            if let Some(v) = tbl
                .get((server_scope, cid, ep))
                .map_err(|e| e.to_string())?
                && let Ok(plain) = unprotect_secret(v.value())
                && plain.len() == 32
            {
                let mut arr = Zeroizing::new([0u8; 32]);
                arr.copy_from_slice(&plain);
                out.insert((cid, ep), arr);
            }
        }
        Ok(out)
    }

    pub fn export_identity_backup_from_store(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let (identity, src) =
            self.load_user_vault_with_source(server_addr, server_fp, username, password)?;
        if src != VaultLoadSource::Permanent {
            return Err(
                "Cannot export an unconfirmed staged registration; complete login first.".into(),
            );
        }
        let lower = username.trim().to_ascii_lowercase();
        let (existing_bytes, _) = self.read_raw_prekey_ring(server_addr, server_fp, &lower)?;
        let ring: StoredPrekeyRing = if let Some(sealed) = existing_bytes {
            let plain = Zeroizing::new(unprotect_secret(&sealed)?);
            decode_prekey_ring(&plain)?
        } else {
            return Err("No active signed prekey found in local store.".into());
        };
        let active_entry = ring
            .entries
            .iter()
            .filter(|e| e.retired_at_ms.is_none())
            .max_by_key(|e| e.prekey_id)
            .ok_or_else(|| "Active signed prekey missing from local store.".to_string())?;
        let active_sec = HybridSignedPrekeySecret::from_secret_bytes(&active_entry.secret_bytes)
            .map_err(|e| e.to_string())?;
        export_encrypted_identity_backup(&identity, &active_sec, password.as_bytes())
            .map_err(|e| e.to_string())
    }

    pub fn import_identity_backup_into_store(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
        blob: &[u8],
    ) -> Result<HybridUserIdentity, String> {
        let (identity, prekey) = import_encrypted_identity_backup(blob, password.as_bytes())
            .map_err(|e| e.to_string())?;
        let id_fp = identity.fingerprint();
        let lower = username.trim().to_ascii_lowercase();

        let existing_bytes = self.read_raw_prekey_ring(server_addr, server_fp, &lower)?.0;
        let existing_ring: Option<StoredPrekeyRing> = match existing_bytes {
            Some(ref sealed) => {
                let plain = Zeroizing::new(unprotect_secret(sealed)?);
                Some(decode_prekey_ring(&plain)?)
            }
            None => None,
        };

        if let Some(ref ring) = existing_ring
            && let Some(owner_fp) = ring.owner_fp
            && owner_fp != id_fp
        {
            return Err(format!(
                "A local account with a different cryptographic identity already exists for @{lower} on this server."
            ));
        }

        // Full fail-closed guard: any existing permanent vault must decode and unlock with the backup password
        // AND match the backup identity fingerprint before anything on disk can be replaced.
        let existing_raw_vault = self.read_permanent_vault_bytes(server_addr, server_fp, &lower)?;
        if let Some(ref raw_vault) = existing_raw_vault {
            let existing_vault: EncryptedIdentityVault =
                postcard::from_bytes(raw_vault).map_err(|e| {
                    format!("Existing local vault is corrupted and cannot be overwritten: {e}")
                })?;
            let existing_id =
                open_identity_vault(&existing_vault, password.as_bytes()).map_err(|_| {
                    format!(
                        "An account vault for @{lower} already exists on this PC with a different password or identity."
                    )
                })?;
            if existing_id.fingerprint() != id_fp {
                return Err(format!(
                    "A local account with a different cryptographic identity already exists for @{lower} on this server."
                ));
            }
        }

        let now_ms = crate::unix_now_ms();
        let imported_entry = StoredPrekeyEntry {
            prekey_id: prekey.prekey_id,
            created_at_ms: prekey.created_at_ms,
            retired_at_ms: None,
            is_imported: true,
            secret_bytes: prekey.to_secret_bytes().to_vec(),
        };

        let merged_ring = if let Some(mut ring) = existing_ring
            && ring.owner_fp == Some(id_fp)
            && ring.entries.iter().any(|e| {
                e.retired_at_ms.is_none()
                    && HybridSignedPrekeySecret::from_secret_bytes(&e.secret_bytes)
                        .ok()
                        .is_some_and(|s| s.prekey_id >= prekey.prekey_id)
            }) {
            // Keep the newer local active prekey for the verified same identity and demote the imported key to grace.
            let same_id = ring.entries.iter().any(|e| e.prekey_id == prekey.prekey_id);
            if !same_id {
                let mut grace = imported_entry;
                grace.retired_at_ms = Some(now_ms);
                ring.entries.retain(|e| e.retired_at_ms.is_none());
                ring.entries.push(grace);
            }
            ring.owner_fp = Some(id_fp);
            ring.next_prekey_id = ring.next_prekey_id.max(prekey.prekey_id.saturating_add(1));
            ring
        } else {
            // Fresh device or legacy ring lacking `owner_fp`: replace cleanly and taint the imported prekey.
            StoredPrekeyRing {
                owner_fp: Some(id_fp),
                next_prekey_id: prekey.prekey_id.saturating_add(1),
                entries: vec![imported_entry],
            }
        };

        let vault =
            seal_identity_vault(&identity, password.as_bytes()).map_err(|e| e.to_string())?;
        let encoded_vault =
            postcard::to_allocvec(&vault).map_err(|e| format!("Failed to serialize vault: {e}"))?;
        let encoded_ring = encode_prekey_ring(&merged_ring)?;
        let sealed_ring = protect_secret(&encoded_ring)?;

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut vtbl = write_txn
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            let current_raw = if let Some(fp) = server_fp {
                if let Some(r) = vtbl
                    .get((fp_scope_key(fp).as_str(), lower.as_str()))
                    .map_err(|e| e.to_string())?
                {
                    Some(r.value().to_vec())
                } else {
                    let pinned_at_addr = write_txn
                        .open_table(TRUSTED_SERVERS_TABLE)
                        .map_err(|e| e.to_string())?
                        .get(server_addr)
                        .map_err(|e| e.to_string())?
                        .map(|g| *g.value());
                    if pinned_at_addr.is_none_or(|pinned| pinned == *fp) {
                        vtbl.get((server_addr, lower.as_str()))
                            .map_err(|e| e.to_string())?
                            .map(|r| r.value().to_vec())
                    } else {
                        None
                    }
                }
            } else {
                vtbl.get((server_addr, lower.as_str()))
                    .map_err(|e| e.to_string())?
                    .map(|r| r.value().to_vec())
            };
            if current_raw != existing_raw_vault {
                return Err(format!(
                    "Local account vault for @{lower} changed concurrently during backup import; please retry."
                ));
            }
            if let Some(fp) = server_fp {
                let fp_key = fp_scope_key(fp);
                vtbl.insert((fp_key.as_str(), lower.as_str()), encoded_vault.as_slice())
                    .map_err(|e| e.to_string())?;
            } else {
                vtbl.insert((server_addr, lower.as_str()), encoded_vault.as_slice())
                    .map_err(|e| e.to_string())?;
            }
            drop(vtbl);

            let mut ptbl = write_txn
                .open_table(PREKEY_RING_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            if let Some(fp) = server_fp {
                let fp_key = fp_scope_key(fp);
                ptbl.insert((fp_key.as_str(), lower.as_str()), sealed_ring.as_slice())
                    .map_err(|e| e.to_string())?;
            } else {
                ptbl.insert((server_addr, lower.as_str()), sealed_ring.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(identity)
    }

    pub fn purge_epoch_secrets(&self, server_scope: &str) -> Result<usize, String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let keys: Vec<(u64, u64)> = {
            let tbl = write_txn
                .open_table(EPOCH_SECRETS_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.range((server_scope, 0, 0)..=(server_scope, u64::MAX, u64::MAX))
                .map_err(|e| e.to_string())?
                .filter_map(|r| {
                    let (k, _) = r.ok()?;
                    let (_, cid, ep) = k.value();
                    Some((cid, ep))
                })
                .collect()
        };
        let removed = keys.len();
        if !keys.is_empty() {
            let mut tbl = write_txn
                .open_table(EPOCH_SECRETS_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            for (cid, ep) in keys {
                tbl.remove((server_scope, cid, ep))
                    .map_err(|e| e.to_string())?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn record_edit_revisions_batch(
        &self,
        server_scope: &str,
        entries: &[(ChannelId, MessageId, u32, u64)],
    ) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(MESSAGE_EDIT_LEDGER_TABLE)
                .map_err(|e| e.to_string())?;
            for &(cid, mid, rev, ts) in entries {
                let cur = tbl
                    .get((server_scope, cid, mid))
                    .map_err(|e| e.to_string())?
                    .map(|g| g.value())
                    .unwrap_or((0, 0));
                if (rev, ts) > cur {
                    tbl.insert((server_scope, cid, mid), (rev, ts))
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn load_edit_revisions(
        &self,
        server_scope: &str,
    ) -> Result<HashMap<(ChannelId, MessageId), (u32, u64)>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(MESSAGE_EDIT_LEDGER_TABLE)
            .map_err(|e| e.to_string())?;
        let range = tbl
            .range((server_scope, 0, 0)..=(server_scope, u64::MAX, u64::MAX))
            .map_err(|e| e.to_string())?;
        let mut out = HashMap::new();
        for entry in range {
            let (k, v) = entry.map_err(|e| e.to_string())?;
            let (_, cid, mid) = k.value();
            out.insert((cid, mid), v.value());
        }
        Ok(out)
    }

    fn read_raw_prekey_ring(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        lower: &str,
    ) -> Result<(Option<Vec<u8>>, bool), String> {
        let mut loaded_from_fallback = false;
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(PREKEY_RING_DPAPI_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = if let Some(fp) = server_fp {
            if let Some(r) = tbl
                .get((fp_scope_key(fp).as_str(), lower))
                .map_err(|e| e.to_string())?
            {
                Some(r.value().to_vec())
            } else {
                let pinned_at_addr = read_txn
                    .open_table(TRUSTED_SERVERS_TABLE)
                    .map_err(|e| e.to_string())?
                    .get(server_addr)
                    .map_err(|e| e.to_string())?
                    .map(|g| *g.value());
                if pinned_at_addr.is_none_or(|pinned| pinned == *fp) {
                    loaded_from_fallback = true;
                    tbl.get((server_addr, lower))
                        .map_err(|e| e.to_string())?
                        .map(|r| r.value().to_vec())
                } else {
                    None
                }
            }
        } else {
            tbl.get((server_addr, lower))
                .map_err(|e| e.to_string())?
                .map(|r| r.value().to_vec())
        };
        Ok((raw, loaded_from_fallback))
    }

    /// Loads, auto-rotates (every 7d), force-rotates, or prunes (>24h grace) the local DPAPI prekey ring.
    pub fn ensure_or_rotate_prekeys(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        identity: &HybridUserIdentity,
        now_ms: u64,
        force_rotate: bool,
    ) -> Result<ActivePrekeyRingState, String> {
        self.ensure_or_rotate_prekeys_with_min_id(
            server_addr,
            server_fp,
            username,
            identity,
            now_ms,
            force_rotate,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ensure_or_rotate_prekeys_with_min_id(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        identity: &HybridUserIdentity,
        now_ms: u64,
        force_rotate: bool,
        min_next_id: Option<u64>,
    ) -> Result<ActivePrekeyRingState, String> {
        let lower = username.trim().to_ascii_lowercase();
        let (existing_bytes, loaded_from_fallback) =
            self.read_raw_prekey_ring(server_addr, server_fp, &lower)?;

        let mut ring: StoredPrekeyRing = if let Some(sealed) = existing_bytes {
            let plain = Zeroizing::new(unprotect_secret(&sealed)?);
            decode_prekey_ring(&plain)?
        } else {
            StoredPrekeyRing {
                owner_fp: Some(identity.fingerprint()),
                next_prekey_id: 1,
                entries: Vec::new(),
            }
        };
        let missing_owner_fp = ring.owner_fp.is_none();
        if missing_owner_fp {
            ring.owner_fp = Some(identity.fingerprint());
        }

        let before_len = ring.entries.len();
        ring.entries.sort_by_key(|e| e.prekey_id);
        let max_id = ring.entries.iter().map(|e| e.prekey_id).max().unwrap_or(0);
        ring.next_prekey_id = ring.next_prekey_id.max(max_id.saturating_add(1)).max(1);
        if let Some(min_id) = min_next_id {
            ring.next_prekey_id = ring.next_prekey_id.max(min_id);
        }

        let mut active_opt: Option<StoredPrekeyEntry> = None;
        let mut grace_candidates: Vec<StoredPrekeyEntry> = Vec::new();
        for e in ring.entries.drain(..) {
            match e.retired_at_ms {
                None => {
                    if let Some(mut prev_act) = active_opt.replace(e) {
                        prev_act.retired_at_ms = Some(now_ms);
                        grace_candidates.push(prev_act);
                    }
                }
                Some(ret_ms) => {
                    if now_ms.saturating_sub(ret_ms) < PREKEY_GRACE_MS {
                        grace_candidates.push(e);
                    }
                }
            }
        }
        // Keep at most 1 previous grace prekey inside the 24h grace window.
        grace_candidates.sort_by_key(|e| e.prekey_id);
        let mut grace_opt = grace_candidates.pop();
        drop(grace_candidates);

        let expired_or_trimmed =
            before_len != (active_opt.is_some() as usize + grace_opt.is_some() as usize);

        let needs_new = match &active_opt {
            None => true,
            Some(act) => {
                force_rotate
                    || min_next_id.is_some_and(|m| m > act.prekey_id)
                    || now_ms.saturating_sub(act.created_at_ms) >= PREKEY_AUTO_ROTATE_MS
            }
        };

        if needs_new {
            let next_id = ring.next_prekey_id.max(1);
            ring.next_prekey_id = next_id.saturating_add(1);
            let (new_sec, _) =
                generate_signed_prekey(identity, next_id, now_ms).map_err(|e| e.to_string())?;
            let new_bytes = new_sec.to_secret_bytes();
            if let Some(mut old_act) = active_opt.take() {
                old_act.retired_at_ms = Some(now_ms);
                grace_opt = Some(old_act);
            }
            active_opt = Some(StoredPrekeyEntry {
                prekey_id: next_id,
                created_at_ms: now_ms,
                retired_at_ms: None,
                is_imported: false,
                secret_bytes: new_bytes.to_vec(),
            });
        }

        if let Some(act) = active_opt {
            ring.entries.push(act);
        }
        if let Some(gr) = grace_opt {
            ring.entries.push(gr);
        }

        if needs_new || expired_or_trimmed || loaded_from_fallback || missing_owner_fp {
            self.write_prekey_ring(server_addr, server_fp, &lower, &ring)?;
        }

        self.ring_to_active_state(&ring, identity, needs_new)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_initial_prekey(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        identity: &HybridUserIdentity,
        prekey_id: u64,
        created_at_ms: u64,
        secret: &HybridSignedPrekeySecret,
    ) -> Result<ActivePrekeyRingState, String> {
        let lower = username.trim().to_ascii_lowercase();
        let ring = StoredPrekeyRing {
            owner_fp: Some(identity.fingerprint()),
            next_prekey_id: prekey_id.saturating_add(1),
            entries: vec![StoredPrekeyEntry {
                prekey_id,
                created_at_ms,
                retired_at_ms: None,
                is_imported: false,
                secret_bytes: secret.to_secret_bytes().to_vec(),
            }],
        };
        self.write_prekey_ring(server_addr, server_fp, &lower, &ring)?;
        self.ring_to_active_state(&ring, identity, false)
    }

    fn has_permanent_vault_in_tx(
        wtx: &redb::WriteTransaction,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        lower: &str,
    ) -> Result<bool, String> {
        let tbl = wtx
            .open_table(USER_VAULT_TABLE)
            .map_err(|e| e.to_string())?;
        if let Some(fp) = server_fp {
            if tbl
                .get((fp_scope_key(fp).as_str(), lower))
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Ok(true);
            }
            let pinned_at_addr = wtx
                .open_table(TRUSTED_SERVERS_TABLE)
                .map_err(|e| e.to_string())?
                .get(server_addr)
                .map_err(|e| e.to_string())?
                .map(|g| *g.value());
            Ok(pinned_at_addr.is_none_or(|pinned| pinned == *fp)
                && tbl
                    .get((server_addr, lower))
                    .map_err(|e| e.to_string())?
                    .is_some())
        } else {
            Ok(tbl
                .get((server_addr, lower))
                .map_err(|e| e.to_string())?
                .is_some())
        }
    }

    fn read_permanent_vault_bytes(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        lower: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(USER_VAULT_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = if let Some(fp) = server_fp {
            if let Some(r) = tbl
                .get((fp_scope_key(fp).as_str(), lower))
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
                if pinned_at_addr.is_none_or(|pinned| pinned == *fp) {
                    tbl.get((server_addr, lower)).map_err(|e| e.to_string())?
                } else {
                    None
                }
            }
        } else {
            tbl.get((server_addr, lower)).map_err(|e| e.to_string())?
        };
        Ok(raw.map(|r| r.value().to_vec()))
    }

    /// Checks whether a confirmed permanent vault exists for `(server_fp / server_addr, username)`.
    pub fn has_permanent_user_vault(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
    ) -> Result<bool, String> {
        let lower = username.trim().to_ascii_lowercase();
        Ok(self
            .read_permanent_vault_bytes(server_addr, server_fp, &lower)?
            .is_some())
    }

    /// Atomically refuses registration if a permanent vault exists, otherwise writes the new
    /// identity vault and `CCPKR2` initial prekey ring under `staging:fp:<hex>` prior to sending `Register`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_new_registration(
        &self,
        server_addr: &str,
        server_fp: &[u8; 32],
        username: &str,
        password: &str,
        identity: &HybridUserIdentity,
        prekey_id: u64,
        created_at_ms: u64,
        prekey_secret: &HybridSignedPrekeySecret,
    ) -> Result<(), String> {
        let lower = username.trim().to_ascii_lowercase();
        let vault =
            seal_identity_vault(identity, password.as_bytes()).map_err(|e| e.to_string())?;
        let encoded_vault =
            postcard::to_allocvec(&vault).map_err(|e| format!("Failed to serialize vault: {e}"))?;
        let ring = StoredPrekeyRing {
            owner_fp: Some(identity.fingerprint()),
            next_prekey_id: prekey_id.saturating_add(1),
            entries: vec![StoredPrekeyEntry {
                prekey_id,
                created_at_ms,
                retired_at_ms: None,
                is_imported: false,
                secret_bytes: prekey_secret.to_secret_bytes().to_vec(),
            }],
        };
        let encoded_ring = encode_prekey_ring(&ring)?;
        let sealed_ring = protect_secret(&encoded_ring)?;
        let staging_key = staging_scope_key(server_fp);

        let wtx = self.db.begin_write().map_err(|e| e.to_string())?;
        if Self::has_permanent_vault_in_tx(&wtx, server_addr, Some(server_fp), &lower)? {
            return Err(format!(
                "An account vault for @{lower} already exists on this PC. Switch to Log In instead."
            ));
        }
        {
            let mut vtbl = wtx
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            vtbl.insert(
                (staging_key.as_str(), lower.as_str()),
                encoded_vault.as_slice(),
            )
            .map_err(|e| e.to_string())?;
        }
        {
            let mut ptbl = wtx
                .open_table(PREKEY_RING_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            ptbl.insert(
                (staging_key.as_str(), lower.as_str()),
                sealed_ring.as_slice(),
            )
            .map_err(|e| e.to_string())?;
        }
        wtx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically promotes staged vault and prekey ring to permanent `fp:<hex>` and saves session on `AuthOk`
    /// using the server's canonical username casing inside `SavedClientSession`.
    pub fn commit_staged_registration(
        &self,
        server_addr: &str,
        server_fp: &[u8; 32],
        staged_username: &str,
        canonical_username: &str,
        token: &SecretToken,
        identity: &HybridUserIdentity,
    ) -> Result<ActivePrekeyRingState, String> {
        let lower = staged_username.trim().to_ascii_lowercase();
        let canonical_lower = canonical_username.trim().to_ascii_lowercase();
        let dest_lower = if canonical_lower.is_empty() {
            lower.as_str()
        } else {
            canonical_lower.as_str()
        };
        let staging_key = staging_scope_key(server_fp);
        let fp_key = fp_scope_key(server_fp);
        let encoded_sess = prepare_saved_session_bytes(
            server_addr,
            Some(*server_fp),
            canonical_username,
            token,
            identity,
        )?;

        let wtx = self.db.begin_write().map_err(|e| e.to_string())?;
        let sealed_ring = {
            let mut vtbl = wtx
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            let vault_bytes = vtbl
                .remove((staging_key.as_str(), lower.as_str()))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Staged registration vault missing on AuthOk.".to_string())?
                .value()
                .to_vec();
            vtbl.insert((fp_key.as_str(), dest_lower), vault_bytes.as_slice())
                .map_err(|e| e.to_string())?;
            drop(vtbl);

            let mut ptbl = wtx
                .open_table(PREKEY_RING_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            let ring_bytes = ptbl
                .remove((staging_key.as_str(), lower.as_str()))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Staged registration prekey ring missing on AuthOk.".to_string())?
                .value()
                .to_vec();
            ptbl.insert((fp_key.as_str(), dest_lower), ring_bytes.as_slice())
                .map_err(|e| e.to_string())?;
            drop(ptbl);

            let mut stbl = wtx
                .open_table(CLIENT_SESSION_TABLE)
                .map_err(|e| e.to_string())?;
            stbl.insert("last", encoded_sess.as_slice())
                .map_err(|e| e.to_string())?;
            ring_bytes
        };
        wtx.commit().map_err(|e| e.to_string())?;

        let plain = Zeroizing::new(unprotect_secret(&sealed_ring)?);
        let ring = decode_prekey_ring(&plain)?;
        self.ring_to_active_state(&ring, identity, false)
    }

    /// Discards staged registration vault and prekey entries after server `AuthError`.
    pub fn discard_staged_registration(
        &self,
        server_fp: &[u8; 32],
        username: &str,
    ) -> Result<(), String> {
        let lower = username.trim().to_ascii_lowercase();
        let staging_key = staging_scope_key(server_fp);
        let wtx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut vtbl = wtx
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            let _ = vtbl.remove((staging_key.as_str(), lower.as_str()));
        }
        {
            let mut ptbl = wtx
                .open_table(PREKEY_RING_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            let _ = ptbl.remove((staging_key.as_str(), lower.as_str()));
        }
        wtx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn write_prekey_ring(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        lower: &str,
        ring: &StoredPrekeyRing,
    ) -> Result<(), String> {
        let encoded = encode_prekey_ring(ring)?;
        let sealed = protect_secret(&encoded)?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(PREKEY_RING_DPAPI_TABLE)
                .map_err(|e| e.to_string())?;
            if let Some(fp) = server_fp {
                let fp_key = fp_scope_key(fp);
                tbl.insert((fp_key.as_str(), lower), sealed.as_slice())
                    .map_err(|e| e.to_string())?;
            } else {
                tbl.insert((server_addr, lower), sealed.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn ring_to_active_state(
        &self,
        ring: &StoredPrekeyRing,
        identity: &HybridUserIdentity,
        rotated_or_created: bool,
    ) -> Result<ActivePrekeyRingState, String> {
        // Rebuild runtime secrets (active first, then grace) and track backup-imported prekey IDs.
        let active_entry = ring
            .entries
            .iter()
            .find(|e| e.retired_at_ms.is_none())
            .ok_or_else(|| "Active prekey ring missing after rotation.".to_string())?;
        let active_created_at_ms = active_entry.created_at_ms;
        let active_is_imported = active_entry.is_imported;
        let active_sec = HybridSignedPrekeySecret::from_secret_bytes(&active_entry.secret_bytes)
            .map_err(|e| e.to_string())?;
        let active_bundle = active_sec.sign_bundle(identity);
        let mut imported_prekey_ids = HashSet::new();
        if active_is_imported {
            imported_prekey_ids.insert(active_entry.prekey_id);
        }
        let mut secrets = vec![active_sec];
        let mut grace_count = 0usize;
        for entry in &ring.entries {
            if entry.retired_at_ms.is_some()
                && let Ok(sec) = HybridSignedPrekeySecret::from_secret_bytes(&entry.secret_bytes)
            {
                if entry.is_imported {
                    imported_prekey_ids.insert(entry.prekey_id);
                }
                secrets.push(sec);
                grace_count += 1;
            }
        }

        Ok(ActivePrekeyRingState {
            active_bundle,
            secrets,
            rotated_or_created,
            active_created_at_ms,
            active_is_imported,
            imported_prekey_ids,
            grace_count,
        })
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
        let vault =
            seal_identity_vault(identity, password.as_bytes()).map_err(|e| e.to_string())?;
        let encoded =
            postcard::to_allocvec(&vault).map_err(|e| format!("Failed to serialize vault: {e}"))?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(USER_VAULT_TABLE)
                .map_err(|e| e.to_string())?;
            if let Some(fp) = server_fp {
                let fp_key = fp_scope_key(fp);
                tbl.insert((fp_key.as_str(), lower.as_str()), encoded.as_slice())
                    .map_err(|e| e.to_string())?;
            } else {
                tbl.insert((server_addr, lower.as_str()), encoded.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Decrypts a stored `HybridUserIdentity` vault, preferring verified server fingerprint scope,
    /// falling back to legacy address scope, and finally recoverable `staging:fp:<hex>` registrations.
    /// Staged entries are intentionally NOT promoted here; callers promote only after `AuthOk`.
    pub fn load_user_vault_with_source(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
    ) -> Result<(HybridUserIdentity, VaultLoadSource), String> {
        let lower = username.trim().to_ascii_lowercase();
        let mut loaded_from_legacy = false;
        let mut loaded_from_staging = false;
        let raw_bytes: Vec<u8> = {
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
                    if pinned_at_addr.is_none_or(|pinned| pinned == *fp)
                        && let Some(leg) = tbl
                            .get((server_addr, lower.as_str()))
                            .map_err(|e| e.to_string())?
                    {
                        loaded_from_legacy = true;
                        Some(leg)
                    } else if let Some(stg) = tbl
                        .get((staging_scope_key(fp).as_str(), lower.as_str()))
                        .map_err(|e| e.to_string())?
                    {
                        loaded_from_staging = true;
                        Some(stg)
                    } else {
                        None
                    }
                }
            } else {
                tbl.get((server_addr, lower.as_str()))
                    .map_err(|e| e.to_string())?
            };

            raw.ok_or_else(|| {
                format!("Local E2EE key vault for @{lower} on {server_addr} does not exist.")
            })?
            .value()
            .to_vec()
        };

        let vault: EncryptedIdentityVault =
            postcard::from_bytes(&raw_bytes).map_err(|e| e.to_string())?;
        let identity =
            open_identity_vault(&vault, password.as_bytes()).map_err(|e| e.to_string())?;
        if loaded_from_legacy && let Some(fp) = server_fp {
            let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
            let fp_key = fp_scope_key(fp);
            {
                let mut tbl = write_txn
                    .open_table(USER_VAULT_TABLE)
                    .map_err(|e| e.to_string())?;
                tbl.insert((fp_key.as_str(), lower.as_str()), raw_bytes.as_slice())
                    .map_err(|e| e.to_string())?;
            }
            write_txn.commit().map_err(|e| e.to_string())?;
        }
        let source = if loaded_from_staging {
            VaultLoadSource::Staging
        } else {
            VaultLoadSource::Permanent
        };
        Ok((identity, source))
    }

    pub fn load_user_vault(
        &self,
        server_addr: &str,
        server_fp: Option<&[u8; 32]>,
        username: &str,
        password: &str,
    ) -> Result<HybridUserIdentity, String> {
        self.load_user_vault_with_source(server_addr, server_fp, username, password)
            .map(|(id, _)| id)
    }

    pub fn save_last_session(
        &self,
        server_addr: &str,
        server_fp: Option<[u8; 32]>,
        username: &str,
        token: &SecretToken,
        identity: &HybridUserIdentity,
    ) -> Result<(), String> {
        let encoded =
            prepare_saved_session_bytes(server_addr, server_fp, username, token, identity)?;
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

    pub fn load_last_session(&self) -> Result<Option<(SavedClientSession, SecretToken)>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = tbl.get("last").map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let sess: SavedClientSession =
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        let token_vec = unprotect_secret(&sess.sealed_token)?;
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            token_vec
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid keystore session token length.".to_string())?,
        );
        Ok(Some((sess, SecretToken::new(*arr))))
    }

    pub fn unlock_saved_identity(
        &self,
        sess: &SavedClientSession,
    ) -> Result<HybridUserIdentity, String> {
        let key_vec = unprotect_secret(&sess.sealed_auto_key)?;
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            key_vec
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid keystore key length.".to_string())?,
        );
        open_vault_with_raw_key(&sess.auto_vault, &arr).map_err(|e| e.to_string())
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
