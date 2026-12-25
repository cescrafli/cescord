use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};

pub const CLIENT_SCHEMA_VERSION: u32 = 8;

pub const CLIENT_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("client_meta");
pub const TRUSTED_SERVERS_TABLE: TableDefinition<&str, &[u8; 32]> =
    TableDefinition::new("trusted_servers");
pub const TRUSTED_PEERS_TABLE: TableDefinition<(&str, u64), &[u8; 32]> =
    TableDefinition::new("trusted_peers");
pub const VERIFIED_SAFETY_TABLE: TableDefinition<(&str, u64), &[u8; 32]> =
    TableDefinition::new("verified_safety_numbers");
pub const USER_VAULT_TABLE: TableDefinition<(&str, &str), &[u8]> =
    TableDefinition::new("user_vaults");
pub const CLIENT_SESSION_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("client_session");
const LEGACY_EPOCH_HASHES_TABLE: TableDefinition<(&str, u64, u64), &[u8; 32]> =
    TableDefinition::new("epoch_hashes");
pub const EPOCH_CHAIN_V6_TABLE: TableDefinition<(&str, u64, u64), &[u8; 64]> =
    TableDefinition::new("epoch_chain_v6");
/// Per-identity OS-keystore-sealed signed prekey ring (`(server_scope_or_addr, lower_username)` -> sealed ring).
pub const PREKEY_RING_DPAPI_TABLE: TableDefinition<(&str, &str), &[u8]> =
    TableDefinition::new("prekey_ring_dpapi_v7");
/// Local OS-keystore-sealed cache of channel epoch secrets (`(server_scope, channel_id, epoch_id)` -> sealed `[u8; 32]`).
pub const EPOCH_SECRETS_DPAPI_TABLE: TableDefinition<(&str, u64, u64), &[u8]> =
    TableDefinition::new("epoch_secrets_dpapi_v7");
/// Persisted monotonic edit ledger (`(server_scope, channel_id, message_id)` -> `(max_edit_rev, max_signed_at_ms)`).
pub const MESSAGE_EDIT_LEDGER_TABLE: TableDefinition<(&str, u64, u64), (u32, u64)> =
    TableDefinition::new("msg_edit_ledger_v7");

pub fn ensure_client_migrated(db: &Database) -> Result<(), String> {
    if let Ok(rtx) = db.begin_read()
        && let Ok(meta) = rtx.open_table(CLIENT_META_TABLE)
        && let Ok(Some(g)) = meta.get("schema_version")
        && g.value().len() == 4
    {
        let mut b = [0u8; 4];
        b.copy_from_slice(g.value());
        if u32::from_le_bytes(b) == CLIENT_SCHEMA_VERSION {
            return Ok(());
        }
    }

    let wtx = db.begin_write().map_err(|e| e.to_string())?;
    {
        let mut meta = wtx
            .open_table(CLIENT_META_TABLE)
            .map_err(|e| e.to_string())?;
        let servers = wtx
            .open_table(TRUSTED_SERVERS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(TRUSTED_PEERS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(VERIFIED_SAFETY_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(USER_VAULT_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(LEGACY_EPOCH_HASHES_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(EPOCH_CHAIN_V6_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(PREKEY_RING_DPAPI_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(EPOCH_SECRETS_DPAPI_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = wtx
            .open_table(MESSAGE_EDIT_LEDGER_TABLE)
            .map_err(|e| e.to_string())?;

        let ver = match meta.get("schema_version").map_err(|e| e.to_string())? {
            None => None,
            Some(g) => {
                let raw = g.value();
                if raw.len() != 4 {
                    return Err(format!(
                        "Client database schema_version metadata is corrupted ({} bytes).",
                        raw.len()
                    ));
                }
                let mut b = [0u8; 4];
                b.copy_from_slice(raw);
                Some(u32::from_le_bytes(b))
            }
        };

        let has_old_pins = servers.len().map_err(|e| e.to_string())? > 0;
        drop(servers);

        match ver {
            None if !has_old_pins => {
                meta.insert(
                    "schema_version",
                    CLIENT_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )
                .map_err(|e| e.to_string())?;
            }
            None | Some(2..=7) => {
                drop(meta);
                migrate_client_to_v8(&wtx, ver.unwrap_or(2))?;
                let mut m2 = wtx
                    .open_table(CLIENT_META_TABLE)
                    .map_err(|e| e.to_string())?;
                m2.insert(
                    "schema_version",
                    CLIENT_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )
                .map_err(|e| e.to_string())?;
            }
            Some(v) if v == CLIENT_SCHEMA_VERSION => {}
            Some(v) if v < 2 => {
                return Err(format!(
                    "Client database schema version (v{v}) is corrupted or unsupported."
                ));
            }
            Some(v) => {
                return Err(format!(
                    "Client database schema version (v{v}) is newer than this app (v{CLIENT_SCHEMA_VERSION})."
                ));
            }
        }
    }
    wtx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

fn migrate_client_to_v8(wtx: &WriteTransaction, from_ver: u32) -> Result<(), String> {
    if from_ver <= 4 {
        let mut sess_tbl = wtx
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        sess_tbl.remove("last").map_err(|e| e.to_string())?;
    }
    if from_ver <= 5 {
        let mut legacy_ep = wtx
            .open_table(LEGACY_EPOCH_HASHES_TABLE)
            .map_err(|e| e.to_string())?;
        let mut keys = Vec::new();
        for row in legacy_ep.iter().map_err(|e| e.to_string())? {
            let (k, _) = row.map_err(|e| e.to_string())?;
            let (s, c, e) = k.value();
            keys.push((s.to_string(), c, e));
        }
        for (s, c, e) in keys {
            legacy_ep
                .remove((s.as_str(), c, e))
                .map_err(|e| e.to_string())?;
        }
    }
    // Wire v9 resets epoch wrap/signature domains and removes `sender_instance_id` from chat payloads.
    // Preserve pinned servers, peer TOFU pins, verified safety numbers, user vaults, and prekey rings.
    if from_ver <= 7 {
        let mut chain = wtx
            .open_table(EPOCH_CHAIN_V6_TABLE)
            .map_err(|e| e.to_string())?;
        let mut ckeys = Vec::new();
        for row in chain.iter().map_err(|e| e.to_string())? {
            let (k, _) = row.map_err(|e| e.to_string())?;
            let (s, c, e) = k.value();
            ckeys.push((s.to_string(), c, e));
        }
        for (s, c, e) in ckeys {
            chain
                .remove((s.as_str(), c, e))
                .map_err(|e| e.to_string())?;
        }
        drop(chain);

        let mut secs = wtx
            .open_table(EPOCH_SECRETS_DPAPI_TABLE)
            .map_err(|e| e.to_string())?;
        let mut skeys = Vec::new();
        for row in secs.iter().map_err(|e| e.to_string())? {
            let (k, _) = row.map_err(|e| e.to_string())?;
            let (s, c, e) = k.value();
            skeys.push((s.to_string(), c, e));
        }
        for (s, c, e) in skeys {
            secs.remove((s.as_str(), c, e)).map_err(|e| e.to_string())?;
        }
        drop(secs);

        let mut edits = wtx
            .open_table(MESSAGE_EDIT_LEDGER_TABLE)
            .map_err(|e| e.to_string())?;
        let mut ekeys = Vec::new();
        for row in edits.iter().map_err(|e| e.to_string())? {
            let (k, _) = row.map_err(|e| e.to_string())?;
            let (s, c, m) = k.value();
            ekeys.push((s.to_string(), c, m));
        }
        for (s, c, m) in ekeys {
            edits
                .remove((s.as_str(), c, m))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
