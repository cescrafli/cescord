use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};

pub const CLIENT_SCHEMA_VERSION: u32 = 5;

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
pub const EPOCH_HASHES_TABLE: TableDefinition<(&str, u64, u64), &[u8; 32]> =
    TableDefinition::new("epoch_hashes");

pub fn ensure_client_migrated(db: &Database) -> Result<(), String> {
    if let Ok(rtx) = db.begin_read()
        && let Ok(meta) = rtx.open_table(CLIENT_META_TABLE)
        && let Ok(Some(g)) = meta.get("schema_version")
        && g.value().len() >= 4
    {
        let mut b = [0u8; 4];
        b.copy_from_slice(&g.value()[..4]);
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
            .open_table(EPOCH_HASHES_TABLE)
            .map_err(|e| e.to_string())?;

        let ver = meta
            .get("schema_version")
            .map_err(|e| e.to_string())?
            .map(|g| {
                let mut b = [0u8; 4];
                if g.value().len() >= 4 {
                    b.copy_from_slice(&g.value()[..4]);
                    u32::from_le_bytes(b)
                } else {
                    0
                }
            });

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
            None | Some(2) | Some(3) | Some(4) => {
                drop(meta);
                migrate_client_to_v5(&wtx, ver.unwrap_or(2))?;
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
            Some(v) => {
                return Err(format!(
                    "Versi skema client DB (v{v}) lebih baru daripada aplikasi ini (v{CLIENT_SCHEMA_VERSION})."
                ));
            }
        }
    }
    wtx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

fn migrate_client_to_v5(wtx: &WriteTransaction, from_ver: u32) -> Result<(), String> {
    if from_ver < 4 {
        // v2/v3 stored unsealed `auto_key` inside `CLIENT_SESSION_TABLE`.
        let mut sess_tbl = wtx
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = sess_tbl.remove("last");
    } else if from_ver == 4 {
        // v4 stored plaintext `token`; clear saved session so user re-authenticates once to seal token in v5.
        let mut sess_tbl = wtx
            .open_table(CLIENT_SESSION_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = sess_tbl.remove("last");
    }
    Ok(())
}
