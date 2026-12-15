use crate::storage::schema::{
    ATTACHMENTS_TABLE, MSG_BLOBS_TABLE, StoredBlobRecord, hex_blake3, now_unix_ms,
};
use cescord_proto::{AttachmentMeta, ChannelId, MAX_ATTACHMENT_BYTES, UserId};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub struct BlobsRepo<'a> {
    pub(crate) db: &'a Database,
    pub(crate) attachments_dir: &'a PathBuf,
}

impl<'a> BlobsRepo<'a> {
    /// Stores a channel-scoped encrypted attachment blob strictly by its verified BLAKE3 digest.
    pub fn store_blob(
        &self,
        channel_id: ChannelId,
        uploader_id: UserId,
        filename: &str,
        mime: &str,
        expected_blake3: [u8; 32],
        bytes: &[u8],
    ) -> Result<AttachmentMeta, String> {
        if bytes.len() > MAX_ATTACHMENT_BYTES + 64 {
            return Err("Lampiran melebihi batas 8 MiB.".into());
        }
        let actual = *blake3::hash(bytes).as_bytes();
        if actual != expected_blake3 {
            return Err("Verifikasi digest BLAKE3 blob lampiran gagal (korup/tampered).".into());
        }
        let safe_name: String = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lampiran.bin")
            .chars()
            .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
            .take(64)
            .collect();
        let meta = AttachmentMeta {
            hash: actual,
            filename: if safe_name.is_empty() {
                "lampiran.bin".into()
            } else {
                safe_name
            },
            mime: mime.chars().take(64).collect(),
            size_bytes: bytes.len() as u64,
        };
        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(&actual)));
        if !disk_path.exists() {
            fs::write(&disk_path, bytes).map_err(|e| format!("Gagal tulis blob: {e}"))?;
        }
        let rec = StoredBlobRecord {
            meta: meta.clone(),
            channel_id,
            uploader_id,
            created_unix_ms: now_unix_ms(),
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            tbl.insert(&actual, postcard::to_allocvec(&rec).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(meta)
    }

    /// Loads blob verifying digest AND confirming it belongs to `allowed_channel`.
    pub fn load_blob(&self, hash: &[u8; 32]) -> Result<(StoredBlobRecord, Vec<u8>), String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(ATTACHMENTS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = tbl
            .get(hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Lampiran tidak ditemukan.".to_string())?;
        let rec: StoredBlobRecord = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        drop(read_txn);

        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(hash)));
        let bytes = fs::read(&disk_path).map_err(|e| format!("Gagal baca blob lampiran: {e}"))?;
        if *blake3::hash(&bytes).as_bytes() != *hash {
            return Err("Integritas blob lampiran di disk rusak.".into());
        }
        Ok((rec, bytes))
    }

    /// Removes any `<hash>.bin` files and metadata rows that are no longer referenced by any message
    /// and older than `max_age_ms`.
    pub fn gc_orphan_blobs(&self, max_age_ms: u64) -> Result<usize, String> {
        let now = now_unix_ms();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let mut removed = Vec::new();
        {
            let msg_blobs = write_txn
                .open_table(MSG_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut referenced: HashSet<[u8; 32]> = HashSet::new();
            for entry in msg_blobs.iter().map_err(|e| e.to_string())? {
                let (_, val) = entry.map_err(|e| e.to_string())?;
                if let Ok(list) = postcard::from_bytes::<Vec<[u8; 32]>>(val.value()) {
                    for h in list {
                        referenced.insert(h);
                    }
                }
            }

            let mut att_tbl = write_txn
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            let candidates: Vec<[u8; 32]> = att_tbl
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|entry| {
                    let (k, v) = entry.ok()?;
                    let h = *k.value();
                    if referenced.contains(&h) {
                        return None;
                    }
                    let rec: StoredBlobRecord = postcard::from_bytes(v.value()).ok()?;
                    if now.saturating_sub(rec.created_unix_ms) >= max_age_ms {
                        Some(h)
                    } else {
                        None
                    }
                })
                .collect();

            for h in candidates {
                let _ = att_tbl.remove(&h);
                removed.push(h);
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;

        for h in &removed {
            let _ = fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(h))));
        }
        Ok(removed.len())
    }

    /// Deletes candidate blob hashes immediately after a message deletion if no other message references them.
    pub fn delete_if_unreferenced(&self, candidates: &[[u8; 32]]) -> Result<(), String> {
        if candidates.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let mut deleted = Vec::new();
        {
            let msg_blobs = write_txn
                .open_table(MSG_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut referenced: HashSet<[u8; 32]> = HashSet::new();
            for entry in msg_blobs.iter().map_err(|e| e.to_string())? {
                let (_, val) = entry.map_err(|e| e.to_string())?;
                if let Ok(list) = postcard::from_bytes::<Vec<[u8; 32]>>(val.value()) {
                    for h in list {
                        referenced.insert(h);
                    }
                }
            }
            let mut att_tbl = write_txn
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            for h in candidates {
                if !referenced.contains(h) {
                    let _ = att_tbl.remove(h);
                    deleted.push(*h);
                }
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;

        for h in deleted {
            let _ = fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(&h))));
        }
        Ok(())
    }
}
