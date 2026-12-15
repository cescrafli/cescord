use crate::storage::schema::{ATTACHMENTS_TABLE, hex_blake3};
use cescord_proto::{AttachmentMeta, MAX_ATTACHMENT_BYTES};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::fs;
use std::path::{Path, PathBuf};

pub struct BlobsRepo<'a> {
    pub(crate) db: &'a Database,
    pub(crate) attachments_dir: &'a PathBuf,
}

impl<'a> BlobsRepo<'a> {
    /// Stores an encrypted attachment blob strictly by its verified BLAKE3 digest.
    pub fn store_blob(
        &self,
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
        let disk_path = self.attachments_dir.join(format!("{}.bin", hex_blake3(&actual)));
        if !disk_path.exists() {
            fs::write(&disk_path, bytes).map_err(|e| format!("Gagal tulis blob: {e}"))?;
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;
            tbl.insert(&actual, postcard::to_allocvec(&meta).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(meta)
    }

    pub fn load_blob(&self, hash: &[u8; 32]) -> Result<(AttachmentMeta, Vec<u8>), String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;
        let raw = tbl
            .get(hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Lampiran tidak ditemukan.".to_string())?;
        let meta: AttachmentMeta = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        drop(read_txn);

        let disk_path = self.attachments_dir.join(format!("{}.bin", hex_blake3(hash)));
        let bytes = fs::read(&disk_path).map_err(|e| format!("Gagal baca blob lampiran: {e}"))?;
        if *blake3::hash(&bytes).as_bytes() != *hash {
            return Err("Integritas blob lampiran di disk rusak.".into());
        }
        Ok((meta, bytes))
    }
}
