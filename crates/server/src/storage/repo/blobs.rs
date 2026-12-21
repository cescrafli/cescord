use crate::storage::schema::{
    ATTACHMENTS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE, CHANNEL_BLOBS_TABLE, CHANNELS_TABLE,
    META_TABLE, ORPHAN_BLOBS_BY_USER_TABLE, StoredBlobRecord, encode_row, hex_blake3, now_unix_ms,
    read_total_blob_bytes, write_total_blob_bytes,
};
use cescord_proto::{AttachmentMeta, ChannelId, ChannelInfo, MAX_ATTACHMENT_BYTES, UserId};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

static TMP_BLOB_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct BlobsRepo<'a> {
    pub(crate) db: &'a Database,
    pub(crate) attachments_dir: &'a PathBuf,
    pub(crate) max_orphan_blob_bytes_per_user: u64,
    pub(crate) max_total_blob_disk_bytes: u64,
}

impl<'a> BlobsRepo<'a> {
    /// Stores a channel-scoped encrypted attachment blob atomically by verified BLAKE3 digest,
    /// enforcing per-user orphan and total disk quotas and maintaining secondary indexes.
    pub fn store_blob(
        &self,
        channel_id: ChannelId,
        uploader_id: UserId,
        filename: &str,
        mime: &str,
        expected_blake3: [u8; 32],
        bytes: &[u8],
    ) -> Result<AttachmentMeta, String> {
        if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES + 64 {
            return Err("Attachment size must be between 1 B and 8 MiB.".into());
        }
        let actual = *blake3::hash(bytes).as_bytes();
        if actual != expected_blake3 {
            return Err("Attachment BLAKE3 digest verification failed.".into());
        }
        let safe_name: String = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .chars()
            .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
            .take(64)
            .collect();
        let size_bytes = bytes.len() as u64;
        let meta = AttachmentMeta {
            hash: actual,
            filename: if safe_name.is_empty() {
                "attachment.bin".into()
            } else {
                safe_name
            },
            mime: mime.chars().filter(|c| !c.is_control()).take(64).collect(),
            size_bytes,
        };

        // Pre-check quotas before writing bytes to disk.
        let already_exists = {
            let rtx = self.db.begin_read().map_err(|e| e.to_string())?;
            let att_tbl = rtx
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            if att_tbl.get(&actual).map_err(|e| e.to_string())?.is_some() {
                true
            } else {
                let orphans = rtx
                    .open_table(ORPHAN_BLOBS_BY_USER_TABLE)
                    .map_err(|e| e.to_string())?;
                let user_orphan_bytes: u64 = orphans
                    .range((uploader_id, &[0u8; 32])..=(uploader_id, &[0xFFu8; 32]))
                    .map_err(|e| e.to_string())?
                    .filter_map(|e| e.ok().map(|(_, v)| v.value()))
                    .sum();
                if user_orphan_bytes.saturating_add(size_bytes)
                    > self.max_orphan_blob_bytes_per_user
                {
                    return Err("Per-user unattached upload quota exceeded.".into());
                }
                let meta_tbl = rtx.open_table(META_TABLE).map_err(|e| e.to_string())?;
                let total_bytes = read_total_blob_bytes(&meta_tbl);
                if total_bytes.saturating_add(size_bytes) > self.max_total_blob_disk_bytes {
                    return Err("Server attachment disk quota exceeded.".into());
                }
                false
            }
        };

        let hex = hex_blake3(&actual);
        let disk_path = self.attachments_dir.join(format!("{hex}.bin"));
        let mut wrote_new_file = false;
        let needs_write = match fs::metadata(&disk_path) {
            Ok(md) => md.len() != size_bytes,
            Err(_) => true,
        };
        if needs_write {
            let seq = TMP_BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self
                .attachments_dir
                .join(format!("{hex}.bin.tmp.{}.{seq}", std::process::id()));
            let write_res = (|| -> std::io::Result<()> {
                let mut f = fs::File::create(&tmp_path)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                drop(f);
                crate::storage::atomic_replace_file(&tmp_path, &disk_path)
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed to write attachment blob atomically: {e}"));
            }
            wrote_new_file = !already_exists;
        }

        let now = now_unix_ms();
        let rec = StoredBlobRecord {
            meta: meta.clone(),
            channel_id,
            uploader_id,
            created_unix_ms: now,
        };
        let encoded = encode_row(&rec)?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let commit_res = (|| -> Result<(), String> {
            let mut total_delta: Option<u64> = None;
            {
                let mut tbl = write_txn
                    .open_table(ATTACHMENTS_TABLE)
                    .map_err(|e| e.to_string())?;
                if tbl.get(&actual).map_err(|e| e.to_string())?.is_none() {
                    let mut orphans = write_txn
                        .open_table(ORPHAN_BLOBS_BY_USER_TABLE)
                        .map_err(|e| e.to_string())?;
                    let user_orphan_bytes: u64 = orphans
                        .range((uploader_id, &[0u8; 32])..=(uploader_id, &[0xFFu8; 32]))
                        .map_err(|e| e.to_string())?
                        .filter_map(|e| e.ok().map(|(_, v)| v.value()))
                        .sum();
                    if user_orphan_bytes.saturating_add(size_bytes)
                        > self.max_orphan_blob_bytes_per_user
                    {
                        return Err("Per-user unattached upload quota exceeded.".into());
                    }
                    let meta_tbl = write_txn
                        .open_table(META_TABLE)
                        .map_err(|e| e.to_string())?;
                    let total_bytes = read_total_blob_bytes(&meta_tbl);
                    if total_bytes.saturating_add(size_bytes) > self.max_total_blob_disk_bytes {
                        return Err("Server attachment disk quota exceeded.".into());
                    }
                    total_delta = Some(total_bytes.saturating_add(size_bytes));
                    tbl.insert(&actual, encoded.as_slice())
                        .map_err(|e| e.to_string())?;
                    orphans
                        .insert((uploader_id, &actual), size_bytes)
                        .map_err(|e| e.to_string())?;
                }
                let mut bch = write_txn
                    .open_table(BLOB_CHANNELS_TABLE)
                    .map_err(|e| e.to_string())?;
                bch.insert((&actual, channel_id), now)
                    .map_err(|e| e.to_string())?;
                let mut cblobs = write_txn
                    .open_table(CHANNEL_BLOBS_TABLE)
                    .map_err(|e| e.to_string())?;
                cblobs
                    .insert((channel_id, &actual), ())
                    .map_err(|e| e.to_string())?;
            }
            if let Some(new_total) = total_delta {
                write_total_blob_bytes(&write_txn, new_total)?;
            }
            write_txn.commit().map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(e) = commit_res {
            if wrote_new_file {
                let _ = fs::remove_file(&disk_path);
            }
            return Err(e);
        }
        Ok(meta)
    }

    pub fn load_blob(&self, hash: &[u8; 32]) -> Result<(StoredBlobRecord, Vec<u8>), String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(ATTACHMENTS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = tbl
            .get(hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Attachment not found.".to_string())?;
        let rec: StoredBlobRecord = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        drop(read_txn);

        let bytes = self.read_and_verify_disk_blob(hash)?;
        Ok((rec, bytes))
    }

    fn check_blob_acl_for_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<StoredBlobRecord, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn
            .open_table(ATTACHMENTS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw = tbl
            .get(hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Attachment not found.".to_string())?;
        let rec: StoredBlobRecord = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;

        let bch = read_txn
            .open_table(BLOB_CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let channels = read_txn
            .open_table(CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;

        let mut candidate_cids = Vec::new();
        for entry in bch
            .range((hash, 0)..=(hash, u64::MAX))
            .map_err(|e| e.to_string())?
        {
            let (k, _) = entry.map_err(|e| e.to_string())?;
            candidate_cids.push(k.value().1);
        }
        if candidate_cids.is_empty() {
            candidate_cids.push(rec.channel_id);
        }

        let mut permitted = false;
        for cid in candidate_cids {
            if let Some(ch_raw) = channels.get(cid).map_err(|e| e.to_string())?
                && let Ok(ch) = postcard::from_bytes::<ChannelInfo>(ch_raw.value())
                && ch.allows_user(user_id)
            {
                permitted = true;
                break;
            }
        }
        if !permitted {
            return Err("Not authorized to download attachments from this channel.".into());
        }
        Ok(rec)
    }

    pub fn open_blob_for_streaming_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<(AttachmentMeta, fs::File), String> {
        let rec = self.check_blob_acl_for_user(hash, user_id)?;
        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(hash)));
        let f = fs::File::open(&disk_path)
            .map_err(|e| format!("Failed to open attachment blob: {e}"))?;
        let md = f
            .metadata()
            .map_err(|e| format!("Failed to read attachment metadata: {e}"))?;
        if md.len() != rec.meta.size_bytes {
            return Err("Attachment file size on disk does not match metadata.".into());
        }
        Ok((rec.meta, f))
    }

    pub fn open_verified_blob_for_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<(AttachmentMeta, fs::File), String> {
        let (meta, mut f) = self.open_blob_for_streaming_user(hash, user_id)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("Failed to read attachment blob: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        if *hasher.finalize().as_bytes() != *hash {
            return Err("Attachment blob integrity check failed on disk.".into());
        }
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("Failed to rewind attachment blob: {e}"))?;
        Ok((meta, f))
    }

    pub fn load_blob_for_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<(AttachmentMeta, Vec<u8>), String> {
        let rec = self.check_blob_acl_for_user(hash, user_id)?;
        let bytes = self.read_and_verify_disk_blob(hash)?;
        Ok((rec.meta, bytes))
    }

    fn read_and_verify_disk_blob(&self, hash: &[u8; 32]) -> Result<Vec<u8>, String> {
        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(hash)));
        let bytes =
            fs::read(&disk_path).map_err(|e| format!("Failed to read attachment blob: {e}"))?;
        if *blake3::hash(&bytes).as_bytes() != *hash {
            return Err("Attachment blob integrity check failed on disk.".into());
        }
        Ok(bytes)
    }

    /// Removes unreferenced blobs older than `max_age_ms`, maintains disk usage counters and indexes,
    /// and sweeps untracked `.bin`/`.tmp` files on disk.
    pub fn gc_orphan_blobs(&self, max_age_ms: u64) -> Result<usize, String> {
        let now = now_unix_ms();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let mut removed = Vec::new();
        let mut active_hexes: HashSet<String> = HashSet::new();

        {
            let brefs = write_txn
                .open_table(BLOB_REFS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut att_tbl = write_txn
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut bch_tbl = write_txn
                .open_table(BLOB_CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut cblobs_tbl = write_txn
                .open_table(CHANNEL_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut orphans_tbl = write_txn
                .open_table(ORPHAN_BLOBS_BY_USER_TABLE)
                .map_err(|e| e.to_string())?;

            let all_entries: Vec<([u8; 32], u64, u64, u64)> = att_tbl
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|entry| {
                    let (k, v) = entry.ok()?;
                    let rec: StoredBlobRecord = postcard::from_bytes(v.value()).ok()?;
                    Some((
                        *k.value(),
                        rec.created_unix_ms,
                        rec.uploader_id,
                        rec.meta.size_bytes,
                    ))
                })
                .collect();

            let mut freed_bytes = 0u64;
            for (h, created_ms, uploader_id, size_bytes) in all_entries {
                let is_ref = brefs
                    .range((&h, 0, 0)..=(&h, u64::MAX, u64::MAX))
                    .map_err(|e| e.to_string())?
                    .next()
                    .is_some();
                if !is_ref && now.saturating_sub(created_ms) >= max_age_ms {
                    let _ = att_tbl.remove(&h);
                    let _ = orphans_tbl.remove((uploader_id, &h));
                    let ch_keys: Vec<u64> = bch_tbl
                        .range((&h, 0)..=(&h, u64::MAX))
                        .map_err(|e| e.to_string())?
                        .filter_map(|e| e.ok().map(|(k, _)| k.value().1))
                        .collect();
                    for cid in ch_keys {
                        let _ = bch_tbl.remove((&h, cid));
                        let _ = cblobs_tbl.remove((cid, &h));
                    }
                    freed_bytes = freed_bytes.saturating_add(size_bytes);
                    removed.push(h);
                } else {
                    active_hexes.insert(format!("{}.bin", hex_blake3(&h)));
                }
            }
            if freed_bytes > 0 {
                let cur = {
                    let m = write_txn
                        .open_table(META_TABLE)
                        .map_err(|e| e.to_string())?;
                    read_total_blob_bytes(&m)
                };
                write_total_blob_bytes(&write_txn, cur.saturating_sub(freed_bytes))?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;

        let mut unlinked_count = removed.len();
        for h in &removed {
            let _ = fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(h))));
        }

        let cutoff = Duration::from_millis(max_age_ms);
        let sys_now = SystemTime::now();
        if let Ok(entries) = fs::read_dir(self.attachments_dir) {
            for entry in entries.flatten() {
                let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if active_hexes.contains(&fname) {
                    continue;
                }
                let is_stale = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mtime| sys_now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= cutoff);
                if is_stale && fs::remove_file(entry.path()).is_ok() && fname.ends_with(".bin") {
                    unlinked_count += 1;
                }
            }
        }

        Ok(unlinked_count)
    }

    pub fn delete_if_unreferenced(&self, candidates: &[[u8; 32]]) -> Result<(), String> {
        if candidates.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let mut deleted = Vec::new();
        {
            let brefs = write_txn
                .open_table(BLOB_REFS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut att_tbl = write_txn
                .open_table(ATTACHMENTS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut bch_tbl = write_txn
                .open_table(BLOB_CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut cblobs_tbl = write_txn
                .open_table(CHANNEL_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut orphans_tbl = write_txn
                .open_table(ORPHAN_BLOBS_BY_USER_TABLE)
                .map_err(|e| e.to_string())?;

            let mut freed_bytes = 0u64;
            for h in candidates {
                let still_referenced = brefs
                    .range((h, 0, 0)..=(h, u64::MAX, u64::MAX))
                    .map_err(|e| e.to_string())?
                    .next()
                    .is_some();
                if !still_referenced {
                    if let Some(raw) = att_tbl.remove(h).map_err(|e| e.to_string())?
                        && let Ok(rec) = postcard::from_bytes::<StoredBlobRecord>(raw.value())
                    {
                        let _ = orphans_tbl.remove((rec.uploader_id, h));
                        freed_bytes = freed_bytes.saturating_add(rec.meta.size_bytes);
                    }
                    let ch_keys: Vec<u64> = bch_tbl
                        .range((h, 0)..=(h, u64::MAX))
                        .map_err(|e| e.to_string())?
                        .filter_map(|e| e.ok().map(|(k, _)| k.value().1))
                        .collect();
                    for cid in ch_keys {
                        let _ = bch_tbl.remove((h, cid));
                        let _ = cblobs_tbl.remove((cid, h));
                    }
                    deleted.push(*h);
                }
            }
            if freed_bytes > 0 {
                let cur = {
                    let m = write_txn
                        .open_table(META_TABLE)
                        .map_err(|e| e.to_string())?;
                    read_total_blob_bytes(&m)
                };
                write_total_blob_bytes(&write_txn, cur.saturating_sub(freed_bytes))?;
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;

        for h in deleted {
            let _ = fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(&h))));
        }
        Ok(())
    }
}
