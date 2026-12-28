use crate::storage::StorageError;
use crate::storage::schema::{
    ATTACHMENTS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE, CHANNEL_BLOBS_TABLE, CHANNELS_TABLE,
    META_TABLE, ORPHAN_BLOBS_BY_USER_TABLE, StoredBlobRecord, encode_row, hex_blake3, now_unix_ms,
    parse_hex_blake3, read_total_blob_bytes, write_total_blob_bytes,
};
use cescord_proto::{AttachmentMeta, ChannelId, ChannelInfo, MAX_ATTACHMENT_BYTES, UserId};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

static TMP_BLOB_SEQ: AtomicU64 = AtomicU64::new(1);

fn verify_existing_blob_blake3(path: &Path, expected: &[u8; 32]) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    hasher.finalize().as_bytes() == expected
}

pub struct BlobsRepo<'a> {
    pub(crate) db: &'a Database,
    pub(crate) attachments_dir: &'a PathBuf,
    pub(crate) max_orphan_blob_bytes_per_user: u64,
    pub(crate) max_total_blob_disk_bytes: u64,
    pub(crate) blob_fs_locks: &'a [Mutex<()>; 16],
}

impl<'a> BlobsRepo<'a> {
    fn lock_hash(&self, hash: &[u8; 32]) -> std::sync::MutexGuard<'a, ()> {
        self.blob_fs_locks[hash[0] as usize & 0x0F]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn is_committed_in_db(&self, hash: &[u8; 32]) -> Result<bool, StorageError> {
        let rtx = self.db.begin_read()?;
        let tbl = rtx.open_table(ATTACHMENTS_TABLE)?;
        Ok(tbl.get(hash)?.is_some())
    }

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
    ) -> Result<AttachmentMeta, StorageError> {
        if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES + 64 {
            return Err(StorageError::Validation(
                "Attachment size must be between 1 B and 8 MiB.".into(),
            ));
        }
        let actual = *blake3::hash(bytes).as_bytes();
        if actual != expected_blake3 {
            return Err(StorageError::Validation(
                "Attachment BLAKE3 digest verification failed.".into(),
            ));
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

        let _fs_guard = self.lock_hash(&actual);

        // Pre-check quotas before writing bytes to disk.
        {
            let rtx = self.db.begin_read()?;
            let att_tbl = rtx.open_table(ATTACHMENTS_TABLE)?;
            if att_tbl.get(&actual)?.is_none() {
                let orphans = rtx.open_table(ORPHAN_BLOBS_BY_USER_TABLE)?;
                let user_orphan_bytes: u64 = orphans
                    .range((uploader_id, &[0u8; 32])..=(uploader_id, &[0xFFu8; 32]))?
                    .filter_map(|e| e.ok().map(|(_, v)| v.value()))
                    .sum();
                if user_orphan_bytes.saturating_add(size_bytes)
                    > self.max_orphan_blob_bytes_per_user
                {
                    return Err(StorageError::QuotaExceeded(
                        "Per-user unattached upload quota exceeded.".into(),
                    ));
                }
                let meta_tbl = rtx.open_table(META_TABLE)?;
                let total_bytes = read_total_blob_bytes(&meta_tbl);
                if total_bytes.saturating_add(size_bytes) > self.max_total_blob_disk_bytes {
                    return Err(StorageError::QuotaExceeded(
                        "Server attachment disk quota exceeded.".into(),
                    ));
                }
            }
        }

        let hex = hex_blake3(&actual);
        let disk_path = self.attachments_dir.join(format!("{hex}.bin"));
        let needs_write = match fs::metadata(&disk_path) {
            Ok(md) if md.len() == size_bytes => !verify_existing_blob_blake3(&disk_path, &actual),
            _ => true,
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
                return Err(StorageError::Io(e));
            }
        }

        let now = now_unix_ms();
        let rec = StoredBlobRecord {
            meta: meta.clone(),
            channel_id,
            uploader_id,
            created_unix_ms: now,
        };
        let encoded = encode_row(&rec)?;
        let write_txn = self.db.begin_write()?;
        let commit_res = (|| -> Result<(), StorageError> {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            if channels.get(channel_id)?.is_none() {
                return Err(StorageError::ChannelNotFound("Channel not found.".into()));
            }
            drop(channels);
            let mut total_delta: Option<u64> = None;
            {
                let mut tbl = write_txn.open_table(ATTACHMENTS_TABLE)?;
                if tbl.get(&actual)?.is_none() {
                    let mut orphans = write_txn.open_table(ORPHAN_BLOBS_BY_USER_TABLE)?;
                    let user_orphan_bytes: u64 = orphans
                        .range((uploader_id, &[0u8; 32])..=(uploader_id, &[0xFFu8; 32]))?
                        .filter_map(|e| e.ok().map(|(_, v)| v.value()))
                        .sum();
                    if user_orphan_bytes.saturating_add(size_bytes)
                        > self.max_orphan_blob_bytes_per_user
                    {
                        return Err(StorageError::QuotaExceeded(
                            "Per-user unattached upload quota exceeded.".into(),
                        ));
                    }
                    let meta_tbl = write_txn.open_table(META_TABLE)?;
                    let total_bytes = read_total_blob_bytes(&meta_tbl);
                    if total_bytes.saturating_add(size_bytes) > self.max_total_blob_disk_bytes {
                        return Err(StorageError::QuotaExceeded(
                            "Server attachment disk quota exceeded.".into(),
                        ));
                    }
                    total_delta = Some(total_bytes.saturating_add(size_bytes));
                    tbl.insert(&actual, encoded.as_slice())?;
                    orphans.insert((uploader_id, &actual), size_bytes)?;
                }
                let mut bch = write_txn.open_table(BLOB_CHANNELS_TABLE)?;
                bch.insert((&actual, channel_id), now)?;
                let mut cblobs = write_txn.open_table(CHANNEL_BLOBS_TABLE)?;
                cblobs.insert((channel_id, &actual), ())?;
            }
            if let Some(new_total) = total_delta {
                write_total_blob_bytes(&write_txn, new_total)?;
            }
            write_txn.commit()?;
            Ok(())
        })();
        if let Err(e) = commit_res {
            if matches!(self.is_committed_in_db(&actual), Ok(false)) {
                let _ = fs::remove_file(&disk_path);
            }
            return Err(e);
        }
        Ok(meta)
    }

    pub fn load_blob(&self, hash: &[u8; 32]) -> Result<(StoredBlobRecord, Vec<u8>), StorageError> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(ATTACHMENTS_TABLE)?;
        let raw = tbl
            .get(hash)?
            .ok_or_else(|| StorageError::Validation("Attachment not found.".into()))?;
        let rec: StoredBlobRecord = postcard::from_bytes(raw.value())?;
        drop(read_txn);

        let bytes = self.read_and_verify_disk_blob(hash)?;
        Ok((rec, bytes))
    }

    fn check_blob_acl_for_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<StoredBlobRecord, StorageError> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(ATTACHMENTS_TABLE)?;
        let raw = tbl
            .get(hash)?
            .ok_or_else(|| StorageError::Validation("Attachment not found.".into()))?;
        let rec: StoredBlobRecord = postcard::from_bytes(raw.value())?;

        let bch = read_txn.open_table(BLOB_CHANNELS_TABLE)?;
        let channels = read_txn.open_table(CHANNELS_TABLE)?;

        let mut candidate_cids = Vec::new();
        for entry in bch.range((hash, 0)..=(hash, u64::MAX))? {
            let (k, _) = entry?;
            candidate_cids.push(k.value().1);
        }
        if candidate_cids.is_empty() {
            candidate_cids.push(rec.channel_id);
        }

        let mut permitted = false;
        for cid in candidate_cids {
            if let Some(ch_raw) = channels.get(cid)?
                && let Ok(ch) = postcard::from_bytes::<ChannelInfo>(ch_raw.value())
                && ch.allows_user(user_id)
            {
                permitted = true;
                break;
            }
        }
        if !permitted {
            return Err(StorageError::Unauthorized(
                "Not authorized to download attachments from this channel.".into(),
            ));
        }
        Ok(rec)
    }

    pub fn open_blob_for_streaming_user(
        &self,
        hash: &[u8; 32],
        user_id: UserId,
    ) -> Result<(AttachmentMeta, fs::File), StorageError> {
        let rec = self.check_blob_acl_for_user(hash, user_id)?;
        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(hash)));
        let f = fs::File::open(&disk_path)?;
        let md = f.metadata()?;
        if md.len() != rec.meta.size_bytes {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Attachment file size on disk does not match metadata.",
            )));
        }
        Ok((rec.meta, f))
    }

    fn read_and_verify_disk_blob(&self, hash: &[u8; 32]) -> Result<Vec<u8>, StorageError> {
        let disk_path = self
            .attachments_dir
            .join(format!("{}.bin", hex_blake3(hash)));
        let bytes = fs::read(&disk_path)?;
        if *blake3::hash(&bytes).as_bytes() != *hash {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Attachment blob integrity check failed on disk.",
            )));
        }
        Ok(bytes)
    }

    /// Removes unreferenced blobs older than `max_age_ms`, maintains disk usage counters and indexes,
    /// and sweeps untracked `.bin`/`.tmp` files on disk.
    pub fn gc_orphan_blobs(&self, max_age_ms: u64) -> Result<usize, StorageError> {
        let now = now_unix_ms();
        let write_txn = self.db.begin_write()?;
        let mut removed = Vec::new();
        let mut active_hexes: HashSet<String> = HashSet::new();

        {
            let brefs = write_txn.open_table(BLOB_REFS_TABLE)?;
            let mut att_tbl = write_txn.open_table(ATTACHMENTS_TABLE)?;
            let mut bch_tbl = write_txn.open_table(BLOB_CHANNELS_TABLE)?;
            let mut cblobs_tbl = write_txn.open_table(CHANNEL_BLOBS_TABLE)?;
            let mut orphans_tbl = write_txn.open_table(ORPHAN_BLOBS_BY_USER_TABLE)?;

            let all_entries: Vec<([u8; 32], u64, u64, u64)> = att_tbl
                .iter()?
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
                    .range((&h, 0, 0)..=(&h, u64::MAX, u64::MAX))?
                    .next()
                    .is_some();
                if !is_ref && now.saturating_sub(created_ms) >= max_age_ms {
                    att_tbl.remove(&h)?;
                    orphans_tbl.remove((uploader_id, &h))?;
                    let ch_keys: Vec<u64> = bch_tbl
                        .range((&h, 0)..=(&h, u64::MAX))?
                        .filter_map(|e| e.ok().map(|(k, _)| k.value().1))
                        .collect();
                    for cid in ch_keys {
                        bch_tbl.remove((&h, cid))?;
                        cblobs_tbl.remove((cid, &h))?;
                    }
                    freed_bytes = freed_bytes.saturating_add(size_bytes);
                    removed.push(h);
                } else {
                    active_hexes.insert(format!("{}.bin", hex_blake3(&h)));
                }
            }
            if freed_bytes > 0 {
                let cur = {
                    let m = write_txn.open_table(META_TABLE)?;
                    read_total_blob_bytes(&m)
                };
                write_total_blob_bytes(&write_txn, cur.saturating_sub(freed_bytes))?;
            }
        }
        write_txn.commit()?;

        let mut unlinked_count = removed.len();
        for h in &removed {
            let _fs_guard = self.lock_hash(h);
            if matches!(self.is_committed_in_db(h), Ok(false)) {
                let _ =
                    fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(h))));
            }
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
                if !is_stale {
                    continue;
                }
                if let Some(stem) = fname.strip_suffix(".bin")
                    && let Some(hash) = parse_hex_blake3(stem)
                {
                    let _fs_guard = self.lock_hash(&hash);
                    if matches!(self.is_committed_in_db(&hash), Ok(false))
                        && fs::remove_file(entry.path()).is_ok()
                    {
                        unlinked_count += 1;
                    }
                } else {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        Ok(unlinked_count)
    }

    pub fn delete_if_unreferenced(&self, candidates: &[[u8; 32]]) -> Result<(), StorageError> {
        if candidates.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write()?;
        let mut deleted = Vec::new();
        {
            let brefs = write_txn.open_table(BLOB_REFS_TABLE)?;
            let mut att_tbl = write_txn.open_table(ATTACHMENTS_TABLE)?;
            let mut bch_tbl = write_txn.open_table(BLOB_CHANNELS_TABLE)?;
            let mut cblobs_tbl = write_txn.open_table(CHANNEL_BLOBS_TABLE)?;
            let mut orphans_tbl = write_txn.open_table(ORPHAN_BLOBS_BY_USER_TABLE)?;

            let mut freed_bytes = 0u64;
            for h in candidates {
                let still_referenced = brefs
                    .range((h, 0, 0)..=(h, u64::MAX, u64::MAX))?
                    .next()
                    .is_some();
                if !still_referenced {
                    if let Some(raw) = att_tbl.remove(h)?
                        && let Ok(rec) = postcard::from_bytes::<StoredBlobRecord>(raw.value())
                    {
                        orphans_tbl.remove((rec.uploader_id, h))?;
                        freed_bytes = freed_bytes.saturating_add(rec.meta.size_bytes);
                    }
                    let ch_keys: Vec<u64> = bch_tbl
                        .range((h, 0)..=(h, u64::MAX))?
                        .filter_map(|e| e.ok().map(|(k, _)| k.value().1))
                        .collect();
                    for cid in ch_keys {
                        bch_tbl.remove((h, cid))?;
                        cblobs_tbl.remove((cid, h))?;
                    }
                    deleted.push(*h);
                }
            }
            if freed_bytes > 0 {
                let cur = {
                    let m = write_txn.open_table(META_TABLE)?;
                    read_total_blob_bytes(&m)
                };
                write_total_blob_bytes(&write_txn, cur.saturating_sub(freed_bytes))?;
            }
        }
        write_txn.commit()?;

        for h in deleted {
            let _fs_guard = self.lock_hash(&h);
            if matches!(self.is_committed_in_db(&h), Ok(false)) {
                let _ =
                    fs::remove_file(self.attachments_dir.join(format!("{}.bin", hex_blake3(&h))));
            }
        }
        Ok(())
    }
}
