pub mod migrations;
pub mod repo;
pub mod schema;

use self::migrations::ensure_migrated_and_seeded;
use self::repo::{
    blobs::BlobsRepo, epochs::EpochsRepo, messages::MessagesRepo, topology::TopologyRepo,
    users::UsersRepo,
};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{ChannelKind, MessageBody, ServerSnapshot, UserId, UserProfile};
use redb::Database;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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
        let identity = if identity_path.exists() {
            tighten_secret_file_permissions(&identity_path);
            let bytes = fs::read(&identity_path)
                .map_err(|e| format!("Gagal baca server_identity.key: {e}"))?;
            HybridServerIdentity::from_seed_bytes(&bytes)?
        } else {
            let id = HybridServerIdentity::generate()?;
            write_secret_file_atomic(&identity_path, &*id.to_seed_bytes())
                .map_err(|e| format!("Gagal simpan server_identity.key: {e}"))?;
            id
        };

        let v5_path = data_dir.join("cescord_server_v5.redb");
        if !v5_path.exists() {
            let legacy_source = [
                data_dir.join("cescord_server_v4.redb"),
                data_dir.join("cescord_server_v3.redb"),
                data_dir.join("cescord_server_v2.redb"),
            ]
            .into_iter()
            .find(|p| p.exists());

            if let Some(src) = legacy_source {
                let staging_path = data_dir.join("cescord_server_v5.redb.migrating");
                let _ = fs::remove_file(&staging_path);
                fs::copy(&src, &staging_path).map_err(|e| {
                    format!("Gagal menyalin database lama untuk migrasi ke v5: {e}")
                })?;
                let mig_res = (|| -> Result<(), String> {
                    let staging_db = Database::create(&staging_path)
                        .map_err(|e| format!("Gagal buka staging redb v5: {e}"))?;
                    ensure_migrated_and_seeded(&staging_db, &server_name)?;
                    drop(staging_db);
                    fs::rename(&staging_path, &v5_path)
                        .map_err(|e| format!("Gagal finalisasi rename redb v5: {e}"))?;
                    Ok(())
                })();
                if let Err(err) = mig_res {
                    let _ = fs::remove_file(&staging_path);
                    return Err(err);
                }
            }
        }

        let db = Database::create(&v5_path).map_err(|e| format!("Gagal buka redb v5: {e}"))?;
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

    /// Builds a bounded `ServerSnapshot` containing only the latest active epoch plus
    /// up to 7 recent message-referenced epochs per channel, preventing >9 MiB login bricking.
    pub fn build_snapshot_for_user(
        &self,
        for_user_id: UserId,
        live_users: Vec<UserProfile>,
    ) -> Result<ServerSnapshot, String> {
        let guilds = self.topology().list_guilds()?;
        let channels = self.topology().list_channels_for_user(for_user_id)?;
        let peer_bundles = self.users().list_all_bundles()?;

        let mut channel_epochs = Vec::new();
        let mut recent_messages = Vec::new();
        for ch in &channels {
            let mut needed_epochs: BTreeSet<u64> = BTreeSet::new();
            if let Some(latest) = self.epochs().latest_channel_epoch(ch.id)? {
                needed_epochs.insert(latest.proposal.new_epoch);
            }
            if matches!(
                ch.kind,
                ChannelKind::WarungTeks | ChannelKind::DirectMessage
            ) {
                let mut ch_msgs = self.messages().load_messages(ch.id, None, 50)?;
                for m in &ch_msgs {
                    if let MessageBody::E2ee(env) = &m.payload {
                        needed_epochs.insert(env.epoch);
                    }
                }
                recent_messages.append(&mut ch_msgs);
            }
            // Keep at most the 8 newest referenced epochs per channel in the initial snapshot;
            // clients fetch older historical epochs on demand via `RequestChannelEpochs`.
            let bounded_ids: BTreeSet<u64> = needed_epochs.into_iter().rev().take(8).collect();
            let mut eps = self.epochs().load_specific_epochs(ch.id, &bounded_ids)?;
            channel_epochs.append(&mut eps);
        }

        Ok(ServerSnapshot {
            server_name: self.server_name.clone(),
            guilds,
            channels,
            users: live_users,
            peer_bundles,
            channel_epochs,
            recent_messages,
        })
    }
}

fn write_secret_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("key.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    tighten_secret_file_permissions(path);
    Ok(())
}

fn tighten_secret_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
