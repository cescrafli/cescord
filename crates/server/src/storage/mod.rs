pub mod migrations;
pub mod repo;
pub mod schema;

use self::migrations::ensure_migrated_and_seeded;
use self::repo::{
    blobs::BlobsRepo, epochs::EpochsRepo, messages::MessagesRepo, topology::TopologyRepo,
    users::UsersRepo,
};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{ChannelKind, ServerSnapshot, UserId, UserProfile};
use redb::Database;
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
            let bytes = fs::read(&identity_path)
                .map_err(|e| format!("Gagal baca server_identity.key: {e}"))?;
            HybridServerIdentity::from_seed_bytes(&bytes)?
        } else {
            let id = HybridServerIdentity::generate()?;
            fs::write(&identity_path, *id.to_seed_bytes())
                .map_err(|e| format!("Gagal simpan server_identity.key: {e}"))?;
            id
        };

        let v4_path = data_dir.join("cescord_server_v4.redb");
        let v3_path = data_dir.join("cescord_server_v3.redb");
        let v2_path = data_dir.join("cescord_server_v2.redb");
        if !v4_path.exists() {
            if v3_path.exists() {
                fs::copy(&v3_path, &v4_path)
                    .map_err(|e| format!("Gagal menyalin database v3 untuk migrasi ke v4: {e}"))?;
            } else if v2_path.exists() {
                fs::copy(&v2_path, &v4_path)
                    .map_err(|e| format!("Gagal menyalin database v2 untuk migrasi ke v4: {e}"))?;
            }
        }

        let db = Database::create(&v4_path).map_err(|e| format!("Gagal buka redb v4: {e}"))?;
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

    pub fn build_snapshot_for_user(
        &self,
        for_user_id: UserId,
        live_users: Vec<UserProfile>,
    ) -> Result<ServerSnapshot, String> {
        let guilds = self.topology().list_guilds()?;
        let channels = self.topology().list_channels_for_user(for_user_id)?;
        let peer_bundles = self.users().list_all_bundles()?;
        let channel_ids: Vec<_> = channels.iter().map(|c| c.id).collect();
        let channel_epochs = self.epochs().load_epochs_for_channels(&channel_ids)?;

        let mut recent_messages = Vec::new();
        for ch in channels
            .iter()
            .filter(|c| matches!(c.kind, ChannelKind::WarungTeks | ChannelKind::DirectMessage))
        {
            let mut ch_msgs = self.messages().load_messages(ch.id, None, 50)?;
            recent_messages.append(&mut ch_msgs);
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
