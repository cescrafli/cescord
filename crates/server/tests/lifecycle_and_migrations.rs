use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::{
    decrypt_attachment_bytes, encrypt_attachment_bytes, seal_chat_payload,
};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{
    AttachmentMeta, ChannelInfo, ChannelKind, EncryptedChatMessage, GuildInfo, MessageBody,
    PlainChatContent, ReactionCount, SignedGroupEpoch,
};
use cescord_server::storage::ServerStorage;
use cescord_server::storage::repo::epochs::EpochCasOutcome;
use cescord_server::storage::schema::{
    CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE, GUILDS_TABLE, MESSAGES_TABLE,
    META_TABLE, SCHEMA_VERSION_CURRENT,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cescord_srv_test_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Serialize)]
struct LegacyV2MessageSer {
    id: u64,
    channel_id: u64,
    sender_id: u64,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    body: String,
    reply_to: Option<u64>,
    attachment: Option<AttachmentMeta>,
    reactions: Vec<ReactionCount>,
}

fn seed_legacy_db(path: &std::path::Path, version: Option<u32>, with_legacy_epochs: bool) {
    let db = Database::create(path).expect("create legacy db");
    let w = db.begin_write().unwrap();
    {
        let mut meta = w.open_table(META_TABLE).unwrap();
        if let Some(v) = version {
            meta.insert("schema_version", v.to_le_bytes().as_slice())
                .unwrap();
        }
        meta.insert("next_user_id", 2u64.to_le_bytes().as_slice())
            .unwrap();
        meta.insert("next_guild_id", 2u64.to_le_bytes().as_slice())
            .unwrap();
        meta.insert("next_channel_id", 5u64.to_le_bytes().as_slice())
            .unwrap();
        meta.insert("next_message_id", 10u64.to_le_bytes().as_slice())
            .unwrap();
    }
    {
        let mut guilds = w.open_table(GUILDS_TABLE).unwrap();
        let g = GuildInfo {
            id: 1,
            name: "Legacy Duck Guild".into(),
            motto: "Quack".into(),
            badge_text: "DK".into(),
        };
        guilds
            .insert(1, postcard::to_allocvec(&g).unwrap().as_slice())
            .unwrap();
    }
    {
        let mut channels = w.open_table(CHANNELS_TABLE).unwrap();
        let ch = ChannelInfo {
            id: 2,
            guild_id: 1,
            category: "TEXT".into(),
            name: "general".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Old room".into(),
            dm_participants: None,
        };
        channels
            .insert(2, postcard::to_allocvec(&ch).unwrap().as_slice())
            .unwrap();
    }
    {
        let mut msgs = w.open_table(MESSAGES_TABLE).unwrap();
        if version.is_none() || version == Some(2) {
            let sys = LegacyV2MessageSer {
                id: 1,
                channel_id: 2,
                sender_id: 0,
                sender_name: "System".into(),
                sender_color: [255, 200, 0],
                timestamp_unix_ms: 1000,
                edited_at_ms: None,
                pinned: false,
                body: "Selamat datang di v2".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![],
            };
            msgs.insert((2, 1), postcard::to_allocvec(&sys).unwrap().as_slice())
                .unwrap();

            let legacy_user_plain = LegacyV2MessageSer {
                id: 2,
                channel_id: 2,
                sender_id: 77,
                sender_name: "OldUser".into(),
                sender_color: [100, 100, 200],
                timestamp_unix_ms: 2000,
                edited_at_ms: None,
                pinned: false,
                body: "plaintext message that must be purged on v4".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![],
            };
            msgs.insert(
                (2, 2),
                postcard::to_allocvec(&legacy_user_plain)
                    .unwrap()
                    .as_slice(),
            )
            .unwrap();
        }
    }
    if with_legacy_epochs {
        let legacy_tbl: TableDefinition<(u64, u64), &[u8]> = CHANNEL_EPOCHS_TABLE;
        let mut ep = w.open_table(legacy_tbl).unwrap();
        ep.insert((2, 1), b"legacy_unlinked_v3_epoch".as_slice())
            .unwrap();
        let mut act = w.open_table(CHANNEL_ACTIVE_EPOCH_TABLE).unwrap();
        act.insert(2, 1u64).unwrap();
    }
    w.commit().unwrap();
}

#[test]
fn v2_and_v3_databases_migrate_to_v4_cleanly() {
    let dir_v2 = TempDir::new("mig_v2");
    let v2_path = dir_v2.0.join("cescord_server_v2.redb");
    seed_legacy_db(&v2_path, None, false);

    let (storage_v2, _) = ServerStorage::open(&dir_v2.0, "MigratedV2".into(), 60_000)
        .expect("v2 -> v4 migration must succeed");
    assert!(dir_v2.0.join("cescord_server_v4.redb").exists());

    let msgs = storage_v2.messages().load_messages(2, None, 50).unwrap();
    assert_eq!(
        msgs.len(),
        1,
        "legacy plaintext user message should be removed"
    );
    assert_eq!(msgs[0].id, 1);
    assert!(matches!(
        &msgs[0].payload,
        MessageBody::SystemNotice(txt) if txt == "Selamat datang di v2"
    ));

    let dir_v3 = TempDir::new("mig_v3");
    let v3_path = dir_v3.0.join("cescord_server_v3.redb");
    seed_legacy_db(&v3_path, Some(3), true);

    let (storage_v3, _) = ServerStorage::open(&dir_v3.0, "MigratedV3".into(), 60_000)
        .expect("v3 -> v4 migration must succeed");
    assert!(dir_v3.0.join("cescord_server_v4.redb").exists());
    let epochs = storage_v3.epochs().load_channel_epochs(2, 0).unwrap();
    assert!(
        epochs.is_empty(),
        "v3 unchained epochs must reset cleanly for v4 hash-chain"
    );

    drop(storage_v2);
    drop(storage_v3);
    let check_db = Database::open(dir_v3.0.join("cescord_server_v4.redb")).unwrap();
    let r = check_db.begin_read().unwrap();
    let meta = r.open_table(META_TABLE).unwrap();
    let ver_bytes = meta.get("schema_version").unwrap().unwrap();
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&ver_bytes.value()[..4]);
    assert_eq!(u32::from_le_bytes(arr), SCHEMA_VERSION_CURRENT);
}

#[test]
fn orphan_blob_gc_and_message_delete_cleanup_on_disk() {
    let dir = TempDir::new("blob_gc");
    let (storage, _) = ServerStorage::open(&dir.0, "BlobGC".into(), 3_600_000).unwrap();
    let alice = HybridUserIdentity::generate().unwrap();
    let t_hash = [7u8; 32];
    let proof = sign_auth_proof(&alice, &t_hash, "register:alice");
    let (alice_prof, _, _) = storage
        .users()
        .register_user(
            "alice",
            "Alice",
            "PasswordKuat!1",
            [250, 200, 30],
            &alice.public_keys(),
            &t_hash,
            &proof,
        )
        .unwrap();

    // Setup Epoch 1 in channel 2 so Alice can send a valid E2EE message referencing blob A.
    let (epoch_key, proposal) = create_epoch_proposal(
        &alice,
        alice_prof.id,
        2,
        0,
        [0u8; 32],
        1,
        &[(alice_prof.id, alice.public_keys())],
    )
    .unwrap();
    match storage.epochs().propose_epoch_cas(proposal).unwrap() {
        EpochCasOutcome::Confirmed(_) => {}
        other => panic!("unexpected epoch outcome: {other:?}"),
    }

    // Store Blob A (referenced) and Blob B (orphan).
    let (ct_a, fk_a, fn_a) =
        encrypt_attachment_bytes(b"referenced payload", 2, alice_prof.id).unwrap();
    let hash_a = *blake3::hash(&ct_a).as_bytes();
    storage
        .blobs()
        .store_blob(
            2,
            alice_prof.id,
            "ref.bin",
            "application/octet-stream",
            hash_a,
            &ct_a,
        )
        .unwrap();

    // Channel/sender binding verification succeeds for matching channel & sender and rejects mismatch.
    assert_eq!(
        decrypt_attachment_bytes(&ct_a, &fk_a, &fn_a, 2, alice_prof.id).unwrap(),
        b"referenced payload"
    );
    assert!(decrypt_attachment_bytes(&ct_a, &fk_a, &fn_a, 99, alice_prof.id).is_err());

    let (ct_b, _, _) = encrypt_attachment_bytes(b"orphan payload", 2, alice_prof.id).unwrap();
    let hash_b = *blake3::hash(&ct_b).as_bytes();
    storage
        .blobs()
        .store_blob(
            2,
            alice_prof.id,
            "orphan.bin",
            "application/octet-stream",
            hash_b,
            &ct_b,
        )
        .unwrap();

    let plain = PlainChatContent {
        body: "msg with attachment".into(),
        reply_to: None,
        attachment: None,
    };
    let env = seal_chat_payload(&epoch_key, alice_prof.id, 1, &plain).unwrap();

    let (_, msg) = storage
        .messages()
        .add_encrypted_message(2, &alice_prof, env, vec![hash_a])
        .unwrap();

    // Run orphan GC with 0ms max age -> Blob B removed, Blob A preserved!
    let removed = storage.blobs().gc_orphan_blobs(0).unwrap();
    assert_eq!(removed, 1);
    assert!(storage.blobs().load_blob(&hash_a).is_ok());
    assert!(storage.blobs().load_blob(&hash_b).is_err());

    // Verify disk file for Blob A exists, then delete message and unreferenced blob.
    let hex_a: String = hash_a.iter().map(|b| format!("{b:02x}")).collect();
    let disk_a = dir.0.join("attachments").join(format!("{hex_a}.bin"));
    assert!(disk_a.exists());

    let (_, freed_hashes) = storage
        .messages()
        .delete_message(2, msg.id, &alice_prof)
        .unwrap();
    assert_eq!(freed_hashes, vec![hash_a]);
    storage
        .blobs()
        .delete_if_unreferenced(&freed_hashes)
        .unwrap();
    assert!(
        !disk_a.exists(),
        "deleted message blob file must be unlinked from disk"
    );
    assert!(storage.blobs().load_blob(&hash_a).is_err());

    let _check_types: Option<(EncryptedChatMessage, SignedGroupEpoch)> = None;
    let _ = group_proposal_hash;
}
