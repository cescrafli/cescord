use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::{
    ChatOpContext, decrypt_attachment_bytes, encrypt_attachment_bytes, seal_chat_payload,
};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_proto::{
    AttachmentMeta, ChannelInfo, ChannelKind, EncryptedChatMessage, GuildInfo,
    MAX_SERVER_FRAME_LEN, MessageBody, PlainChatContent, PublicIdentityKeys, ReactionCount,
    SignedGroupEpoch,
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
            kind: ChannelKind::Text,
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
                body: "Welcome v2".into(),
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
                body: "plaintext message that must be purged on v9".into(),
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

#[derive(Serialize)]
struct LegacyV5ChatPayloadSer {
    epoch: u64,
    sender_instance_id: u64,
    sender_seq: u64,
    ciphertext: Vec<u8>,
}

#[derive(Serialize)]
enum LegacyV5MessageBodySer {
    SystemNotice(String),
    E2ee(LegacyV5ChatPayloadSer),
}

#[derive(Serialize)]
struct LegacyV5MessageSer {
    id: u64,
    channel_id: u64,
    sender_id: u64,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    payload: LegacyV5MessageBodySer,
    reactions: Vec<ReactionCount>,
}

#[derive(Serialize)]
struct LegacyV7UserBundleSer {
    user_id: u64,
    key_version: u64,
    keys: PublicIdentityKeys,
}

#[test]
fn v2_v3_v5_and_v7_databases_plus_plaintext_key_migrate_to_v9_atomically() {
    let dir_v2 = TempDir::new("mig_v2");
    let v2_path = dir_v2.0.join("cescord_server_v2.redb");
    seed_legacy_db(&v2_path, None, false);

    let (storage_v2, _) = ServerStorage::open(&dir_v2.0, "MigratedV2".into(), 60_000)
        .expect("v2 -> v9 migration must succeed");
    assert!(dir_v2.0.join("cescord_server_v9.redb").exists());
    assert!(!dir_v2.0.join("cescord_server_v9.redb.migrating").exists());

    let msgs = storage_v2.messages().load_messages(2, None, 50).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].id, 1);
    assert!(matches!(
        &msgs[0].payload,
        MessageBody::SystemNotice(txt) if txt == "Welcome v2"
    ));

    let dir_v3 = TempDir::new("mig_v3");
    let v3_path = dir_v3.0.join("cescord_server_v3.redb");
    seed_legacy_db(&v3_path, Some(3), true);

    let (storage_v3, _) = ServerStorage::open(&dir_v3.0, "MigratedV3".into(), 60_000)
        .expect("v3 -> v9 migration must succeed");
    assert!(dir_v3.0.join("cescord_server_v9.redb").exists());
    assert!(
        storage_v3
            .epochs()
            .load_channel_epochs(2, 0)
            .unwrap()
            .is_empty()
    );

    let dir_v5 = TempDir::new("mig_v5");
    let legacy_id = cescord_crypto::identity::HybridServerIdentity::generate().unwrap();
    let expected_fp = legacy_id.fingerprint();
    fs::write(
        dir_v5.0.join("server_identity.key"),
        *legacy_id.to_seed_bytes(),
    )
    .unwrap();
    let v5_path = dir_v5.0.join("cescord_server_v5.redb");
    seed_legacy_db(&v5_path, Some(5), false);
    {
        let db5 = Database::open(&v5_path).unwrap();
        let w = db5.begin_write().unwrap();
        let mut msgs_tbl = w.open_table(MESSAGES_TABLE).unwrap();
        let notice = LegacyV5MessageSer {
            id: 1,
            channel_id: 2,
            sender_id: 0,
            sender_name: "System".into(),
            sender_color: [255, 200, 0],
            timestamp_unix_ms: 1000,
            edited_at_ms: None,
            pinned: false,
            payload: LegacyV5MessageBodySer::SystemNotice("Keep v5 notice".into()),
            reactions: vec![],
        };
        let unsigned_v5 = LegacyV5MessageSer {
            id: 2,
            channel_id: 2,
            sender_id: 1,
            sender_name: "Alice".into(),
            sender_color: [200, 100, 100],
            timestamp_unix_ms: 1001,
            edited_at_ms: None,
            pinned: false,
            payload: LegacyV5MessageBodySer::E2ee(LegacyV5ChatPayloadSer {
                epoch: 1,
                sender_instance_id: 7,
                sender_seq: 1,
                ciphertext: vec![1, 2, 3, 4],
            }),
            reactions: vec![],
        };
        msgs_tbl
            .insert((2, 1), postcard::to_allocvec(&notice).unwrap().as_slice())
            .unwrap();
        msgs_tbl
            .insert(
                (2, 2),
                postcard::to_allocvec(&unsigned_v5).unwrap().as_slice(),
            )
            .unwrap();
        drop(msgs_tbl);
        w.commit().unwrap();
    }

    let (storage_v9, upgraded_id) =
        ServerStorage::open(&dir_v5.0, "MigratedV5".into(), 60_000).expect("v5 -> v9 migration");
    assert_eq!(upgraded_id.fingerprint(), expected_fp);
    let key_bytes = fs::read(dir_v5.0.join("server_identity.key")).unwrap();
    #[cfg(windows)]
    assert!(
        key_bytes.starts_with(b"CCSRVDP9U"),
        "legacy 64B server_identity.key must upgrade atomically to CurrentUser DPAPI CCSRVDP9U"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(key_bytes.starts_with(b"CCSRVUX9!") || key_bytes.starts_with(b"CCSRVPW9!"));
        let mode = fs::metadata(dir_v5.0.join("server_identity.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "Unix server_identity.key must have 0600 mode");
    }
    assert!(!storage_v9.users().get_invite_code().unwrap().is_empty());
    let v9_msgs = storage_v9.messages().load_messages(2, None, 50).unwrap();
    assert_eq!(v9_msgs.len(), 1);
    assert!(matches!(
        &v9_msgs[0].payload,
        MessageBody::SystemNotice(txt) if txt == "Keep v5 notice"
    ));

    drop(storage_v2);
    drop(storage_v3);
    drop(storage_v9);
    let check_db = Database::open(dir_v5.0.join("cescord_server_v9.redb")).unwrap();
    let r = check_db.begin_read().unwrap();
    let meta = r.open_table(META_TABLE).unwrap();
    let ver_bytes = meta.get("schema_version").unwrap().unwrap();
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&ver_bytes.value()[..4]);
    assert_eq!(u32::from_le_bytes(arr), SCHEMA_VERSION_CURRENT);
    drop(r);
    drop(check_db);

    // Explicit v7 -> v9 upgrade converts legacy v7 UserPublicBundle (with signed_prekey: None)
    // and clears incompatible pre-v9 epoch rows cleanly.
    let dir_v7 = TempDir::new("mig_v7");
    let v7_path = dir_v7.0.join("cescord_server_v7.redb");
    seed_legacy_db(&v7_path, Some(7), true);
    let signer = HybridUserIdentity::generate().unwrap();
    {
        let db7 = Database::open(&v7_path).unwrap();
        let w = db7.begin_write().unwrap();
        {
            let mut ub_tbl = w
                .open_table(cescord_server::storage::schema::USER_BUNDLES_TABLE)
                .unwrap();
            let old_b = LegacyV7UserBundleSer {
                user_id: 1,
                key_version: 1,
                keys: signer.public_keys(),
            };
            ub_tbl
                .insert(1, postcard::to_allocvec(&old_b).unwrap().as_slice())
                .unwrap();
        }
        {
            let mut mt = w.open_table(MESSAGES_TABLE).unwrap();
            let notice7 = EncryptedChatMessage {
                id: 1,
                channel_id: 2,
                sender_id: 0,
                sender_name: "System".into(),
                sender_color: [255, 200, 0],
                timestamp_unix_ms: 1000,
                edited_at_ms: None,
                pinned: false,
                payload: MessageBody::SystemNotice("Keep v7 notice".into()),
                reactions: vec![],
            };
            mt.insert((2, 1), postcard::to_allocvec(&notice7).unwrap().as_slice())
                .unwrap();
        }
        w.commit().unwrap();
    }
    let (storage_from_v7, _) =
        ServerStorage::open(&dir_v7.0, "MigratedV7".into(), 60_000).expect("v7 -> v9 migration");
    assert!(dir_v7.0.join("cescord_server_v9.redb").exists());
    assert!(
        storage_from_v7
            .epochs()
            .load_channel_epochs(2, 1)
            .unwrap()
            .is_empty(),
        "pre-v9 epochs must reset cleanly on v9 migration"
    );
    assert!(
        storage_from_v7
            .users()
            .get_bundle(1)
            .unwrap()
            .unwrap()
            .signed_prekey
            .is_none()
    );
    let v7_migrated_msgs = storage_from_v7
        .messages()
        .load_messages(2, None, 50)
        .unwrap();
    assert_eq!(v7_migrated_msgs.len(), 1);
    assert!(matches!(
        &v7_migrated_msgs[0].payload,
        MessageBody::SystemNotice(txt) if txt == "Keep v7 notice"
    ));
}

#[test]
fn orphan_blob_gc_quotas_cascade_channel_delete_and_audit_rotation() {
    use cescord_server::audit::{SecurityAuditLog, SecurityEventKind};

    let dir = TempDir::new("blob_gc");
    let (storage, _) = ServerStorage::open_with_options(
        &dir.0,
        "BlobGC".into(),
        300_000,
        None,
        1024, // 1 KiB per-user orphan quota for quota test
        2048, // 2 KiB total disk quota
    )
    .unwrap();
    let alice = HybridUserIdentity::generate().unwrap();
    let (_, alice_spk) = generate_signed_prekey(&alice, 1, 1_700_000_000_000).unwrap();
    let t_hash = [7u8; 32];
    let proof = sign_auth_proof(&alice, &t_hash, "register:alice");
    let (alice_prof, _, _) = storage
        .users()
        .register_user(
            "alice",
            "Alice",
            "StrongPassword!1",
            "",
            false,
            [250, 200, 30],
            &alice.public_keys(),
            &alice_spk,
            &t_hash,
            &proof,
        )
        .unwrap();

    // Rotate 20 epochs in channel 2 to verify byte-bounded pagination & slim snapshot.
    let mut prev_hash = [0u8; 32];
    let mut latest_key = None;
    for ep in 1..=20u64 {
        let (ek, prop) = create_epoch_proposal(
            &alice,
            alice_prof.id,
            2,
            ep - 1,
            prev_hash,
            ep,
            &[(alice_prof.id, alice.public_keys(), alice_spk.clone())],
        )
        .unwrap();
        match storage.epochs().propose_epoch_cas(prop).unwrap() {
            EpochCasOutcome::Confirmed(signed) => {
                prev_hash = group_proposal_hash(&signed.proposal);
                latest_key = Some(ek);
            }
            other => panic!("unexpected epoch outcome: {other:?}"),
        }
    }
    let epoch_key = latest_key.unwrap();

    // Per-user orphan blob quota must reject > 1 KiB unattached blob.
    let big_orphan = vec![0x99u8; 1200];
    let big_h = *blake3::hash(&big_orphan).as_bytes();
    assert!(
        storage
            .blobs()
            .store_blob(
                2,
                alice_prof.id,
                "too_big.bin",
                "application/octet-stream",
                big_h,
                &big_orphan,
            )
            .is_err(),
        "orphan blob exceeding per-user quota must be rejected"
    );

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
        reply_preview: None,
        attachment: None,
    };
    let env = seal_chat_payload(
        &epoch_key,
        &alice,
        alice_prof.id,
        0,
        1_700_000_000_001,
        ChatOpContext::New,
        &plain,
    )
    .unwrap();

    let (_, msg) = storage
        .messages()
        .add_encrypted_message(2, &alice_prof, env, vec![hash_a])
        .unwrap();

    let snap = storage
        .build_snapshot_for_user(alice_prof.id, vec![alice_prof.clone()])
        .unwrap();
    assert!(snap.active_channel_epochs.contains(&(2, 20)));
    assert!(postcard::to_allocvec(&snap).unwrap().len() < MAX_SERVER_FRAME_LEN);

    let bounded_eps = storage
        .epochs()
        .load_channel_epochs_byte_bounded(2, 1, 256, 64)
        .unwrap();
    assert!(!bounded_eps.is_empty() && bounded_eps.len() < 20);

    let (ct_overwrite, _, _) =
        encrypt_attachment_bytes(b"overwrite check", 2, alice_prof.id).unwrap();
    let hash_ov = *blake3::hash(&ct_overwrite).as_bytes();
    let hex_ov: String = hash_ov.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(
        dir.0.join("attachments").join(format!("{hex_ov}.bin")),
        b"truncated",
    )
    .unwrap();
    storage
        .blobs()
        .store_blob(
            2,
            alice_prof.id,
            "overwrite.bin",
            "application/octet-stream",
            hash_ov,
            &ct_overwrite,
        )
        .unwrap();
    assert_eq!(storage.blobs().load_blob(&hash_ov).unwrap().1, ct_overwrite);

    let removed = storage.blobs().gc_orphan_blobs(0).unwrap();
    assert_eq!(removed, 2);
    assert!(storage.blobs().load_blob(&hash_a).is_ok());
    assert!(storage.blobs().load_blob(&hash_b).is_err());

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
    assert!(!disk_a.exists());
    assert!(storage.blobs().load_blob(&hash_a).is_err());

    let _ = storage.topology().delete_channel(2).unwrap();
    assert!(
        storage
            .epochs()
            .load_channel_epochs(2, 0)
            .unwrap()
            .is_empty()
    );

    // Audit log rotation test (small threshold 256 bytes)
    let audit_path = dir.0.join("security_audit.jsonl");
    let audit = SecurityAuditLog::with_jsonl_file_max_bytes(audit_path.clone(), 256);
    for idx in 0..10 {
        audit.record(
            SecurityEventKind::AuthFailed,
            format!("rotation test event #{idx} with padding payload"),
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(120));
    let rotated_path = PathBuf::from(format!("{}.1", audit_path.display()));
    assert!(
        rotated_path.exists(),
        "security_audit.jsonl must rotate to .1 once size limit is exceeded"
    );

    let _check_types: Option<(EncryptedChatMessage, SignedGroupEpoch)> = None;
}

#[test]
fn v9_1_3_snapshot_prioritization_reaction_cap_and_error_sanitization() {
    use cescord_proto::{ReactionKind, UserPublicBundle};
    use cescord_server::storage::StorageError;
    use cescord_server::storage::schema::{
        BANNED_USERS_TABLE, StoredBanRecord, StoredUser, USER_BUNDLES_TABLE, USERS_TABLE,
        encode_row,
    };

    let dir = TempDir::new("v9_1_3_bounds");
    let (storage, _) = ServerStorage::open(&dir.0, "BoundsHQ".into(), 300_000).unwrap();
    let owner_id = HybridUserIdentity::generate().unwrap();
    let (_, owner_spk) = generate_signed_prekey(&owner_id, 1, 1_700_000_000_000).unwrap();
    let t_hash = [7u8; 32];
    let proof = sign_auth_proof(&owner_id, &t_hash, "register:owner_b");
    let (owner, _, _) = storage
        .users()
        .register_user(
            "owner_b",
            "Owner B",
            "StrongPass!9",
            "",
            false,
            [245, 195, 65],
            &owner_id.public_keys(),
            &owner_spk,
            &t_hash,
            &proof,
        )
        .unwrap();
    let mut dummy_users = Vec::new();
    let dummy_id = HybridUserIdentity::generate().unwrap();
    let (_, dummy_spk) = generate_signed_prekey(&dummy_id, 1, 1_700_000_000_000).unwrap();
    let dummy_keys = dummy_id.public_keys();
    drop(storage);

    // Fast-seed 9 more active members (total 10 active) + 290 banned users (total 300 users).
    {
        let db = Database::open(dir.0.join("cescord_server_v9.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut u_tbl = txn.open_table(USERS_TABLE).unwrap();
            let mut b_tbl = txn.open_table(USER_BUNDLES_TABLE).unwrap();
            let mut ban_tbl = txn.open_table(BANNED_USERS_TABLE).unwrap();
            for uid in 2u64..=300 {
                let su = StoredUser {
                    id: uid,
                    username: format!("u{uid}"),
                    display_name: format!("User {uid}"),
                    password_phc: String::new(),
                    role: cescord_proto::Role::Member,
                    duck_color: [100, 150, 200],
                    status_line: String::new(),
                    presence: cescord_proto::PresenceStatus::Online,
                };
                u_tbl
                    .insert(uid, encode_row(&su).unwrap().as_slice())
                    .unwrap();
                let bundle = UserPublicBundle {
                    user_id: uid,
                    key_version: 1,
                    keys: dummy_keys.clone(),
                    signed_prekey: Some(dummy_spk.clone()),
                };
                b_tbl
                    .insert(uid, encode_row(&bundle).unwrap().as_slice())
                    .unwrap();
                if uid > 10 {
                    let ban = StoredBanRecord {
                        user_id: uid,
                        banned_by: "owner_b".into(),
                        reason: "bulk test ban".into(),
                        banned_at_ms: 1_700_000_000_000 + uid,
                    };
                    ban_tbl
                        .insert(uid, encode_row(&ban).unwrap().as_slice())
                        .unwrap();
                }
                if uid <= 130 {
                    dummy_users.push(uid);
                }
            }
        }
        txn.commit().unwrap();
    }

    let (storage, _) = ServerStorage::open(&dir.0, "BoundsHQ".into(), 300_000).unwrap();
    let snap = storage
        .build_snapshot_for_user(owner.id, vec![owner.clone()])
        .unwrap();
    assert_eq!(snap.banned_users.len(), 256);
    assert_eq!(snap.banned_users[0].user_id, 300);
    assert_eq!(snap.peer_bundles.len(), 256);
    for active_uid in 1u64..=10 {
        let entry = snap
            .peer_bundles
            .iter()
            .find(|b| b.user_id == active_uid)
            .expect("active user must stay in snapshot");
        assert!(
            entry.signed_prekey.is_some(),
            "active user {active_uid} must retain signed_prekey"
        );
    }
    for banned_entry in snap.peer_bundles.iter().filter(|b| b.user_id > 10) {
        assert!(
            banned_entry.signed_prekey.is_none(),
            "banned user {} must strip signed_prekey in snapshots",
            banned_entry.user_id
        );
    }

    // Reaction cap: seed 127 active reactors + 1 banned reactor (#300) on a message in channel #2.
    let (ep_key, prop) = create_epoch_proposal(
        &owner_id,
        owner.id,
        2,
        0,
        [0u8; 32],
        1,
        &[(owner.id, owner_id.public_keys(), owner_spk)],
    )
    .unwrap();
    assert!(matches!(
        storage.epochs().propose_epoch_cas(prop),
        Ok(EpochCasOutcome::Confirmed(_))
    ));
    let plain = PlainChatContent {
        body: "reaction cap test".into(),
        reply_to: None,
        reply_preview: None,
        attachment: None,
    };
    let env = seal_chat_payload(
        &ep_key,
        &owner_id,
        owner.id,
        0,
        1_700_000_000_001,
        ChatOpContext::New,
        &plain,
    )
    .unwrap();
    let (_, msg) = storage
        .messages()
        .add_encrypted_message(2, &owner, env, Vec::new())
        .unwrap();
    drop(storage);

    {
        let db = Database::open(dir.0.join("cescord_server_v9.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut ban_tbl = txn.open_table(BANNED_USERS_TABLE).unwrap();
            // Temporarily unban 127 users (11..=137) so we have 137 active + banned #300.
            for uid in 11u64..=137 {
                ban_tbl.remove(uid).unwrap();
            }
            let mut m_tbl = txn.open_table(MESSAGES_TABLE).unwrap();
            let mut row: EncryptedChatMessage =
                postcard::from_bytes(m_tbl.get((2, msg.id)).unwrap().unwrap().value()).unwrap();
            let mut reactors: Vec<u64> = (1u64..=127).collect();
            reactors.push(300); // banned user #300 occupies slot 128
            row.reactions = vec![ReactionCount {
                kind: ReactionKind::Quack,
                users: reactors,
            }];
            m_tbl
                .insert((2, msg.id), encode_row(&row).unwrap().as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let (storage, _) = ServerStorage::open(&dir.0, "BoundsHQ".into(), 300_000).unwrap();
    // Active user #128 prunes banned #300 and succeeds.
    let (_, after_prune) = storage
        .messages()
        .toggle_reaction(2, msg.id, 128, ReactionKind::Quack)
        .unwrap();
    assert_eq!(after_prune[0].users.len(), 128);
    assert!(!after_prune[0].users.contains(&300));
    assert!(after_prune[0].users.contains(&128));
    // Active user #129 hits strict 128 cap.
    assert!(matches!(
        storage
            .messages()
            .toggle_reaction(2, msg.id, 129, ReactionKind::Quack),
        Err(StorageError::QuotaExceeded(_))
    ));
    // Existing reactor #128 can still toggle off at 128.
    let (_, after_off) = storage
        .messages()
        .toggle_reaction(2, msg.id, 128, ReactionKind::Quack)
        .unwrap();
    assert_eq!(after_off[0].users.len(), 127);

    // Internal error messages must never leak redb/postcard/filesystem details to clients.
    assert_eq!(
        StorageError::Redb("corrupt btree page 99".into()).user_message(),
        "Internal server database error."
    );
    assert_eq!(
        StorageError::Postcard("unexpected EOF at 0x10".into()).user_message(),
        "Internal server data format error."
    );
    assert_eq!(
        StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "C:\\secret\\path"
        ))
        .user_message(),
        "Internal storage I/O error."
    );
}

#[test]
fn v9_1_3_topology_caps_three_tier_channels_and_dm_ban_check() {
    use cescord_proto::UserPublicBundle;
    use cescord_server::storage::StorageError;
    use cescord_server::storage::repo::topology::MAX_GUILD_CHANNELS;
    use cescord_server::storage::schema::{
        BANNED_USERS_TABLE, DM_PAIRS_TABLE, StoredBanRecord, StoredUser, USER_BUNDLES_TABLE,
        USERS_TABLE, encode_row,
    };

    let dir = TempDir::new("v9_1_3_topology");
    let (storage, _) = ServerStorage::open(&dir.0, "TopoHQ".into(), 300_000).unwrap();
    let owner_id = HybridUserIdentity::generate().unwrap();
    let (_, owner_spk) = generate_signed_prekey(&owner_id, 1, 1_700_000_000_000).unwrap();
    let t_hash = [9u8; 32];
    let proof = sign_auth_proof(&owner_id, &t_hash, "register:owner_t");
    let (owner, owner_tok, _) = storage
        .users()
        .register_user(
            "owner_t",
            "Owner T",
            "StrongPass!9",
            "",
            false,
            [245, 195, 65],
            &owner_id.public_keys(),
            &owner_spk,
            &t_hash,
            &proof,
        )
        .unwrap();

    // 1. Cap guilds strictly at 64 (1 seeded + 63 created).
    for i in 2..=64 {
        storage
            .topology()
            .create_guild(&format!("Guild {i}"), "motto")
            .unwrap();
    }
    assert!(matches!(
        storage.topology().create_guild("Guild 65", "overflow"),
        Err(StorageError::QuotaExceeded(_))
    ));
    assert_eq!(storage.topology().list_guilds().unwrap().len(), 64);

    // 2. Cap non-DM guild channels strictly at 384 (6 seeded + 378 created).
    for i in 7..=MAX_GUILD_CHANNELS {
        storage
            .topology()
            .create_channel(1, "TEXT", &format!("ch-{i}"), ChannelKind::Text, "")
            .unwrap();
    }
    assert!(matches!(
        storage
            .topology()
            .create_channel(1, "TEXT", "ch-overflow", ChannelKind::Text, ""),
        Err(StorageError::QuotaExceeded(_))
    ));

    // 3. Seed 127 active peers (2..=128) + 40 banned peers (129..=168).
    let dummy_id = HybridUserIdentity::generate().unwrap();
    let (_, dummy_spk) = generate_signed_prekey(&dummy_id, 1, 1_700_000_000_000).unwrap();
    let dummy_keys = dummy_id.public_keys();
    drop(storage);
    {
        let db = Database::open(dir.0.join("cescord_server_v9.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut u_tbl = txn.open_table(USERS_TABLE).unwrap();
            let mut b_tbl = txn.open_table(USER_BUNDLES_TABLE).unwrap();
            let mut ban_tbl = txn.open_table(BANNED_USERS_TABLE).unwrap();
            let mut ch_tbl = txn.open_table(CHANNELS_TABLE).unwrap();
            let mut dm_tbl = txn.open_table(DM_PAIRS_TABLE).unwrap();
            let mut next_cid = (MAX_GUILD_CHANNELS + 1) as u64;
            for uid in 2u64..=168 {
                let su = StoredUser {
                    id: uid,
                    username: format!("tu{uid}"),
                    display_name: format!("TU {uid}"),
                    password_phc: String::new(),
                    role: cescord_proto::Role::Member,
                    duck_color: [100, 150, 200],
                    status_line: String::new(),
                    presence: cescord_proto::PresenceStatus::Online,
                };
                u_tbl
                    .insert(uid, encode_row(&su).unwrap().as_slice())
                    .unwrap();
                let bundle = UserPublicBundle {
                    user_id: uid,
                    key_version: 1,
                    keys: dummy_keys.clone(),
                    signed_prekey: Some(dummy_spk.clone()),
                };
                b_tbl
                    .insert(uid, encode_row(&bundle).unwrap().as_slice())
                    .unwrap();
                if uid > 128 {
                    let ban = StoredBanRecord {
                        user_id: uid,
                        banned_by: "owner_t".into(),
                        reason: "archived dm test".into(),
                        banned_at_ms: 1_700_000_000_000 + uid,
                    };
                    ban_tbl
                        .insert(uid, encode_row(&ban).unwrap().as_slice())
                        .unwrap();
                    let pair = (owner.id, uid);
                    let dm = ChannelInfo {
                        id: next_cid,
                        guild_id: 0,
                        category: "DIRECT MESSAGES".into(),
                        name: format!("dm-{}-{}", pair.0, pair.1),
                        kind: ChannelKind::DirectMessage,
                        topic: "archived".into(),
                        dm_participants: Some(pair),
                    };
                    ch_tbl
                        .insert(next_cid, encode_row(&dm).unwrap().as_slice())
                        .unwrap();
                    dm_tbl.insert(pair, next_cid).unwrap();
                    next_cid += 1;
                }
            }
            let mut meta = txn.open_table(META_TABLE).unwrap();
            meta.insert("next_channel_id", next_cid.to_le_bytes().as_slice())
                .unwrap();
            // Insert a 65th guild directly to verify list_guilds defensive truncation.
            let extra_g = GuildInfo {
                id: 65,
                name: "Legacy 65".into(),
                motto: String::new(),
                badge_text: "L6".into(),
            };
            let mut g_tbl = txn.open_table(GUILDS_TABLE).unwrap();
            g_tbl
                .insert(65, encode_row(&extra_g).unwrap().as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let (storage, _) = ServerStorage::open(&dir.0, "TopoHQ".into(), 300_000).unwrap();
    assert_eq!(storage.topology().list_guilds().unwrap().len(), 64);

    // Banned `user_a` must be rejected by open_or_create_dm.
    assert!(matches!(
        storage.topology().open_or_create_dm(129, owner.id),
        Err(StorageError::Unauthorized(_))
    ));

    // All 127 active DMs succeed even with 384 guild channels + 40 archived banned DMs already stored.
    for uid in 2u64..=128 {
        storage.topology().open_or_create_dm(owner.id, uid).unwrap();
    }

    // 3-tier snapshot returns exactly 512: 384 guild + 127 active DMs + newest banned DM (peer 168).
    let visible = storage.topology().list_channels_for_user(owner.id).unwrap();
    assert_eq!(visible.len(), 512);
    assert_eq!(
        visible
            .iter()
            .filter(|c| c.kind != ChannelKind::DirectMessage)
            .count(),
        384
    );
    assert_eq!(
        visible
            .iter()
            .filter(|c| c.dm_participants.is_some_and(|(_, p1)| p1 <= 128))
            .count(),
        127
    );
    let archived: Vec<_> = visible
        .iter()
        .filter(|c| c.dm_participants.is_some_and(|(_, p1)| p1 > 128))
        .collect();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].dm_participants, Some((owner.id, 168)));

    // `store_blob` must reject a deleted channel inside write_txn without leaving zombie rows.
    let _ = storage.topology().delete_channel(384).unwrap();
    let blob_data = b"deleted channel payload";
    let blob_hash = *blake3::hash(blob_data).as_bytes();
    assert!(matches!(
        storage.blobs().store_blob(
            384,
            owner.id,
            "late.bin",
            "application/octet-stream",
            blob_hash,
            blob_data
        ),
        Err(StorageError::ChannelNotFound(_))
    ));
    assert!(storage.blobs().load_blob(&blob_hash).is_err());

    // `verify_active_login_admissible` reloads the authoritative role from USERS_TABLE.
    storage
        .users()
        .set_user_role(2, cescord_proto::Role::Moderator)
        .unwrap();
    let fresh_owner = storage
        .users()
        .verify_active_login_admissible(owner.id, owner_tok.as_bytes())
        .unwrap();
    assert_eq!(fresh_owner.role, cescord_proto::Role::Owner);
    assert_eq!(storage.users().list_all_users().unwrap().len(), 128);
}
