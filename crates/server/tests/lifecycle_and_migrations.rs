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
                body: "plaintext message that must be purged on v5".into(),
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

#[derive(Serialize)]
struct LegacyV7WrappedMemberKeySer {
    recipient_id: u64,
    recipient_fp: [u8; 32],
    sender_x25519_epk: [u8; 32],
    mlkem768_ct: Vec<u8>,
    wrapped_epoch_secret: Vec<u8>,
}

#[derive(Serialize)]
struct LegacyV7GroupEpochProposalSer {
    channel_id: u64,
    expected_prev_epoch: u64,
    prev_epoch_hash: [u8; 32],
    new_epoch: u64,
    proposer_id: u64,
    proposer_fp: [u8; 32],
    roster_hash: [u8; 32],
    envelopes: Vec<LegacyV7WrappedMemberKeySer>,
    ed25519_sig: Vec<u8>,
    mldsa65_sig: Vec<u8>,
}

#[derive(Serialize)]
struct LegacyV7SignedGroupEpochSer {
    proposal: LegacyV7GroupEpochProposalSer,
    confirmed_at_ms: u64,
}

#[test]
fn v2_v3_v5_v6_and_v7_databases_plus_plaintext_key_migrate_to_v8_atomically() {
    let dir_v2 = TempDir::new("mig_v2");
    let v2_path = dir_v2.0.join("cescord_server_v2.redb");
    seed_legacy_db(&v2_path, None, false);

    let (storage_v2, _) = ServerStorage::open(&dir_v2.0, "MigratedV2".into(), 60_000)
        .expect("v2 -> v8 migration must succeed");
    assert!(dir_v2.0.join("cescord_server_v8.redb").exists());
    assert!(!dir_v2.0.join("cescord_server_v8.redb.migrating").exists());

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
        .expect("v3 -> v8 migration must succeed");
    assert!(dir_v3.0.join("cescord_server_v8.redb").exists());
    let epochs = storage_v3.epochs().load_channel_epochs(2, 0).unwrap();
    assert!(
        epochs.is_empty(),
        "v3 unchained epochs must reset cleanly for v8 hash-chain"
    );

    // Verify v5 -> v8 migration preserves SystemNotice, clears legacy v5 unsigned E2EE messages,
    // and auto-upgrades legacy 64-byte plaintext `server_identity.key` into DPAPI `CCSRVDP8U`.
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

    let (storage_v8, upgraded_id) =
        ServerStorage::open(&dir_v5.0, "MigratedV5".into(), 60_000).expect("v5 -> v8 migration");
    assert_eq!(upgraded_id.fingerprint(), expected_fp);
    let key_bytes = fs::read(dir_v5.0.join("server_identity.key")).unwrap();
    assert!(
        key_bytes.starts_with(b"CCSRVDP8U"),
        "legacy 64B server_identity.key must upgrade atomically to DPAPI CCSRVDP8U format"
    );
    assert!(!storage_v8.users().get_invite_code().unwrap().is_empty());
    let v8_msgs = storage_v8.messages().load_messages(2, None, 50).unwrap();
    assert_eq!(v8_msgs.len(), 1);
    assert!(matches!(
        &v8_msgs[0].payload,
        MessageBody::SystemNotice(txt) if txt == "Keep v5 notice"
    ));

    drop(storage_v2);
    drop(storage_v3);
    drop(storage_v8);
    let check_db = Database::open(dir_v5.0.join("cescord_server_v8.redb")).unwrap();
    let r = check_db.begin_read().unwrap();
    let meta = r.open_table(META_TABLE).unwrap();
    let ver_bytes = meta.get("schema_version").unwrap().unwrap();
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&ver_bytes.value()[..4]);
    assert_eq!(u32::from_le_bytes(arr), SCHEMA_VERSION_CURRENT);
    drop(r);
    drop(check_db);

    // Explicit v7 -> v8 upgrade converts legacy v7 UserPublicBundle & SignedGroupEpoch preserving epoch chain!
    let dir_v7 = TempDir::new("mig_v7");
    let v7_path = dir_v7.0.join("cescord_server_v7.redb");
    seed_legacy_db(&v7_path, Some(7), false);
    let signer = HybridUserIdentity::generate().unwrap();
    let (_, spk_v8) = generate_signed_prekey(&signer, 1, 1_700_000_000_000).unwrap();
    let (_, prop1) = create_epoch_proposal(
        &signer,
        1,
        2,
        0,
        [0u8; 32],
        1,
        &[(1, signer.public_keys(), spk_v8)],
    )
    .unwrap();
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
            let mut ep_tbl = w.open_table(CHANNEL_EPOCHS_TABLE).unwrap();
            let signed1 = LegacyV7SignedGroupEpochSer {
                proposal: LegacyV7GroupEpochProposalSer {
                    channel_id: prop1.channel_id,
                    expected_prev_epoch: prop1.expected_prev_epoch,
                    prev_epoch_hash: prop1.prev_epoch_hash,
                    new_epoch: prop1.new_epoch,
                    proposer_id: prop1.proposer_id,
                    proposer_fp: prop1.proposer_fp,
                    roster_hash: prop1.roster_hash,
                    envelopes: prop1
                        .envelopes
                        .into_iter()
                        .map(|e| LegacyV7WrappedMemberKeySer {
                            recipient_id: e.recipient_id,
                            recipient_fp: e.recipient_fp,
                            sender_x25519_epk: e.sender_x25519_epk,
                            mlkem768_ct: e.mlkem768_ct,
                            wrapped_epoch_secret: e.wrapped_epoch_secret,
                        })
                        .collect(),
                    ed25519_sig: prop1.ed25519_sig,
                    mldsa65_sig: prop1.mldsa65_sig,
                },
                confirmed_at_ms: 1234,
            };
            ep_tbl
                .insert((2, 1), postcard::to_allocvec(&signed1).unwrap().as_slice())
                .unwrap();
            let mut act_tbl = w.open_table(CHANNEL_ACTIVE_EPOCH_TABLE).unwrap();
            act_tbl.insert(2, 1u64).unwrap();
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
        ServerStorage::open(&dir_v7.0, "MigratedV7".into(), 60_000).expect("v7 -> v8 migration");
    assert!(dir_v7.0.join("cescord_server_v8.redb").exists());
    let upgraded_eps = storage_from_v7.epochs().load_channel_epochs(2, 1).unwrap();
    assert_eq!(upgraded_eps.len(), 1);
    assert_eq!(upgraded_eps[0].proposal.envelopes[0].recipient_prekey_id, 0);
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
fn orphan_blob_gc_cascade_channel_delete_and_snapshot_pagination() {
    let dir = TempDir::new("blob_gc");
    let (storage, _) = ServerStorage::open(&dir.0, "BlobGC".into(), 3_600_000).unwrap();
    let alice = HybridUserIdentity::generate().unwrap();
    let (_, alice_spk) = generate_signed_prekey(&alice, 1, 1_700_000_000_000).unwrap();
    let t_hash = [7u8; 32];
    let proof = sign_auth_proof(&alice, &t_hash, "register:alice");
    let (alice_prof, _, _) = storage
        .users()
        .register_user(
            "alice",
            "Alice",
            "PasswordKuat!1",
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
        0xABCD,
        1,
        1_700_000_000_001,
        ChatOpContext::New,
        &plain,
    )
    .unwrap();

    let (_, msg) = storage
        .messages()
        .add_encrypted_message(2, &alice_prof, env, vec![hash_a])
        .unwrap();

    // Slim v6 snapshot: carries only active epoch IDs per channel without serialized epoch blobs.
    let snap = storage
        .build_snapshot_for_user(alice_prof.id, vec![alice_prof.clone()])
        .unwrap();
    assert!(
        snap.active_channel_epochs.contains(&(2, 20)),
        "slim snapshot must advertise active epoch 20 for channel 2"
    );
    assert!(
        postcard::to_allocvec(&snap).unwrap().len() < MAX_SERVER_FRAME_LEN,
        "snapshot must fit comfortably inside MAX_SERVER_FRAME_LEN"
    );

    // Byte-bounded epoch pagination caps batch size while always returning >= 1 epoch.
    let bounded_eps = storage
        .epochs()
        .load_channel_epochs_byte_bounded(2, 1, 256, 64)
        .unwrap();
    assert!(
        !bounded_eps.is_empty() && bounded_eps.len() < 20,
        "byte-bounded loader must return partial page rather than all 20 epochs"
    );

    // Overwrite corrupt/truncated `.bin` blob on disk cleanly (verifies MoveFileExW replace existing).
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

    // Run orphan GC with 0ms max age -> Blob B & overwrite removed, Blob A preserved!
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
    assert!(
        !disk_a.exists(),
        "deleted message blob file must be unlinked from disk"
    );
    assert!(storage.blobs().load_blob(&hash_a).is_err());

    // Cascade channel delete removes channel epochs & messages.
    let _ = storage.topology().delete_channel(2).unwrap();
    assert!(
        storage
            .epochs()
            .load_channel_epochs(2, 0)
            .unwrap()
            .is_empty()
    );

    let _check_types: Option<(EncryptedChatMessage, SignedGroupEpoch)> = None;
}
