use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_proto::{ChannelKind, Role, SignedPrekeyBundle, UserPublicBundle};
use cescord_server::storage::ServerStorage;
use cescord_server::storage::repo::epochs::EpochCasOutcome;
use cescord_server::storage::schema::USER_BUNDLES_TABLE;
use redb::Database;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cescord_epoch_test_{prefix}_{}_{id}",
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

fn reg_test_user(
    storage: &ServerStorage,
    username: &str,
    id: &HybridUserIdentity,
    invite: &str,
) -> (cescord_proto::UserProfile, SignedPrekeyBundle) {
    let (_, spk) = generate_signed_prekey(id, 1, 1_700_000_000_000).unwrap();
    let t_hash = [9u8; 32];
    let ctx = format!("register:{username}");
    let proof = sign_auth_proof(id, &t_hash, &ctx);
    let (prof, _, _) = storage
        .users()
        .register_user(
            username,
            username,
            "StrongPassword!1",
            invite,
            false,
            [240, 200, 40],
            &id.public_keys(),
            &spk,
            &t_hash,
            &proof,
        )
        .unwrap();
    (prof, spk)
}

#[test]
fn hash_chained_epoch_cas_blocks_equivocation_and_member_lockout() {
    let dir = TempDir::new("epoch_cas");
    let (storage, _) = ServerStorage::open(&dir.0, "EpochTest".into(), 60_000).unwrap();
    let invite = storage.users().get_invite_code().unwrap();

    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let carol = HybridUserIdentity::generate().unwrap();

    let (alice_p, alice_spk) = reg_test_user(&storage, "alice", &alice, "");
    let (bob_p, bob_spk) = reg_test_user(&storage, "bob", &bob, &invite);
    let (carol_p, carol_spk) = reg_test_user(&storage, "carol", &carol, &invite);

    let recipients = vec![
        (alice_p.id, alice.public_keys(), alice_spk.clone()),
        (bob_p.id, bob.public_keys(), bob_spk.clone()),
        (carol_p.id, carol.public_keys(), carol_spk.clone()),
    ];

    // Unprivileged Member (Bob) cannot rush Genesis Epoch 1 with only `[Bob]` to lock out Owner Alice!
    let (_, bob_hijack_gen) = create_epoch_proposal(
        &bob,
        bob_p.id,
        2,
        0,
        [0u8; 32],
        1,
        &[(bob_p.id, bob.public_keys(), bob_spk.clone())],
    )
    .unwrap();
    assert!(
        storage.epochs().propose_epoch_cas(bob_hijack_gen).is_err(),
        "Member must never lock out Owner/active members on genesis epoch"
    );

    assert!(
        create_epoch_proposal(&alice, alice_p.id, 2, 0, [0x42u8; 32], 1, &recipients).is_err(),
        "non-zero genesis prev_epoch_hash must be rejected by create_epoch_proposal"
    );

    let (_, prop1) =
        create_epoch_proposal(&alice, alice_p.id, 2, 0, [0u8; 32], 1, &recipients).unwrap();
    let signed1 = match storage.epochs().propose_epoch_cas(prop1).unwrap() {
        EpochCasOutcome::Confirmed(s) => s,
        other => panic!("epoch 1 failed: {other:?}"),
    };
    let hash1 = group_proposal_hash(&signed1.proposal);

    let (_, bob_stale) =
        create_epoch_proposal(&bob, bob_p.id, 2, 0, [0u8; 32], 1, &recipients).unwrap();
    match storage.epochs().propose_epoch_cas(bob_stale).unwrap() {
        EpochCasOutcome::Collision(active) => {
            assert_eq!(active.proposal.new_epoch, 1);
            assert_eq!(group_proposal_hash(&active.proposal), hash1);
        }
        other => panic!("expected Collision for concurrent stale proposal, got {other:?}"),
    }

    let (_, fork_prop2) =
        create_epoch_proposal(&bob, bob_p.id, 2, 1, [0x99u8; 32], 2, &recipients).unwrap();
    match storage.epochs().propose_epoch_cas(fork_prop2).unwrap() {
        EpochCasOutcome::ChainMismatch(_) => {}
        other => panic!("forked prev_epoch_hash must yield ChainMismatch, got {other:?}"),
    }

    let (_, bob_evict_prop) = create_epoch_proposal(
        &bob,
        bob_p.id,
        2,
        1,
        hash1,
        2,
        &[(bob_p.id, bob.public_keys(), bob_spk.clone())],
    )
    .unwrap();
    assert!(
        storage.epochs().propose_epoch_cas(bob_evict_prop).is_err(),
        "Member must never evict non-banned peers during rotation"
    );

    let (_, prop2) = create_epoch_proposal(&bob, bob_p.id, 2, 1, hash1, 2, &recipients).unwrap();
    let signed2 = match storage.epochs().propose_epoch_cas(prop2).unwrap() {
        EpochCasOutcome::Confirmed(s) => s,
        other => panic!("epoch 2 failed: {other:?}"),
    };
    let hash2 = group_proposal_hash(&signed2.proposal);
    assert_eq!(signed2.proposal.prev_epoch_hash, hash1);

    storage
        .users()
        .ban_user(carol_p.id, "alice", "spam")
        .unwrap();
    let (_, prop_with_banned) =
        create_epoch_proposal(&alice, alice_p.id, 2, 2, hash2, 3, &recipients).unwrap();
    assert!(
        storage
            .epochs()
            .propose_epoch_cas(prop_with_banned)
            .is_err(),
        "banned user must be rejected from new epoch proposals"
    );

    let (_, prop3_clean) = create_epoch_proposal(
        &bob,
        bob_p.id,
        2,
        2,
        hash2,
        3,
        &[
            (alice_p.id, alice.public_keys(), alice_spk.clone()),
            (bob_p.id, bob.public_keys(), bob_spk.clone()),
        ],
    )
    .unwrap();
    assert!(matches!(
        storage.epochs().propose_epoch_cas(prop3_clean).unwrap(),
        EpochCasOutcome::Confirmed(_)
    ));

    let chain = storage.epochs().load_channel_epochs(2, 0).unwrap();
    assert_eq!(chain.len(), 3);

    // DM ACL enforcement
    let (dm, dm_created) = storage
        .topology()
        .open_or_create_dm(alice_p.id, bob_p.id)
        .unwrap();
    assert!(dm_created);
    assert_eq!(dm.kind, ChannelKind::DirectMessage);
    let (dm_reopened, reopened_flag) = storage
        .topology()
        .open_or_create_dm(alice_p.id, bob_p.id)
        .unwrap();
    assert_eq!(dm_reopened.id, dm.id);
    assert!(!reopened_flag);

    let (_, carol_dm_prop) = create_epoch_proposal(
        &carol,
        carol_p.id,
        dm.id,
        0,
        [0u8; 32],
        1,
        &[
            (alice_p.id, alice.public_keys(), alice_spk.clone()),
            (bob_p.id, bob.public_keys(), bob_spk.clone()),
        ],
    )
    .unwrap();
    assert!(storage.epochs().propose_epoch_cas(carol_dm_prop).is_err());

    let (_, alice_leaks_to_carol) = create_epoch_proposal(
        &alice,
        alice_p.id,
        dm.id,
        0,
        [0u8; 32],
        1,
        &[
            (alice_p.id, alice.public_keys(), alice_spk),
            (carol_p.id, carol.public_keys(), carol_spk),
        ],
    )
    .unwrap();
    assert!(
        storage
            .epochs()
            .propose_epoch_cas(alice_leaks_to_carol)
            .is_err()
    );

    // Moderator cannot exclude Owner when rushing Genesis Epoch 1 on a guild channel.
    let mod_storage_setup = TempDir::new("mod_genesis");
    let (s2, _) = ServerStorage::open(&mod_storage_setup.0, "GenesisGuard".into(), 60_000).unwrap();
    let inv2 = s2.users().get_invite_code().unwrap();
    let (_owner, _) = reg_test_user(&s2, "owner", &alice, "");
    let (moderator, mod_spk) = reg_test_user(&s2, "moderator", &bob, &inv2);
    s2.users()
        .set_user_role(moderator.id, Role::Moderator)
        .unwrap();
    let (_, mod_lockout) = create_epoch_proposal(
        &bob,
        moderator.id,
        2,
        0,
        [0u8; 32],
        1,
        &[(moderator.id, bob.public_keys(), mod_spk)],
    )
    .unwrap();
    assert!(
        s2.epochs().propose_epoch_cas(mod_lockout).is_err(),
        "Moderator must not exclude Owner on Genesis Epoch 1"
    );
    drop(s2);

    assert!(
        storage.messages().delete_message(1, 1, &bob_p).is_err(),
        "Non-owner cannot delete SystemNotice"
    );
}

#[test]
fn genesis_epoch_exempts_migrated_user_with_none_prekey() {
    let dir = TempDir::new("genesis_no_prekey");
    let (storage, _) = ServerStorage::open(&dir.0, "GenesisExempt".into(), 60_000).unwrap();
    let inv = storage.users().get_invite_code().unwrap();

    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let (alice_p, _) = reg_test_user(&storage, "alice_np", &alice, "");
    let (bob_p, bob_spk) = reg_test_user(&storage, "bob_np", &bob, &inv);
    drop(storage);

    // Simulate v7->v9 migrated Owner whose `signed_prekey` is still `None`.
    let db = Database::open(dir.0.join("cescord_server_v9.redb")).unwrap();
    {
        let wtx = db.begin_write().unwrap();
        {
            let mut ub = wtx.open_table(USER_BUNDLES_TABLE).unwrap();
            let stripped = UserPublicBundle {
                user_id: alice_p.id,
                key_version: 1,
                keys: alice.public_keys(),
                signed_prekey: None,
            };
            ub.insert(
                alice_p.id,
                postcard::to_allocvec(&stripped).unwrap().as_slice(),
            )
            .unwrap();
        }
        wtx.commit().unwrap();
    }
    drop(db);

    let (storage, _) = ServerStorage::open(&dir.0, "GenesisExempt".into(), 60_000).unwrap();
    let (_, prop) = create_epoch_proposal(
        &bob,
        bob_p.id,
        2,
        0,
        [0u8; 32],
        1,
        &[(bob_p.id, bob.public_keys(), bob_spk)],
    )
    .unwrap();
    assert!(
        matches!(
            storage.epochs().propose_epoch_cas(prop).unwrap(),
            EpochCasOutcome::Confirmed(_)
        ),
        "Genesis Epoch 1 must not deadlock when a legacy migrated user has signed_prekey == None"
    );
}

#[test]
fn server_rejects_forged_owner_recipient_fp_and_bogus_prekey_id() {
    let dir = TempDir::new("forged_owner_fp");
    let (storage, _) = ServerStorage::open(&dir.0, "AntiLockout".into(), 60_000).unwrap();
    let inv = storage.users().get_invite_code().unwrap();

    let owner = HybridUserIdentity::generate().unwrap();
    let mallory = HybridUserIdentity::generate().unwrap();
    let decoy = HybridUserIdentity::generate().unwrap();
    let (owner_p, owner_spk) = reg_test_user(&storage, "owner_al", &owner, "");
    let (mallory_p, mallory_spk) = reg_test_user(&storage, "mallory_al", &mallory, &inv);
    let (_, decoy_spk) = generate_signed_prekey(&decoy, 1, 1_700_000_000_000).unwrap();

    // Attack 1: Mallory wraps Owner's UID with decoy's keypair (forged recipient_fp).
    let (_, forged_fp_prop) = create_epoch_proposal(
        &mallory,
        mallory_p.id,
        2,
        0,
        [0u8; 32],
        1,
        &[
            (owner_p.id, decoy.public_keys(), decoy_spk),
            (mallory_p.id, mallory.public_keys(), mallory_spk.clone()),
        ],
    )
    .unwrap();
    let err_fp = storage
        .epochs()
        .propose_epoch_cas(forged_fp_prop)
        .unwrap_err()
        .to_string();
    assert!(
        err_fp.contains("recipient_fp"),
        "Forged Owner recipient_fp must be rejected, got: {err_fp}"
    );

    // Attack 2: Mallory wraps Owner's UID with real keypair but bogus future prekey_id = 999_999.
    let (_, bogus_pk_bundle) = generate_signed_prekey(&owner, 999_999, 1_700_000_000_000).unwrap();
    let (_, forged_pk_prop) = create_epoch_proposal(
        &mallory,
        mallory_p.id,
        2,
        0,
        [0u8; 32],
        1,
        &[
            (owner_p.id, owner.public_keys(), bogus_pk_bundle),
            (mallory_p.id, mallory.public_keys(), mallory_spk.clone()),
        ],
    )
    .unwrap();
    let err_pk = storage
        .epochs()
        .propose_epoch_cas(forged_pk_prop)
        .unwrap_err()
        .to_string();
    assert!(
        err_pk.contains("recipient_prekey_id"),
        "Bogus Owner recipient_prekey_id must be rejected, got: {err_pk}"
    );

    // Legitimate proposal using real registered bundle + active prekey succeeds!
    let (_, good_prop) = create_epoch_proposal(
        &mallory,
        mallory_p.id,
        2,
        0,
        [0u8; 32],
        1,
        &[
            (owner_p.id, owner.public_keys(), owner_spk),
            (mallory_p.id, mallory.public_keys(), mallory_spk),
        ],
    )
    .unwrap();
    assert!(matches!(
        storage.epochs().propose_epoch_cas(good_prop).unwrap(),
        EpochCasOutcome::Confirmed(_)
    ));

    // Rotating a banned user's role must fail atomically.
    storage
        .users()
        .ban_user(mallory_p.id, "owner_al", "test")
        .unwrap();
    assert!(
        storage
            .users()
            .set_user_role(mallory_p.id, Role::Moderator)
            .is_err(),
        "SetUserRole must reject banned accounts"
    );
}
