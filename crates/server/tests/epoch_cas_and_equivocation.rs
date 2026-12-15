use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::ChannelKind;
use cescord_server::storage::ServerStorage;
use cescord_server::storage::repo::epochs::EpochCasOutcome;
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
) -> cescord_proto::UserProfile {
    let t_hash = [9u8; 32];
    let ctx = format!("register:{username}");
    let proof = sign_auth_proof(id, &t_hash, &ctx);
    let (prof, _, _) = storage
        .users()
        .register_user(
            username,
            username,
            "PasswordKuat!1",
            [240, 200, 40],
            &id.public_keys(),
            &t_hash,
            &proof,
        )
        .unwrap();
    prof
}

#[test]
fn hash_chained_epoch_cas_blocks_equivocation_and_resolves_concurrent_collision() {
    let dir = TempDir::new("epoch_cas");
    let (storage, _) = ServerStorage::open(&dir.0, "EpochTest".into(), 60_000).unwrap();

    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let carol = HybridUserIdentity::generate().unwrap();

    let alice_p = reg_test_user(&storage, "alice", &alice);
    let bob_p = reg_test_user(&storage, "bob", &bob);
    let carol_p = reg_test_user(&storage, "carol", &carol);

    let recipients = vec![
        (alice_p.id, alice.public_keys()),
        (bob_p.id, bob.public_keys()),
        (carol_p.id, carol.public_keys()),
    ];

    // Epoch 1 creation with non-zero genesis hash is rejected at client proposal creation itself.
    assert!(
        create_epoch_proposal(&alice, alice_p.id, 2, 0, [0x42u8; 32], 1, &recipients).is_err(),
        "non-zero genesis prev_epoch_hash must be rejected by create_epoch_proposal"
    );

    // Valid Epoch 1 genesis ([0u8; 32]) succeeds.
    let (_, prop1) =
        create_epoch_proposal(&alice, alice_p.id, 2, 0, [0u8; 32], 1, &recipients).unwrap();
    let signed1 = match storage.epochs().propose_epoch_cas(prop1).unwrap() {
        EpochCasOutcome::Confirmed(s) => s,
        other => panic!("epoch 1 failed: {other:?}"),
    };
    let hash1 = group_proposal_hash(&signed1.proposal);

    // Concurrent stale proposal from Bob (still expecting epoch 0) returns CAS Collision(epoch 1).
    let (_, bob_stale) =
        create_epoch_proposal(&bob, bob_p.id, 2, 0, [0u8; 32], 1, &recipients).unwrap();
    match storage.epochs().propose_epoch_cas(bob_stale).unwrap() {
        EpochCasOutcome::Collision(active) => {
            assert_eq!(active.proposal.new_epoch, 1);
            assert_eq!(group_proposal_hash(&active.proposal), hash1);
        }
        other => panic!("expected Collision for concurrent stale proposal, got {other:?}"),
    }

    // Fork / equivocation attempt for Epoch 2 referencing wrong `prev_epoch_hash` fails ChainMismatch.
    let (_, fork_prop2) =
        create_epoch_proposal(&bob, bob_p.id, 2, 1, [0x99u8; 32], 2, &recipients).unwrap();
    match storage.epochs().propose_epoch_cas(fork_prop2).unwrap() {
        EpochCasOutcome::ChainMismatch(_) => {}
        other => panic!("forked prev_epoch_hash must yield ChainMismatch, got {other:?}"),
    }

    // Valid hash-chained Epoch 2 referencing `hash1` succeeds.
    let (_, prop2) = create_epoch_proposal(&bob, bob_p.id, 2, 1, hash1, 2, &recipients).unwrap();
    let signed2 = match storage.epochs().propose_epoch_cas(prop2).unwrap() {
        EpochCasOutcome::Confirmed(s) => s,
        other => panic!("epoch 2 failed: {other:?}"),
    };
    assert_eq!(signed2.proposal.prev_epoch_hash, hash1);

    let chain = storage.epochs().load_channel_epochs(2, 0).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].proposal.new_epoch, 1);
    assert_eq!(chain[1].proposal.new_epoch, 2);
    assert_eq!(
        chain[1].proposal.prev_epoch_hash,
        group_proposal_hash(&chain[0].proposal)
    );

    // DM ACL enforcement: Carol cannot propose or wrap keys into Alice<->Bob DM.
    let dm = storage
        .topology()
        .open_or_create_dm(alice_p.id, bob_p.id)
        .unwrap();
    assert_eq!(dm.kind, ChannelKind::DirectMessage);

    let (_, carol_dm_prop) = create_epoch_proposal(
        &carol,
        carol_p.id,
        dm.id,
        0,
        [0u8; 32],
        1,
        &[
            (alice_p.id, alice.public_keys()),
            (bob_p.id, bob.public_keys()),
        ],
    )
    .unwrap();
    assert!(
        storage.epochs().propose_epoch_cas(carol_dm_prop).is_err(),
        "non-DM user cannot propose DM epoch"
    );

    let (_, alice_leaks_to_carol) = create_epoch_proposal(
        &alice,
        alice_p.id,
        dm.id,
        0,
        [0u8; 32],
        1,
        &[
            (alice_p.id, alice.public_keys()),
            (carol_p.id, carol.public_keys()),
        ],
    )
    .unwrap();
    assert!(
        storage
            .epochs()
            .propose_epoch_cas(alice_leaks_to_carol)
            .is_err(),
        "DM proposal wrapping keys for non-member Carol must be rejected"
    );
}
