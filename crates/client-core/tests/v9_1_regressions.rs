mod common;

use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, BgOpResult, SessionMode};
use cescord_client_core::core::{
    rotate_my_signed_prekey_now, send_active_message, switch_text_or_dm_channel,
};
use cescord_client_core::net::{ClientEvent, connect_client};
use cescord_client_core::store::{PREKEY_AUTO_ROTATE_MS, TofuTrustStore, VaultLoadSource};
use cescord_crypto::group_keys::group_proposal_hash;
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_proto::{
    ChannelInfo, ChannelKind, ControlServerFrame, EncryptedChatPayload, SignedGroupEpoch,
};
use cescord_server::start_server;
use cescord_server::storage::ServerStorage;
use common::{pump_until, register_controller, temp_test_root, test_server_cfg};
use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn v9_1_post_restart_epoch_confirm_and_collision_block_nonce_reuse_and_passive_click_never_rotates()
{
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_nonce_lazy");
        let srv_dir = root.join("server");
        let mut srv = start_server(test_server_cfg(srv_dir.clone(), "V91Test"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_v91",
            "Alice V91",
            "StrongPass!9",
            None,
        )
        .await;

        // 1. Lazy rotate-on-send: fresh login + passive channel switch must NOT create an epoch or proposal.
        if let SessionMode::Connected(ref mut sa) = alice.session {
            assert_eq!(sa.e2ee.keyring.active_epoch(2), 0);
            assert!(sa.e2ee.epoch_proposal_inflight.is_empty());
            switch_text_or_dm_channel(sa, 2, false);
            assert!(sa.e2ee.epoch_proposal_inflight.is_empty());
        }

        // Non-creator ChannelCreated must NOT trigger epoch proposal.
        let synthetic_ch = ChannelInfo {
            id: 777,
            guild_id: 1,
            category: "TEXT CHANNELS".into(),
            name: "other-peer-room".into(),
            kind: ChannelKind::Text,
            topic: String::new(),
            dm_participants: None,
        };
        handle_server_frame(&mut alice, ControlServerFrame::ChannelCreated(synthetic_ch));
        if let SessionMode::Connected(ref sa) = alice.session {
            assert!(
                !sa.e2ee.epoch_proposal_inflight.contains_key(&777),
                "non-creator ChannelCreated must not propose Genesis Epoch 1"
            );
        }

        // Explicit send creates Epoch 1 cleanly.
        if let SessionMode::Connected(ref mut sa) = alice.session {
            sa.selected_channel = 2;
            sa.ui.draft = "first message before restart".into();
            send_active_message(sa);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == 1 && s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "first message before restart")))
        })
        .await;

        // Capture real server-stored Epoch 1 across graceful server restart so hashes match exactly.
        alice.logout();
        drop(alice);
        srv.shutdown_graceful().await;
        drop(srv);
        let srv_ep1: SignedGroupEpoch = {
            let (st, _) = ServerStorage::open(&srv_dir, "V91Test".into(), 60_000).unwrap();
            st.epochs()
                .load_specific_epochs_byte_bounded(2, &BTreeSet::from([1]), 1024 * 1024)
                .unwrap()
                .into_iter()
                .next()
                .expect("server must have epoch 1")
        };
        let mut srv = start_server(test_server_cfg(srv_dir, "V91Test"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        // 2. Restart Alice from disk with the same local trust DB.
        let mut alice2 = AppController::new(Arc::clone(&rt), root.join("alice"));
        alice2.server_addr_input = addr.clone();
        alice2.auth_tab = AuthTab::Login;
        alice2.username_input = "alice_v91".into();
        alice2.password_input = "StrongPass!9".into();
        let req = alice2.build_auth_request().unwrap();
        alice2.begin_connect(req, false);
        pump_until(&mut alice2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.epoch_rosters.contains_key(&(2, 1)))
        })
        .await;

        // Replay GroupEpochConfirmed and EpochCollision for pre-boot pinned Epoch 1 -> MUST NOT arm SenderChainState!
        handle_server_frame(
            &mut alice2,
            ControlServerFrame::GroupEpochConfirmed(srv_ep1.clone()),
        );
        handle_server_frame(
            &mut alice2,
            ControlServerFrame::EpochCollision {
                channel_id: 2,
                active_epoch: srv_ep1.clone(),
            },
        );
        if let SessionMode::Connected(ref sa) = alice2.session {
            assert!(
                !sa.e2ee.keyring.has_live_sender_chain(2, 1),
                "replayed GroupEpochConfirmed/EpochCollision on pre-boot epoch must NEVER reset SenderChainState to seq=0"
            );
            assert_eq!(
                sa.e2ee.epoch_hashes.get(&(2, 1)).copied(),
                Some(group_proposal_hash(&srv_ep1.proposal))
            );
        }

        // First outgoing message after restart rotates cleanly to Epoch 2.
        if let SessionMode::Connected(ref mut sa) = alice2.session {
            sa.selected_channel = 2;
            sa.ui.draft = "post restart rotated".into();
            send_active_message(sa);
        }
        pump_until(&mut alice2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == 2 && s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "post restart rotated")))
        })
        .await;

        srv.shutdown_graceful().await;
        drop(alice2);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_backup_import_fast_forwards_prekey_and_preserves_grace_ring() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_pk_ff");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V91Backup"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        // Device A registers Alice (prekey #1), exports .cescord-id, then rotates to prekey #2 on server.
        let mut dev_a = register_controller(
            &rt,
            root.join("dev_a"),
            &addr,
            "alice_bak",
            "Alice Bak",
            "BackupPass!9",
            None,
        )
        .await;

        let backup_path = root.join("alice_bak.cescord-id");
        if let SessionMode::Connected(ref mut sa) = dev_a.session {
            let blob = sa
                .trust_store
                .as_ref()
                .unwrap()
                .export_identity_backup_from_store(
                    &addr,
                    Some(&sa.conn.server_fingerprint),
                    "alice_bak",
                    "BackupPass!9",
                )
                .unwrap();
            fs::write(&backup_path, blob.as_slice()).unwrap();
            rotate_my_signed_prekey_now(sa);
        }
        pump_until(&mut dev_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.active_prekey.as_ref().is_some_and(|p| p.prekey_id == 2) && s.e2ee.prekey_publish_confirmed)
        })
        .await;
        dev_a.logout();

        // Fresh Device B (fp == None before first handshake) imports older prekey #1 backup and logs in.
        let mut dev_b = AppController::new(Arc::clone(&rt), root.join("dev_b"));
        dev_b.server_addr_input = addr.clone();
        dev_b.auth_tab = AuthTab::Login;
        dev_b.username_input = "alice_bak".into();
        dev_b.password_input = "BackupPass!9".into();
        dev_b.import_identity_backup_file(&backup_path).unwrap();
        let req = dev_b.build_auth_request().unwrap();
        dev_b.begin_connect(req, false);

        // Must verify server's own prekey #2 signature, fast-forward once to #3, and keep backup #1 in 24h grace ring.
        pump_until(&mut dev_b, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.active_prekey.as_ref().is_some_and(|p| p.prekey_id == 3) && s.e2ee.prekey_publish_confirmed)
        })
        .await;
        if let SessionMode::Connected(ref sb) = dev_b.session {
            assert_eq!(sb.e2ee.prekey_grace_count, 1);
            assert!(sb.e2ee.prekey_fast_forwarded_once);
            assert!(!sb.e2ee.prekey_recovery_halted);
        }

        srv.shutdown_graceful().await;
        drop(dev_b);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_reconnect_backoff_survives_consecutive_failures_and_edit_retry_ignores_u64_max() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_backoff_edit");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V91Backoff"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_rc",
            "Alice RC",
            "BackoffPass!9",
            None,
        )
        .await;

        // 1. Test u64::MAX unauthenticated edited_at_ms cannot poison pending_edit_retries.
        let genuine_pending = EncryptedChatPayload {
            epoch: 9,
            sender_seq: 1,
            edit_revision: 5,
            signed_at_unix_ms: 1_700_000_005_000,
            ciphertext: vec![1; 16],
            ed25519_sig: vec![2; 64],
            mldsa65_sig: vec![3; 64],
        };
        let poisoned_pending = EncryptedChatPayload {
            epoch: 9,
            sender_seq: 0,
            edit_revision: 1,
            signed_at_unix_ms: 1_700_000_001_000,
            ciphertext: vec![9; 16],
            ed25519_sig: vec![8; 64],
            mldsa65_sig: vec![7; 64],
        };
        handle_server_frame(
            &mut alice,
            ControlServerFrame::MessageEdited {
                channel_id: 2,
                message_id: 4242,
                edited_at_ms: 1000,
                envelope: genuine_pending,
            },
        );
        handle_server_frame(
            &mut alice,
            ControlServerFrame::MessageEdited {
                channel_id: 2,
                message_id: 4242,
                edited_at_ms: u64::MAX,
                envelope: poisoned_pending,
            },
        );
        if let SessionMode::Connected(ref sa) = alice.session {
            let entry = sa
                .history
                .pending_edit_retries
                .iter()
                .find(|e| e.channel_id == 2 && e.message_id == 4242)
                .expect("pending edit entry must exist");
            assert_eq!(
                entry.envelope.edit_revision, 5,
                "unauthenticated u64::MAX edited_at_ms must NOT overwrite higher authenticated edit_revision"
            );
        }

        // 2. Test multi-step exponential backoff when retry #1 fails from Connecting state.
        let _ = alice.event_tx.send(ClientEvent::Disconnected("drop1".into()));
        alice.process_events();
        assert_eq!(alice.reconnect_attempts, 1);
        assert!(alice.next_reconnect_at.is_some());

        alice.next_reconnect_at = Some(Instant::now() - Duration::from_millis(10));
        alice.process_events();
        assert!(matches!(alice.session, SessionMode::Connecting(_)));
        let _ = alice.event_tx.send(ClientEvent::Disconnected("drop2".into()));
        alice.process_events();
        assert_eq!(
            alice.reconnect_attempts, 2,
            "failed reconnect from Connecting state must advance exponential backoff instead of giving up"
        );
        assert!(alice.next_reconnect_at.is_some());

        // 3. Kicked("Session replaced...") clears saved session and stops auto-reconnect cleanly.
        handle_server_frame(
            &mut alice,
            ControlServerFrame::Kicked("Session replaced by a new login.".into()),
        );
        assert!(alice.manual_disconnect);
        assert!(alice.saved_session.is_none());
        assert_eq!(alice.reconnect_attempts, 0);
        assert!(alice.next_reconnect_at.is_none());
        assert_eq!(alice.banner_message.as_ref().map(|b| b.1), Some(false));

        srv.shutdown_graceful().await;
        drop(alice);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_1_register_staging_refuses_overwrite_discards_auth_error_and_recovers_drop() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_1_reg_stage");
        let srv_dir = root.join("server");
        let mut srv = start_server(test_server_cfg(srv_dir.clone(), "V911Reg"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let srv_fp = srv.fingerprint;

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_stg",
            "Alice Stage",
            "OrigPass!9",
            None,
        )
        .await;
        let orig_fp = match alice.session {
            SessionMode::Connected(ref sa) => sa.user_identity.fingerprint(),
            _ => panic!("alice must connect"),
        };
        alice.logout();
        drop(alice);

        // 1. Accidental Create Account with existing local username MUST refuse without overwriting vault.
        let mut dup = AppController::new(Arc::clone(&rt), root.join("alice"));
        dup.server_addr_input = addr.clone();
        dup.auth_tab = AuthTab::Register;
        dup.username_input = "alice_stg".into();
        dup.display_name_input = "Accident".into();
        dup.password_input = "NewWrong!9".into();
        dup.password_confirm_input = "NewWrong!9".into();
        let dup_req = dup.build_auth_request().unwrap();
        dup.begin_connect(dup_req, false);
        pump_until(&mut dup, |a| {
            a.banner_message
                .as_ref()
                .is_some_and(|(m, is_err)| *is_err && m.contains("already exists"))
        })
        .await;
        drop(dup);

        // Original identity and password MUST still unlock and log in.
        let mut alice_ok = AppController::new(Arc::clone(&rt), root.join("alice"));
        alice_ok.server_addr_input = addr.clone();
        alice_ok.auth_tab = AuthTab::Login;
        alice_ok.username_input = "alice_stg".into();
        alice_ok.password_input = "OrigPass!9".into();
        let ok_req = alice_ok.build_auth_request().unwrap();
        alice_ok.begin_connect(ok_req, false);
        pump_until(&mut alice_ok, |a| {
            matches!(a.session, SessionMode::Connected(_))
        })
        .await;
        let restored_fp = match alice_ok.session {
            SessionMode::Connected(ref sa) => sa.user_identity.fingerprint(),
            _ => panic!(),
        };
        assert_eq!(restored_fp, orig_fp);
        alice_ok.logout();
        drop(alice_ok);

        // 2. Register with invalid invite code -> AuthError discards staged vault cleanly.
        let mut bad_bob = AppController::new(Arc::clone(&rt), root.join("alice"));
        bad_bob.server_addr_input = addr.clone();
        bad_bob.auth_tab = AuthTab::Register;
        bad_bob.username_input = "bob_bad_inv".into();
        bad_bob.display_name_input = "Bob Bad".into();
        bad_bob.password_input = "BobPass!9".into();
        bad_bob.password_confirm_input = "BobPass!9".into();
        bad_bob.invite_code_input = "INVALID-CODE-0000".into();
        let bob_req = bad_bob.build_auth_request().unwrap();
        bad_bob.begin_connect(bob_req, false);
        pump_until(&mut bad_bob, |a| {
            a.manual_disconnect && a.banner_message.as_ref().is_some_and(|(_, is_err)| *is_err)
        })
        .await;
        let st = bad_bob.trust_store.clone().unwrap();
        assert!(
            !st.has_permanent_user_vault(&addr, Some(&srv_fp), "bob_bad_inv")
                .unwrap()
        );
        assert!(
            st.load_user_vault(&addr, Some(&srv_fp), "bob_bad_inv", "BobPass!9")
                .is_err()
        );
        drop(bad_bob);

        // 3. Deferred staging promotion: `load_user_vault_with_source` MUST NOT promote staging before AuthOk.
        // If user attempts Log In for a staged-only account not yet created on the server, AuthError leaves
        // permanent empty so re-registering works cleanly without local deadlock.
        let drop_id = HybridUserIdentity::generate().unwrap();
        let (drop_spk, _) = generate_signed_prekey(&drop_id, 1, 1_700_000_000_000).unwrap();
        st.stage_new_registration(
            &addr,
            &srv_fp,
            "carol_drop",
            "CarolPass!9",
            &drop_id,
            1,
            1_700_000_000_000,
            &drop_spk,
        )
        .unwrap();
        let (recovered, src) = st
            .load_user_vault_with_source(&addr, Some(&srv_fp), "carol_drop", "CarolPass!9")
            .unwrap();
        assert_eq!(recovered.fingerprint(), drop_id.fingerprint());
        assert_eq!(src, VaultLoadSource::Staging);
        assert!(
            !st.has_permanent_user_vault(&addr, Some(&srv_fp), "carol_drop")
                .unwrap(),
            "load_user_vault_with_source must NOT promote staging prematurely"
        );
        // Attempt Log In against server where carol_drop does NOT exist -> rejected without promoting.
        drop(st);
        let mut carol_login = AppController::new(Arc::clone(&rt), root.join("alice"));
        carol_login.server_addr_input = addr.clone();
        carol_login.auth_tab = AuthTab::Login;
        carol_login.username_input = "carol_drop".into();
        carol_login.password_input = "CarolPass!9".into();
        let login_req = carol_login.build_auth_request().unwrap();
        carol_login.begin_connect(login_req, false);
        pump_until(&mut carol_login, |a| {
            a.manual_disconnect && a.banner_message.as_ref().is_some_and(|(_, is_err)| *is_err)
        })
        .await;
        let st = carol_login.trust_store.clone().unwrap();
        assert!(
            !st.has_permanent_user_vault(&addr, Some(&srv_fp), "carol_drop")
                .unwrap(),
            "failed Login must leave staged vault unpromoted so user can retry Create Account"
        );
        // Re-registering with canonical casing promotes cleanly on AuthOk and saves canonical username.
        let invite_code = srv.invite_code().unwrap();
        carol_login.auth_tab = AuthTab::Register;
        carol_login.username_input = "Carol_Drop".into();
        carol_login.display_name_input = "Carol".into();
        carol_login.password_input = "CarolPass!9".into();
        carol_login.password_confirm_input = "CarolPass!9".into();
        carol_login.invite_code_input = invite_code;
        let reg_req = carol_login.build_auth_request().unwrap();
        carol_login.begin_connect(reg_req, false);
        pump_until(&mut carol_login, |a| {
            matches!(a.session, SessionMode::Connected(_))
        })
        .await;
        assert!(
            st.has_permanent_user_vault(&addr, Some(&srv_fp), "carol_drop")
                .unwrap()
        );
        let (saved_carol, _) = st.load_last_session().unwrap().unwrap();
        assert_eq!(saved_carol.username, "Carol_Drop");
        // Exporting backup from permanent vault works; exporting staged-only account is refused.
        st.stage_new_registration(
            &addr,
            &srv_fp,
            "staged_only",
            "StagePass!9",
            &drop_id,
            1,
            1_700_000_000_000,
            &drop_spk,
        )
        .unwrap();
        assert!(
            st.export_identity_backup_from_store(
                &addr,
                Some(&srv_fp),
                "staged_only",
                "StagePass!9"
            )
            .is_err()
        );
        carol_login.logout();
        drop(carol_login);

        srv.shutdown_graceful().await;
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_1_auth_error_on_token_resume_clears_session_and_halts_reconnect() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_1_auth_err");
        let srv_dir = root.join("server");
        let mut srv = start_server(test_server_cfg(srv_dir.clone(), "V911AuthErr"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        let alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_tok",
            "Alice Tok",
            "TokPass!9",
            None,
        )
        .await;
        let uid = match alice.session {
            SessionMode::Connected(ref sa) => sa.me.id,
            _ => panic!(),
        };
        drop(alice);
        srv.shutdown_graceful().await;
        drop(srv);

        // Revoke Alice's saved session token while server is offline.
        {
            let (st, _) = ServerStorage::open(&srv_dir, "V911AuthErr".into(), 60_000).unwrap();
            st.users().revoke_user_sessions(uid).unwrap();
        }
        let mut srv = start_server(test_server_cfg(srv_dir, "V911AuthErr"))
            .await
            .unwrap();
        let new_addr = srv.tcp_addr.to_string();

        let mut resume = AppController::new(Arc::clone(&rt), root.join("alice"));
        assert!(resume.saved_session.is_some());
        if let Some((ref mut saved, _)) = resume.saved_session {
            saved.server_addr = new_addr;
        }
        resume.quick_resume_saved_session(false);
        pump_until(&mut resume, |a| {
            a.manual_disconnect && a.saved_session.is_none() && a.next_reconnect_at.is_none()
        })
        .await;
        assert_eq!(resume.reconnect_attempts, 0);
        assert!(resume.banner_message.as_ref().is_some_and(|(_, err)| *err));

        srv.shutdown_graceful().await;
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_1_imported_backup_taint_blocks_nonce_reuse_and_auto_rotates_same_id() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_1_imp_taint");
        let srv_dir = root.join("server");
        let mut srv = start_server(test_server_cfg(srv_dir.clone(), "V911Import"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let srv_fp = srv.fingerprint;

        let mut dev_a = register_controller(
            &rt,
            root.join("dev_a"),
            &addr,
            "alice_imp",
            "Alice Imp",
            "ImpPass!9",
            None,
        )
        .await;
        // Device A sends in Epoch 1 (wrapped to prekey #1) and exports .cescord-id STILL at prekey #1.
        if let SessionMode::Connected(ref mut sa) = dev_a.session {
            sa.selected_channel = 2;
            sa.ui.draft = "epoch 1 on device A".into();
            send_active_message(sa);
        }
        pump_until(&mut dev_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == 1)
        })
        .await;
        let backup_path = root.join("alice_imp.cescord-id");
        if let SessionMode::Connected(ref sa) = dev_a.session {
            let blob = sa
                .trust_store
                .as_ref()
                .unwrap()
                .export_identity_backup_from_store(&addr, Some(&srv_fp), "alice_imp", "ImpPass!9")
                .unwrap();
            fs::write(&backup_path, blob.as_slice()).unwrap();
        }
        // Cross-identity backup import MUST be rejected cleanly on Device A.
        let other_store = TofuTrustStore::open(&root.join("other_client")).unwrap();
        let other_id = HybridUserIdentity::generate().unwrap();
        let (other_spk, _) = generate_signed_prekey(&other_id, 1, 1_700_000_000_000).unwrap();
        let other_blob = cescord_crypto::auth::export_encrypted_identity_backup(
            &other_id,
            &other_spk,
            b"ImpPass!9",
        )
        .unwrap();
        let dev_a_store = match dev_a.session {
            SessionMode::Connected(ref sa) => sa.trust_store.clone().unwrap(),
            _ => panic!(),
        };
        assert!(
            dev_a_store
                .import_identity_backup_into_store(
                    &addr,
                    Some(&srv_fp),
                    "alice_imp",
                    "ImpPass!9",
                    &other_blob
                )
                .is_err(),
            "cross-identity backup import must be refused"
        );
        drop(other_store);
        dev_a.logout();
        drop(dev_a);

        // Fetch raw server Epoch 1 (wrapped to backup prekey #1).
        srv.shutdown_graceful().await;
        drop(srv);
        let srv_ep1: SignedGroupEpoch = {
            let (st, _) = ServerStorage::open(&srv_dir, "V911Import".into(), 60_000).unwrap();
            st.epochs()
                .load_specific_epochs_byte_bounded(2, &BTreeSet::from([1]), 1024 * 1024)
                .unwrap()
                .into_iter()
                .next()
                .expect("epoch 1")
        };
        let mut srv = start_server(test_server_cfg(srv_dir, "V911Import"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        // Fresh Device B imports backup #1 (server is STILL at #1!).
        let mut dev_b = AppController::new(Arc::clone(&rt), root.join("dev_b"));
        dev_b.server_addr_input = addr.clone();
        dev_b.auth_tab = AuthTab::Login;
        dev_b.username_input = "alice_imp".into();
        dev_b.password_input = "ImpPass!9".into();
        dev_b.import_identity_backup_file(&backup_path).unwrap();
        let req = dev_b.build_auth_request().unwrap();
        dev_b.begin_connect(req, false);

        // Device B MUST auto-rotate prekey #1 -> #2 even though server_spk.prekey_id == local_spk.prekey_id == 1,
        // and retain #1 inside imported_prekey_ids across its grace period.
        pump_until(&mut dev_b, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.active_prekey.as_ref().is_some_and(|p| p.prekey_id == 2) && s.e2ee.prekey_publish_confirmed)
        })
        .await;

        if let SessionMode::Connected(ref mut sb) = dev_b.session {
            assert!(!sb.e2ee.active_is_imported);
            assert!(
                sb.e2ee.imported_prekey_ids.contains(&1),
                "retired backup prekey #1 must stay tainted during grace period"
            );
            // Simulate malicious server hiding channel 2 from boot_ep and omitting pinned hash.
            sb.e2ee.session_boot_epochs.insert(2, 0);
            sb.e2ee.epoch_hashes.remove(&(2, 1));
            sb.e2ee.epoch_prev_hashes.remove(&(2, 1));
            sb.e2ee.epoch_rosters.remove(&(2, 1));
            sb.e2ee.keyring = cescord_crypto::group_keys::ChannelKeyring::new();
        }
        handle_server_frame(
            &mut dev_b,
            ControlServerFrame::GroupEpochConfirmed(srv_ep1),
        );
        if let SessionMode::Connected(ref mut sb) = dev_b.session {
            assert!(
                !sb.e2ee.keyring.has_live_sender_chain(2, 1),
                "replayed Epoch 1 wrapped to imported backup prekey #1 must NEVER arm SenderChainState"
            );
            // Verify failed fast-forward worker halts retry loop immediately.
            sb.e2ee.prekey_recovery_halted = false;
            sb.e2ee.prekey_publish_confirmed = false;
            let _ = sb
                .bg_tx
                .send(BgOpResult::PrekeyFastForwardFailed("simulated failure".into()));
        }
        dev_b.process_events();
        if let SessionMode::Connected(ref sb) = dev_b.session {
            assert!(sb.e2ee.prekey_recovery_halted);
            assert!(sb.e2ee.prekey_publish_confirmed);
        }

        srv.shutdown_graceful().await;
        drop(dev_b);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_1_concurrent_dual_logins_serialize_to_single_session() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_1_dual_login");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V911Dual"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();

        // Register Alice via AppController so her vault exists on disk.
        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_dual",
            "Alice Dual",
            "DualPass!9",
            None,
        )
        .await;
        let store = match alice.session {
            SessionMode::Connected(ref sa) => sa.trust_store.clone().unwrap(),
            _ => panic!(),
        };
        alice.logout();
        drop(alice);

        // Fire 6 parallel Login connections for the same UserId.
        let mut join_set = tokio::task::JoinSet::new();
        for _ in 0..6 {
            let a = addr.clone();
            let st = Arc::clone(&store);
            let (ev_tx, _ev_rx) = tokio::sync::mpsc::unbounded_channel();
            join_set.spawn(async move {
                connect_client(
                    &a,
                    cescord_client_core::net::AuthRequest::Login {
                        username: "alice_dual".into(),
                        password: "DualPass!9".into(),
                    },
                    Some(st),
                    false,
                    ev_tx,
                    None,
                )
                .await
            });
        }
        let mut conns = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(Ok(c)) = res {
                conns.push(c);
            }
        }
        assert!(!conns.is_empty());
        // Wait briefly for evicted tasks to clean up UDP slots.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let client_count = srv.active_client_count().await;
        let udp_count = srv.active_udp_peer_count().await;
        assert_eq!(client_count, 1, "exactly one TCP session may remain active");
        assert_eq!(udp_count, 1, "exactly one UDP peer slot may remain active");

        drop(conns);
        srv.shutdown_graceful().await;
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v9_1_2_auto_rotate_single_publish_fail_closed_import_and_manual_connect_reset() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v9_1_2_suite");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V912Suite"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let srv_fp = srv.fingerprint;

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_v912",
            "Alice V912",
            "StrongPass!9",
            None,
        )
        .await;
        let orig_fp = match alice.session {
            SessionMode::Connected(ref sa) => sa.user_identity.fingerprint(),
            _ => panic!(),
        };
        let store = match alice.session {
            SessionMode::Connected(ref sa) => sa.trust_store.clone().unwrap(),
            _ => panic!(),
        };

        // 1. Full fail-closed backup import over permanent vault with different password MUST fail and keep original intact.
        let other_id = HybridUserIdentity::generate().unwrap();
        let (other_spk, _) = generate_signed_prekey(&other_id, 1, 1_700_000_000_000).unwrap();
        let other_blob = cescord_crypto::auth::export_encrypted_identity_backup(
            &other_id,
            &other_spk,
            b"DifferentPass!9",
        )
        .unwrap();
        assert!(
            store
                .import_identity_backup_into_store(
                    &addr,
                    Some(&srv_fp),
                    "alice_v912",
                    "DifferentPass!9",
                    &other_blob,
                )
                .is_err(),
            "different-password backup import over existing permanent vault must fail closed"
        );
        assert_eq!(
            store
                .load_user_vault(&addr, Some(&srv_fp), "alice_v912", "StrongPass!9")
                .unwrap()
                .fingerprint(),
            orig_fp
        );

        // 2. Replace prekey #1 with aged prekey (older than 7d) to trigger auto-rotation on Login,
        // and confirm NO duplicate `PublishSignedPrekey` red error banner appears!
        let aged_id = store
            .load_user_vault(&addr, Some(&srv_fp), "alice_v912", "StrongPass!9")
            .unwrap();
        let aged_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - (PREKEY_AUTO_ROTATE_MS + 60_000);
        let (aged_spk, _) = generate_signed_prekey(&aged_id, 1, aged_ms).unwrap();
        store
            .save_initial_prekey(
                &addr,
                Some(&srv_fp),
                "alice_v912",
                &aged_id,
                1,
                aged_ms,
                &aged_spk,
            )
            .unwrap();
        drop(store);
        alice.logout();
        drop(alice);

        let mut alice_rot = AppController::new(Arc::clone(&rt), root.join("alice"));
        alice_rot.server_addr_input = addr.clone();
        alice_rot.auth_tab = AuthTab::Login;
        alice_rot.username_input = "alice_v912".into();
        alice_rot.password_input = "StrongPass!9".into();
        let req = alice_rot.build_auth_request().unwrap();
        alice_rot.begin_connect(req, false);
        pump_until(&mut alice_rot, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.active_prekey.as_ref().is_some_and(|p| p.prekey_id == 2) && s.e2ee.prekey_publish_confirmed)
        })
        .await;
        // Pump briefly to ensure no late ActionError from a duplicate PublishSignedPrekey arrives.
        tokio::time::sleep(Duration::from_millis(120)).await;
        alice_rot.process_events();
        assert!(
            !matches!(alice_rot.banner_message, Some((_, true))),
            "7-day auto-rotation must send PublishSignedPrekey once without ActionError banner: {:?}",
            alice_rot.banner_message
        );

        // 3. Manual connect during reconnect backoff resets `reconnect_attempts` and is NOT hijacked back into auto-reconnect.
        alice_rot.reconnect_attempts = 2;
        alice_rot.next_reconnect_at = Some(Instant::now() + Duration::from_secs(30));
        alice_rot.server_addr_input = "127.0.0.1:1".into();
        alice_rot.begin_connect(
            cescord_client_core::net::AuthRequest::Login {
                username: "alice_v912".into(),
                password: "StrongPass!9".into(),
            },
            false,
        );
        assert_eq!(alice_rot.reconnect_attempts, 0);
        let _ = alice_rot
            .event_tx
            .send(ClientEvent::Disconnected("manual fail".into()));
        alice_rot.process_events();
        assert_eq!(alice_rot.reconnect_attempts, 0);
        assert!(alice_rot.next_reconnect_at.is_none());

        // 4. Local `LoginWithToken` mismatch (wrong server_fp) clears saved_session as terminal AuthRejected.
        assert!(alice_rot.saved_session.is_some());
        if let Some((ref mut saved, _)) = alice_rot.saved_session {
            saved.server_addr = addr.clone();
            saved.username = "wrong_user".into();
        }
        alice_rot.quick_resume_saved_session(false);
        pump_until(&mut alice_rot, |a| {
            a.manual_disconnect && a.saved_session.is_none() && a.next_reconnect_at.is_none()
        })
        .await;
        assert_eq!(alice_rot.reconnect_attempts, 0);

        srv.shutdown_graceful().await;
        let _ = fs::remove_dir_all(&root);
    });
}
