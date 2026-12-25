mod common;

use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_client_core::core::{
    rotate_my_signed_prekey_now, send_active_message, switch_text_or_dm_channel,
};
use cescord_client_core::net::ClientEvent;
use cescord_crypto::group_keys::group_proposal_hash;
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
