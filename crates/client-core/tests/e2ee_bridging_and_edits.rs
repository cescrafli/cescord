mod common;
use cescord_client_core::core::e2ee_ctrl::{
    apply_signed_epoch, drive_paced_e2ee_queues, ingest_epoch_batch_smart,
};
use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_client_core::core::{ensure_channel_epoch, save_edited_message, send_active_message};
use cescord_client_core::net::ClientEvent;
use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_proto::{
    ControlClientFrame, ControlServerFrame, EncryptedChatMessage, MessageBody, PlainChatContent,
    SignedGroupEpoch,
};
use cescord_server::{ServerConfig, start_server};
use common::{peer_recipient, pump_until, register_controller, temp_test_root, test_server_cfg};
use std::fs;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn malicious_server_edit_substitution_row_swap_and_reply_tamper_fail() {
    let rt_owned = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );
    let rt_run = Arc::clone(&rt_owned);
    rt_run.block_on(async move {
        let root = std::env::temp_dir().join(format!(
            "cescord_msg_subst_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut srv = start_server(ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            root.join("server"),
            "MsgSubstTest".into(),
        ))
        .await
        .unwrap();
        let addr = srv.tcp_addr.to_string();

        let mut alice = AppController::new(Arc::clone(&rt_owned), root.join("alice"));
        alice.server_addr_input = addr.clone();
        alice.auth_tab = AuthTab::Register;
        alice.username_input = "alice_s".into();
        alice.display_name_input = "Alice".into();
        alice.password_input = "pw-subst-1".into();
        alice.password_confirm_input = "pw-subst-1".into();
        let auth_a = alice.build_auth_request().unwrap();
        alice.begin_connect(auth_a, None);
        pump_until(&mut alice, |a| matches!(a.session, SessionMode::Connected(_))).await;
        if let SessionMode::Connected(ref mut s) = alice.session {
            ensure_channel_epoch(s, 2, false);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1)
        })
        .await;

        // Alice sends two genuine New messages: first "Do not wire the funds!", then "Go ahead, agreed!"
        if let SessionMode::Connected(ref mut s) = alice.session {
            s.selected_channel = 2;
            s.ui.draft = "Do not wire the funds!".into();
            send_active_message(s);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Do not wire the funds!")))
        })
        .await;

        if let SessionMode::Connected(ref mut s) = alice.session {
            s.ui.draft = "Go ahead, agreed!".into();
            send_active_message(s);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Go ahead, agreed!")))
        })
        .await;

        let (msg1_id, msg2_id, forged_from_new, forged_swapped_2, forged_swapped_1) = {
            let SessionMode::Connected(ref s) = alice.session else {
                panic!()
            };
            let list = s.messages.get(&2).unwrap();
            let m1 = list.iter().find(|m| m.body == "Do not wire the funds!").unwrap();
            let m2 = list.iter().find(|m| m.body == "Go ahead, agreed!").unwrap();
            let ep = s.e2ee.keyring.active_epoch(2);
            let mut done_rx = s.e2ee.persist_done_rx.clone();
            let target_gen = s.e2ee.persist_gen;
            if target_gen > 0 {
                let _ = done_rx.wait_for(|&g| g >= target_gen).await;
            }
            let secret = s
                .trust_store
                .as_ref()
                .unwrap()
                .load_epoch_secrets_for_ids(&s.server_scope, &[(2, ep)])
                .unwrap()
                .remove(&(2, ep))
                .expect("epoch secret persisted in Archive Mode");
            let ek = cescord_crypto::group_keys::ChannelEpochKey::from_zeroizing(2, ep, secret);
            let fake_new_seq99 = seal_chat_payload(
                &ek,
                &s.user_identity,
                s.me.id,
                99,
                999_999,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Go ahead, agreed!".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let env_seq50 = seal_chat_payload(
                &ek,
                &s.user_identity,
                s.me.id,
                50,
                1000,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Original line B".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let env_seq49 = seal_chat_payload(
                &ek,
                &s.user_identity,
                s.me.id,
                49,
                1001,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Original line A".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            (m1.id, m2.id, fake_new_seq99, env_seq50, env_seq49)
        };

        // Inject malicious server `MessageEdited { message_id: msg1_id }` carrying a valid `New` payload
        // plus an unauthenticated future `edited_at_ms = u64::MAX`: valid message MUST stay untouched!
        alice
            .event_tx
            .try_send_data(
                ClientEvent::Server(ControlServerFrame::MessageEdited {
                    channel_id: 2,
                    message_id: msg1_id,
                    edited_at_ms: u64::MAX,
                    envelope: forged_from_new,
                }),
                4096,
            )
            .unwrap();
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.moderation.equivocation_alerts.is_empty())
        })
        .await;
        if let SessionMode::Connected(ref s) = alice.session {
            let m1 = s.messages[&2].iter().find(|m| m.id == msg1_id).unwrap();
            assert_eq!(m1.body, "Do not wire the funds!");
            assert!(m1.locked_notice.is_none());
            assert!(m1.edited_at_ms.is_none());
        }
        // Subsequent legitimate edit from Alice MUST still succeed cleanly after forged u64::MAX frame!
        if let SessionMode::Connected(ref mut s) = alice.session {
            save_edited_message(s, 2, msg1_id, "Edited legitimately!".into());
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == msg1_id && m.body == "Edited legitimately!" && m.locked_notice.is_none())))
        })
        .await;

        // Inject unedited row swap via `OlderMessages`: id 5000 gets seq 50, id 5001 gets seq 49 -> 5001 rejected!
        let row_first = EncryptedChatMessage {
            id: msg2_id + 5000,
            channel_id: 2,
            sender_id: 1,
            sender_name: "Alice".into(),
            sender_color: [1, 2, 3],
            timestamp_unix_ms: 1000,
            edited_at_ms: None,
            pinned: false,
            payload: MessageBody::E2ee(forged_swapped_2),
            reactions: vec![],
        };
        let row_second = EncryptedChatMessage {
            id: msg2_id + 5001,
            channel_id: 2,
            sender_id: 1,
            sender_name: "Alice".into(),
            sender_color: [1, 2, 3],
            timestamp_unix_ms: 1001,
            edited_at_ms: None,
            pinned: false,
            payload: MessageBody::E2ee(forged_swapped_1),
            reactions: vec![],
        };
        alice
            .event_tx
            .try_send_data(
                ClientEvent::Server(ControlServerFrame::OlderMessages {
                    channel_id: 2,
                    epochs: Vec::new(),
                    messages: vec![row_first, row_second],
                }),
                4096,
            )
            .unwrap();
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == msg2_id + 5001 && m.locked_notice.as_deref().is_some_and(|n| n.contains("sequence ordering")))))
        })
        .await;

        srv.shutdown_graceful().await;
        drop(alice);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn post_restart_epoch_hydration_kick_rotation_iterative_chain_and_stall_guard() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt_owned = Arc::new(rt);

    rt_owned.block_on(async {
        let root = temp_test_root("restart_hydration_and_iter");
        let srv_dir = root.join("srv");
        let cfg = ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            srv_dir,
            "Restart Lab".into(),
        );
        let mut srv = start_server(cfg).await.unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_r".into();
        owner.password_input = "pw-owner-1".into();
        owner.password_confirm_input = "pw-owner-1".into();
        let req_o = owner.build_auth_request().unwrap();
        owner.begin_connect(req_o, None);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut peer = AppController::new(Arc::clone(&rt_owned), root.join("peer"));
        peer.server_addr_input = addr.clone();
        peer.auth_tab = AuthTab::Register;
        peer.username_input = "peer_r".into();
        peer.password_input = "pw-peer-1".into();
        peer.password_confirm_input = "pw-peer-1".into();
        peer.invite_code_input = invite.clone();
        let req_p = peer.build_auth_request().unwrap();
        peer.begin_connect(req_p, None);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut bad_user = AppController::new(Arc::clone(&rt_owned), root.join("bad_u"));
        bad_user.server_addr_input = addr.clone();
        bad_user.auth_tab = AuthTab::Register;
        bad_user.username_input = "bad_r".into();
        bad_user.password_input = "pw-bad-1".into();
        bad_user.password_confirm_input = "pw-bad-1".into();
        bad_user.invite_code_input = invite;
        let req_b = bad_user.build_auth_request().unwrap();
        bad_user.begin_connect(req_b, None);
        pump_until(&mut bad_user, |a| matches!(a.session, SessionMode::Connected(_))).await;

        // Owner waits until peer & bad_user bundles are synced before activating shared epochs on ch 2 & ch 3.
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3
                        && s.e2ee.peer_trust.get_verified_keys(2).is_ok()
                        && s.e2ee.peer_trust.get_verified_keys(3).is_ok()
            )
        })
        .await;
        let ch3 = 3u64;
        if let SessionMode::Connected(ref mut so) = owner.session {
            ensure_channel_epoch(so, 2, false);
            ensure_channel_epoch(so, ch3, false);
        }
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(2) >= 1
                        && s.e2ee.keyring.active_epoch(ch3) >= 1
                        && s.e2ee.epoch_rosters
                            .get(&(2, s.e2ee.keyring.active_epoch(2)))
                            .is_some_and(|r| r.contains(&3))
                        && s.e2ee.epoch_rosters
                            .get(&(ch3, s.e2ee.keyring.active_epoch(ch3)))
                            .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        let (ep2_pre_kick, ep3_pre_kick) = match &owner.session {
            SessionMode::Connected(s) => (s.e2ee.keyring.active_epoch(2), s.e2ee.keyring.active_epoch(ch3)),
            _ => unreachable!(),
        };
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.epoch_rosters.contains_key(&(ch3, ep3_pre_kick))
                        && s.e2ee.epoch_rosters.contains_key(&(2, ep2_pre_kick))
            )
        })
        .await;

        // Simulate full client restart (`owner_re`) reusing the same client trust DB where `epoch_hashes`
        // already has `(ch3, ep3_pre_kick)` persisted!
        drop(owner);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut owner_re = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner_re.server_addr_input = addr.clone();
        owner_re.auth_tab = AuthTab::Login;
        owner_re.username_input = "owner_r".into();
        owner_re.password_input = "pw-owner-1".into();
        let req_re = owner_re.build_auth_request().unwrap();
        owner_re.begin_connect(req_re, None);

        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.epoch_rosters.contains_key(&(ch3, ep3_pre_kick))
                        && s.e2ee.keyring.active_epoch(ch3) >= ep3_pre_kick
                        && s.e2ee.keyring.active_epoch(2) >= ep2_pre_kick
            )
        })
        .await;

        if let SessionMode::Connected(ref s) = owner_re.session {
            assert!(
                s.e2ee.epoch_rosters.contains_key(&(ch3, ep3_pre_kick)),
                "Post-restart client MUST hydrate non-active channel epoch_rosters even when epoch_hashes already persisted it"
            );
        } else {
            panic!();
        }

        // Kick `bad_r` AFTER restart & verify BOTH `ch2` and non-active channel `ch3` rotate cleanly!
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            s.conn.send(ControlClientFrame::KickUser {
                user_id: 3,
                reason: "restart rotation test".into(),
            });
        }
        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(ch3) > ep3_pre_kick
                        && s.e2ee.keyring.active_epoch(2) > ep2_pre_kick
            )
        })
        .await;

        // Iterative 420-epoch pending chain drain (no recursion / stack overflow on Windows 1 MiB stack)
        // + stalled empty ChannelEpochs stopping infinite retry storms.
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            let synthetic_ch = 999u64;
            s.channels.push(cescord_proto::ChannelInfo {
                id: synthetic_ch,
                guild_id: 1,
                category: "TEXT CHANNELS".into(),
                name: "synthetic-420".into(),
                kind: cescord_proto::ChannelKind::Text,
                topic: String::new(),
                dm_participants: None,
            });
            let mut prev_h = [0u8; 32];
            let recips = vec![peer_recipient(s, s.me.id)];
            let mut chain = Vec::with_capacity(420);
            for ep in 1..=420u64 {
                let (_, prop) = create_epoch_proposal(
                    &s.user_identity,
                    s.me.id,
                    synthetic_ch,
                    ep - 1,
                    prev_h,
                    ep,
                    &recips,
                )
                .unwrap();
                prev_h = group_proposal_hash(&prop);
                chain.push(SignedGroupEpoch {
                    proposal: prop,
                    confirmed_at_ms: ep,
                });
            }
            for item in chain.iter().skip(1) {
                apply_signed_epoch(s, item, false);
            }
            assert!(s.e2ee.pending_epochs.len() >= 400);
            apply_signed_epoch(s, &chain[0], false);
            assert_eq!(
                s.e2ee.keyring.active_epoch(synthetic_ch),
                420,
                "All 420 chained pending epochs must drain iteratively without stack overflow"
            );

            // Empty `ChannelEpochs` for an unresolved channel marks `stalled_epoch_bridges` so `drive_paced_e2ee_queues` stops retrying.
            let stalled_ch = 888u64;
            s.e2ee.pending_epochs.insert((stalled_ch, 5), chain[4].clone());
        }
        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::ChannelEpochs {
                channel_id: 888,
                epochs: Vec::new(),
            },
        );
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            s.e2ee.last_epoch_sync_req.clear();
            s.e2ee.queued_epoch_syncs.clear();
            drive_paced_e2ee_queues(s);
            assert!(
                !s.e2ee.queued_epoch_syncs.iter().any(|&(c, _)| c == 888),
                "Empty ChannelEpochs bridge must not keep queueing infinite 1 Hz retries"
            );
        }

        srv.shutdown_graceful().await;
        drop(owner_re);
        drop(peer);
        drop(bad_user);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v8_edit_revision_rollback_across_older_messages_and_ingest_batch_underflow_immunity() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v8_edit_rollback_and_underflow");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V8EditRollback"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_ed",
            "Alice Ed",
            "pw-edit-v8-1",
            None,
        )
        .await;
        let mut bob = register_controller(
            &rt,
            root.join("bob"),
            &addr,
            "bob_ed",
            "Bob Ed",
            "pw-edit-v8-2",
            Some(&invite),
        )
        .await;

        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.users.len() >= 2 && s.e2ee.peer_trust.get_verified_prekey(2).is_ok())
        })
        .await;
        if let SessionMode::Connected(ref mut sa) = alice.session {
            ensure_channel_epoch(sa, 2, false);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.epoch_rosters.get(&(2, s.e2ee.keyring.active_epoch(2))).is_some_and(|r| r.contains(&2)))
        })
        .await;
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1)
        })
        .await;

        if let SessionMode::Connected(ref mut sa) = alice.session {
            sa.selected_channel = 2;
            sa.ui.draft = "Original Text".into();
            send_active_message(sa);
        }
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Original Text")))
        })
        .await;

        let mid = match &bob.session {
            SessionMode::Connected(s) => s.messages[&2].iter().find(|m| m.body == "Original Text").unwrap().id,
            _ => panic!(),
        };
        if let SessionMode::Connected(ref mut sa) = alice.session {
            save_edited_message(sa, 2, mid, "First Edit".into());
        }
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == mid && m.body == "First Edit" && m.edit_revision == 1)))
        })
        .await;
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == mid && m.body == "First Edit" && m.edit_revision == 1)))
        })
        .await;

        if let SessionMode::Connected(ref mut sa) = alice.session {
            save_edited_message(sa, 2, mid, "Second Final Edit".into());
        }
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == mid && m.body == "Second Final Edit" && m.edit_revision == 2)))
        })
        .await;

        // Build older/tampered edit envelopes for the same `mid` before Bob restarts.
        let (ek, alice_id, ts_v2, env_orig_new, env_rev1, env_tampered_ts, epoch_50) = {
            let SessionMode::Connected(ref sa) = alice.session else {
                panic!()
            };
            let ep = sa.e2ee.keyring.active_epoch(2);
            let mut done_rx = sa.e2ee.persist_done_rx.clone();
            let target_gen = sa.e2ee.persist_gen;
            if target_gen > 0 {
                let _ = done_rx.wait_for(|&g| g >= target_gen).await;
            }
            let secret = sa
                .trust_store
                .as_ref()
                .unwrap()
                .load_epoch_secrets_for_ids(&sa.server_scope, &[(2, ep)])
                .unwrap()
                .remove(&(2, ep))
                .expect("epoch secret persisted in Archive Mode");
            let ek = cescord_crypto::group_keys::ChannelEpochKey::from_zeroizing(2, ep, secret);
            let ts_v2 = match &bob.session {
                SessionMode::Connected(sb) => sb.history.edit_revisions[&(2, mid)].1,
                _ => panic!(),
            };
            let env_orig_new = seal_chat_payload(
                &ek,
                &sa.user_identity,
                1,
                90,
                500,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Rollback to Original!".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let env_rev1 = seal_chat_payload(
                &ek,
                &sa.user_identity,
                1,
                91,
                ts_v2.saturating_sub(1),
                ChatOpContext::Edit {
                    message_id: mid,
                    edit_revision: 1,
                },
                &PlainChatContent {
                    body: "Rollback ke Edit v1!".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let env_tampered_ts = seal_chat_payload(
                &ek,
                &sa.user_identity,
                1,
                92,
                ts_v2.saturating_add(77_777),
                ChatOpContext::Edit {
                    message_id: mid,
                    edit_revision: 2,
                },
                &PlainChatContent {
                    body: "Forged at revision 2!".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let (_, prop_50) = create_epoch_proposal(
                &sa.user_identity,
                1,
                777,
                49,
                [0x55; 32],
                50,
                &[peer_recipient(sa, 1)],
            )
            .unwrap();
            (
                ek,
                sa.me.id,
                ts_v2,
                env_orig_new,
                env_rev1,
                env_tampered_ts,
                SignedGroupEpoch {
                    proposal: prop_50,
                    confirmed_at_ms: 50,
                },
            )
        };
        let _ = (ek, alice_id);

        // Restart Bob so `MESSAGE_EDIT_LEDGER_TABLE` must defend across cold sessions.
        drop(bob);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut bob_re = AppController::new(Arc::clone(&rt), root.join("bob"));
        bob_re.server_addr_input = addr.clone();
        bob_re.auth_tab = AuthTab::Login;
        bob_re.username_input = "bob_ed".into();
        bob_re.password_input = "pw-edit-v8-2".into();
        let req_re = bob_re.build_auth_request().unwrap();
        bob_re.begin_connect(req_re, None);
        pump_until(&mut bob_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.history.edit_revisions.get(&(2, mid)) == Some(&(2, ts_v2))
                && s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == mid && m.body == "Second Final Edit")))
        })
        .await;

        // Inject rollback rows via `OlderMessages` & verify ledger blocks all 3 downgrades/equivocations!
        let make_row = |edited_at_ms, payload| EncryptedChatMessage {
            id: mid,
            channel_id: 2,
            sender_id: 1,
            sender_name: "Alice Ed".into(),
            sender_color: [1, 2, 3],
            timestamp_unix_ms: 1000,
            edited_at_ms,
            pinned: false,
            payload: MessageBody::E2ee(payload),
            reactions: vec![],
        };
        for rollback_row in [
            make_row(None, env_orig_new),
            make_row(Some(ts_v2.saturating_sub(1)), env_rev1),
            make_row(Some(ts_v2.saturating_add(77_777)), env_tampered_ts),
        ] {
            bob_re
                .event_tx
                .try_send_data(
                    ClientEvent::Server(ControlServerFrame::OlderMessages {
                        channel_id: 2,
                        epochs: Vec::new(),
                        messages: vec![rollback_row],
                    }),
                    4096,
                )
                .unwrap();
        }
        pump_until(&mut bob_re, |_| true).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = bob_re.process_events();

        if let SessionMode::Connected(ref mut sb) = bob_re.session {
            let final_m = sb.messages[&2].iter().find(|m| m.id == mid).unwrap();
            assert_eq!(
                final_m.body, "Second Final Edit",
                "Persisted MESSAGE_EDIT_LEDGER_TABLE MUST block OlderMessages edit rollback across restarts!"
            );
            assert_eq!(final_m.edit_revision, 2);

            // Also verify malicious `last.proposal.new_epoch (50) < start (100)` does NOT underflow/panic!
            sb.e2ee.epoch_hashes.insert((777, 200), [0x88; 32]);
            ingest_epoch_batch_smart(sb, 777, &[epoch_50], false, Some(100));
        } else {
            panic!();
        }

        srv.shutdown_graceful().await;
        drop(alice);
        drop(bob_re);
        let _ = fs::remove_dir_all(&root);
    });
}
