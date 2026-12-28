mod common;
use cescord_client_core::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord_client_core::core::chat_ctrl::decrypt_edit_into_message;
use cescord_client_core::core::e2ee_ctrl::drive_paced_e2ee_queues;
use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_client_core::core::transfer_ctrl::detect_mime;
use cescord_client_core::core::{ensure_channel_epoch, join_voice_channel, send_active_message};
use cescord_client_core::net::AuthRequest;
use cescord_client_core::store::migrations::{
    CLIENT_META_TABLE, CLIENT_SCHEMA_VERSION, EPOCH_CHAIN_V6_TABLE, TRUSTED_PEERS_TABLE,
    TRUSTED_SERVERS_TABLE, VERIFIED_SAFETY_TABLE,
};
use cescord_client_core::store::{EpochPersistRecord, TofuTrustStore, fp_scope_key};
use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
use cescord_crypto::group_keys::create_epoch_proposal;
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{
    ControlClientFrame, ControlServerFrame, EncryptedChatMessage, MessageBody, PlainChatContent,
    SecretToken, VoicePayloadKind,
};
use cescord_server::{ServerConfig, start_server};
use common::{peer_recipient, pump_until, temp_test_root};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

#[test]
fn wakeup_voice_sink_bypass_auth_zeroize_save_queue_and_monotonic_edits() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt_owned = Arc::new(rt);

    rt_owned.block_on(async {
        let root = temp_test_root("wakeup_voice_save_edit");
        let srv_dir = root.join("srv");
        let cfg = ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            srv_dir,
            "Wakeup & Audio Lab".into(),
        );
        let mut srv = start_server(cfg).await.unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        // 1. AuthRequest::Debug redacts credentials & `pending_auth` clears after AuthError/AuthOk/logout.
        let dbg_req = format!(
            "{:?}",
            AuthRequest::Login {
                username: "alice_w".into(),
                password: "super-secret-password-999".into(),
            }
        );
        assert!(dbg_req.contains("[REDACTED]"));
        assert!(!dbg_req.contains("super-secret-password-999"));
        assert_eq!(detect_mime("sticker.webp"), "application/octet-stream");

        let mut app1 = AppController::new(Arc::clone(&rt_owned), root.join("c1"));
        app1.server_addr_input = addr.clone();
        app1.auth_tab = AuthTab::Login;
        app1.username_input = "nonexistent_duck".into();
        app1.password_input = "wrong-pw-123".into();
        let bad_req = app1.build_auth_request().unwrap();
        app1.begin_connect(bad_req, None);
        assert!(app1.pending_auth.is_some());
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Disconnected) && a.banner_message.is_some()
        })
        .await;
        assert!(
            app1.pending_auth.is_none(),
            "pending_auth must be cleared when authentication fails or disconnects"
        );

        let wake1 = Arc::new(AtomicUsize::new(0));
        let wake1_c = Arc::clone(&wake1);
        app1.install_wakeup_callback(Arc::new(move || {
            wake1_c.fetch_add(1, Ordering::Relaxed);
        }));

        app1.auth_tab = AuthTab::Register;
        app1.username_input = "alice_w".into();
        app1.password_input = "alice-pass-1".into();
        app1.password_confirm_input = "alice-pass-1".into();
        let req1 = app1.build_auth_request().unwrap();
        app1.begin_connect(req1, None);
        pump_until(&mut app1, |a| matches!(a.session, SessionMode::Connected(_))).await;
        assert!(
            app1.pending_auth.is_none(),
            "pending_auth must be wiped immediately after AuthOk"
        );
        assert!(
            wake1.load(Ordering::Relaxed) >= 1,
            "TCP connection events must invoke WakeupSlot"
        );

        let mut app2 = AppController::new(Arc::clone(&rt_owned), root.join("c2"));
        let wake2 = Arc::new(AtomicUsize::new(0));
        let wake2_c = Arc::clone(&wake2);
        app2.install_wakeup_callback(Arc::new(move || {
            wake2_c.fetch_add(1, Ordering::Relaxed);
        }));
        app2.server_addr_input = addr.clone();
        app2.auth_tab = AuthTab::Register;
        app2.username_input = "bob_w".into();
        app2.password_input = "bob-pass-1".into();
        app2.password_confirm_input = "bob-pass-1".into();
        app2.invite_code_input = invite;
        let req2 = app2.build_auth_request().unwrap();
        app2.begin_connect(req2, None);
        pump_until(&mut app2, |a| matches!(a.session, SessionMode::Connected(_))).await;
        assert!(app2.pending_auth.is_none());

        // 2. TCP Wakeup notification when peer sends a message without polling UI first.
        pump_until(&mut app1, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 2 && s.e2ee.peer_trust.get_verified_keys(2).is_ok()
            )
        })
        .await;
        if let SessionMode::Connected(ref mut s1) = app1.session {
            ensure_channel_epoch(s1, 2, false);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.epoch_rosters.get(&(2, s.e2ee.keyring.active_epoch(2))).is_some_and(|r| r.contains(&2)))
        })
        .await;
        let ch2_shared_ep = match &app1.session {
            SessionMode::Connected(s) => s.e2ee.keyring.active_epoch(2),
            _ => unreachable!(),
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= ch2_shared_ep)
        })
        .await;
        let before_tcp_wake = wake2.load(Ordering::Relaxed);
        if let SessionMode::Connected(ref mut s1) = app1.session {
            s1.ui.draft = "Ping membangunkan GUI".into();
            send_active_message(s1);
        }
        let wake_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < wake_deadline {
            if wake2.load(Ordering::Relaxed) > before_tcp_wake {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            wake2.load(Ordering::Relaxed) > before_tcp_wake,
            "tcp_rx_task MUST wake the egui loop immediately when chat messages arrive"
        );
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| !v.is_empty()))
        })
        .await;

        // 3. Real-time UDP voice reaches VoiceEngine WITHOUT calling `app2.process_events()`!
        if let SessionMode::Connected(ref mut s1) = app1.session {
            join_voice_channel(s1, 5);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(5) >= 1)
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(5) >= 1)
        })
        .await;
        if let SessionMode::Connected(ref mut s2) = app2.session {
            join_voice_channel(s2, 5);
            // Simulate user clicking "Back to Text Chat" while staying in voice!
            s2.ui.show_voice_stage = false;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let before_udp_wake = wake2.load(Ordering::Relaxed);
        if let SessionMode::Connected(ref s1) = app1.session {
            let mut adpcm = AdpcmEncoder::default();
            let pcm: Vec<i16> = (0..VOICE_FRAME_SAMPLES)
                .map(|i| ((i * 300) % 10_000) as i16)
                .collect();
            let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm);
            s1.conn.send_voice(VoicePayloadKind::AdpcmFrame {
                sample_rate: VOICE_SAMPLE_RATE,
                pred_sample,
                step_index,
                data,
            });
        }
        let voice_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut heard_directly = false;
        let mut woke_ui = false;
        while tokio::time::Instant::now() < voice_deadline {
            // Deliberately DO NOT call `app2.process_events()` here!
            if let SessionMode::Connected(ref s2) = app2.session
                && s2.voice.as_ref().is_some_and(|v| v.is_user_speaking(1))
            {
                heard_directly = true;
            }
            if wake2.load(Ordering::Relaxed) > before_udp_wake {
                woke_ui = true;
            }
            if heard_directly && woke_ui {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            heard_directly,
            "UDP voice must bypass egui process_events() and reach VoiceEngine mixer directly"
        );
        assert!(
            woke_ui,
            "UDP audio arrival must wake UI speaking indicator cleanly"
        );

        // 4. Corrupt PNG undecodable_images guard & multi-file Save dialog preservation + monotonic edits.
        let p_bad = root.join("corrupt.png");
        let p_bin1 = root.join("a.bin");
        let p_bin2 = root.join("b.bin");
        fs::write(&p_bad, b"NOT_A_REAL_PNG_HEADER_60FPS_LOOP_TEST").unwrap();
        fs::write(&p_bin1, vec![0x41u8; 4096]).unwrap();
        fs::write(&p_bin2, vec![0x42u8; 4096]).unwrap();
        for (path, label) in [(&p_bad, "corrupt"), (&p_bin1, "bin1"), (&p_bin2, "bin2")] {
            if let SessionMode::Connected(ref mut s1) = app1.session {
                cescord_client_core::core::upload_file_for_session(s1, path);
            }
            pump_until(&mut app1, |a| {
                matches!(a.session, SessionMode::Connected(ref s) if s.pending_attachment_for_active().is_some())
            })
            .await;
            if let SessionMode::Connected(ref mut s1) = app1.session {
                s1.ui.draft = format!("attachment {label}");
                send_active_message(s1);
            }
        }
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().filter(|m| m.attachment.is_some()).count() == 3))
        })
        .await;

        let (bad_hash, h1, h2, target_mid, ep2_key, s1_uid) = {
            let SessionMode::Connected(ref s2) = app2.session else {
                panic!();
            };
            let msgs = s2.messages.get(&2).unwrap();
            let hashes: Vec<[u8; 32]> = msgs
                .iter()
                .filter_map(|m| m.attachment.as_ref().map(|a| a.meta.hash))
                .collect();
            assert_eq!(hashes.len(), 3);
            let mid = msgs
                .iter()
                .find(|m| m.sender_id == 1 && m.attachment.is_some())
                .unwrap()
                .id;
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!();
            };
            let ep = s1.e2ee.keyring.active_epoch(2);
            let mut done_rx = s1.e2ee.persist_done_rx.clone();
            let target_gen = s1.e2ee.persist_gen;
            if target_gen > 0 {
                let _ = done_rx.wait_for(|&g| g >= target_gen).await;
            }
            let secret = s1
                .trust_store
                .as_ref()
                .unwrap()
                .load_epoch_secrets_for_ids(&s1.server_scope, &[(2, ep)])
                .unwrap()
                .remove(&(2, ep))
                .expect("persisted epoch secret");
            let ek = cescord_crypto::group_keys::ChannelEpochKey::from_zeroizing(2, ep, secret);
            (hashes[0], hashes[1], hashes[2], mid, ek, s1.me.id)
        };

        let mut total_saves = Vec::new();
        if let SessionMode::Connected(ref mut s2) = app2.session {
            assert_eq!(s1_uid, 1);
            s2.ensure_inline_image_ready(bad_hash);
            s2.request_attachment_download(h1, true);
            s2.request_attachment_download(h2, true);
        }
        let dl_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < dl_deadline {
            let (_imgs, saves) = app2.process_events();
            total_saves.extend(saves);
            if total_saves.len() == 2
                && matches!(app2.session, SessionMode::Connected(ref s) if s.transfers.undecodable_images.contains(&bad_hash))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            total_saves.len(),
            2,
            "Sequential Save clicks must BOTH emit save dialogs without cancelling the first"
        );
        if let SessionMode::Connected(ref mut s2) = app2.session {
            assert!(
                s2.transfers.undecodable_images.contains(&bad_hash),
                "Corrupt PNG must be recorded in undecodable_images"
            );
            s2.ensure_inline_image_ready(bad_hash);
            assert!(
                !s2.transfers.decoding_images.contains_key(&bad_hash),
                "Repeated ensure_inline_image_ready must NOT re-decode corrupt PNG every frame"
            );

            // Monotonic edit ordering: newer edit_ms=2000 cannot be overwritten by older edit_ms=1000.
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!();
            };
            let new_edit = seal_chat_payload(
                &ep2_key,
                &s1.user_identity,
                s1_uid,
                200,
                2000,
                ChatOpContext::Edit {
                    message_id: target_mid,
                    edit_revision: 2,
                },
                &PlainChatContent {
                    body: "Latest Version".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let old_edit = seal_chat_payload(
                &ep2_key,
                &s1.user_identity,
                s1_uid,
                201,
                1000,
                ChatOpContext::Edit {
                    message_id: target_mid,
                    edit_revision: 1,
                },
                &PlainChatContent {
                    body: "Older Version".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            decrypt_edit_into_message(s2, 2, target_mid, 2000, new_edit);
            decrypt_edit_into_message(s2, 2, target_mid, 1000, old_edit);
            let target = s2
                .messages
                .get(&2)
                .unwrap()
                .iter()
                .find(|m| m.id == target_mid)
                .unwrap();
            assert_eq!(target.body, "Latest Version");
            assert_eq!(target.edited_at_ms, Some(2000));
        }

        app2.logout();
        assert!(app2.pending_auth.is_none());
        assert!(app2.tofu_conflict.is_none());

        srv.shutdown_graceful().await;
        drop(app1);
        drop(app2);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn post_kick_send_gate_unhydrated_restart_kick_bridge_and_decrypt_save() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt_owned = Arc::new(rt);

    rt_owned.block_on(async {
        let root = temp_test_root("kick_gate_bridge_save");
        let srv_dir = root.join("srv");
        let cfg = ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            srv_dir,
            "Gate & Bridge Lab".into(),
        );
        let mut srv = start_server(cfg).await.unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        // 1. Register Owner (uid=1) & Peer (uid=2), sync ch 3 so roster is ONLY {1, 2}.
        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_g".into();
        owner.password_input = "pw-owner-1".into();
        owner.password_confirm_input = "pw-owner-1".into();
        let r_o = owner.build_auth_request().unwrap();
        owner.begin_connect(r_o, None);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut peer = AppController::new(Arc::clone(&rt_owned), root.join("peer"));
        peer.server_addr_input = addr.clone();
        peer.auth_tab = AuthTab::Register;
        peer.username_input = "peer_g".into();
        peer.password_input = "pw-peer-1".into();
        peer.password_confirm_input = "pw-peer-1".into();
        peer.invite_code_input = invite.clone();
        let r_p = peer.build_auth_request().unwrap();
        peer.begin_connect(r_p, None);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 2 && s.e2ee.peer_trust.get_verified_keys(2).is_ok()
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
                    if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.keyring.active_epoch(ch3) >= 1
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.keyring.active_epoch(ch3) >= 1
            )
        })
        .await;

        // 2. Register Newcomer (uid=3) WITHOUT ever rotating ch 3 for uid=3!
        let mut newcomer = AppController::new(Arc::clone(&rt_owned), root.join("newc"));
        newcomer.server_addr_input = addr.clone();
        newcomer.auth_tab = AuthTab::Register;
        newcomer.username_input = "newcomer_g".into();
        newcomer.password_input = "pw-newc-1".into();
        newcomer.password_confirm_input = "pw-newc-1".into();
        newcomer.invite_code_input = invite;
        let r_n = newcomer.build_auth_request().unwrap();
        newcomer.begin_connect(r_n, None);
        pump_until(&mut newcomer, |a| {
            matches!(a.session, SessionMode::Connected(_))
        })
        .await;

        // Rotate ch 2 to include Newcomer, leaving ch 3 strictly at roster {1, 2}.
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3 && s.e2ee.peer_trust.get_verified_keys(3).is_ok()
            )
        })
        .await;
        if let SessionMode::Connected(ref mut so) = owner.session {
            ensure_channel_epoch(so, 2, true);
        }
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.epoch_rosters
                        .get(&(2, s.e2ee.keyring.active_epoch(2)))
                        .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.epoch_rosters
                        .get(&(2, s.e2ee.keyring.active_epoch(2)))
                        .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        let ch2_pre_kick = match &owner.session {
            SessionMode::Connected(s) => s.e2ee.keyring.active_epoch(2),
            _ => unreachable!(),
        };
        let ch3_ep = match &owner.session {
            SessionMode::Connected(s) => s.e2ee.keyring.active_epoch(ch3),
            _ => unreachable!(),
        };

        // 3. Scenario A: On Peer (non-rotator), MemberKicked puts ch 2 into `pending_kick_rotations`.
        // Calling `send_active_message` & `flush_pending_messages` MUST queue locally instead of sealing with pre-kick key!
        handle_server_frame(
            &mut peer,
            ControlServerFrame::MemberKicked {
                user_id: 3,
                reason: "kick test".into(),
            },
        );
        if let SessionMode::Connected(ref mut sp) = peer.session {
            assert!(
                !sp.e2ee.keyring.is_epoch_allowed_live(2, ch2_pre_kick),
                "Pre-kick epoch must be blocked immediately"
            );
            assert!(
                !ensure_channel_epoch(sp, 2, false),
                "ensure_channel_epoch MUST return false while post-kick epoch is still pending"
            );
            sp.ui.draft = "Safe message after rotation".into();
            send_active_message(sp);
            cescord_client_core::core::chat_ctrl::flush_pending_messages(sp, 2);
            assert_eq!(
                sp.history.pending_outgoing.get(&2).map(|v| v.len()).unwrap_or(0),
                1,
                "Message queued during post-kick rotation window MUST wait in pending_outgoing (never seal with pre-kick key)"
            );
        } else {
            panic!();
        }

        // Now Owner actually kicks uid=3 on server -> Owner rotates ch 2 -> Peer flushes on post-kick epoch cleanly!
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.conn.send(ControlClientFrame::KickUser {
                user_id: 3,
                reason: "kick gate test".into(),
            });
        }
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) > ch2_pre_kick
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(2) > ch2_pre_kick
                        && s.history.pending_outgoing.get(&2).is_none_or(|v| v.is_empty())
                        && s.messages
                            .get(&2)
                            .is_some_and(|v| v.iter().any(|m| m.body == "Safe message after rotation" && m.locked_notice.is_none()))
            )
        })
        .await;
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.messages
                        .get(&2)
                        .is_some_and(|v| v.iter().any(|m| m.body == "Safe message after rotation" && m.locked_notice.is_none()))
            )
        })
        .await;

        // 4. Scenario B: Simulate Owner restarting cleanly (`epoch_rosters[ch3]` empty, `known_server_epochs[ch3] == ch3_ep`),
        // AND receiving `MemberKicked(3)` BEFORE `ch3` finishes syncing!
        // Because `uid=3` was NEVER in ch3 roster, `owner_re` MUST NOT lock out ch3 at `min_live_epoch = ch3_ep + 1`.
        drop(owner);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut owner_re = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner_re.server_addr_input = addr.clone();
        owner_re.auth_tab = AuthTab::Login;
        owner_re.username_input = "owner_g".into();
        owner_re.password_input = "pw-owner-1".into();
        let req_re = owner_re.build_auth_request().unwrap();
        owner_re.begin_connect(req_re, None);

        // Wait only until AuthOk arrives (ch3 is queued, NOT synced yet!).
        pump_until(&mut owner_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.e2ee.epoch_rosters.contains_key(&(ch3, ch3_ep)))
        })
        .await;

        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::MemberKicked {
                user_id: 3,
                reason: "kick test".into(),
            },
        );
        if let SessionMode::Connected(ref s) = owner_re.session {
            assert!(
                s.e2ee.keyring.is_epoch_allowed_live(ch3, ch3_ep),
                "Must NOT blindly raise min_live_epoch for unhydrated ch3 before inspecting its roster"
            );
        }

        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.epoch_rosters.contains_key(&(ch3, ch3_ep))
                        && !s.e2ee.pending_kick_rotations.contains_key(&ch3)
                        && s.e2ee.keyring.is_epoch_allowed_live(ch3, ch3_ep)
            )
        })
        .await;

        if let SessionMode::Connected(ref mut so) = owner_re.session {
            so.selected_channel = ch3;
            so.ui.draft = "Ch3 bebas lockout!".into();
            send_active_message(so);
        }
        // Post-restart cold-hydrated ch3 lacks SenderChainState until owner_re auto-rotates,
        // so pump owner_re until its proposal is confirmed & flushed, then pump peer to receive it.
        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(ch3) > ch3_ep
                        && s.history.pending_outgoing.get(&ch3).is_none_or(|v| v.is_empty())
                        && s.messages.get(&ch3).is_some_and(|v| v.iter().any(|m| m.body == "Ch3 bebas lockout!" && m.locked_notice.is_none()))
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.messages.get(&ch3).is_some_and(|v| v.iter().any(|m| m.body == "Ch3 bebas lockout!" && m.locked_notice.is_none()))
            )
        })
        .await;

        // 5. MEDIUM + LOW #2 tests:
        //    - `OlderMessages` with empty epochs (SystemNotice page) MUST NOT kill active bridge.
        //    - `OlderMessages` with empty messages marks `history_exhausted_channels`.
        //    - Silent server re-queues stop at `MAX_BRIDGE_STALLS = 3`.
        //    - Save click inside `decrypting_attachments` avoids duplicate download & emits save dialog on finish.
        if let SessionMode::Connected(ref mut so) = owner_re.session {
            let synthetic_ch = 777u64;
            let ep_item = cescord_proto::SignedGroupEpoch {
                proposal: create_epoch_proposal(
                    &so.user_identity,
                    so.me.id,
                    synthetic_ch,
                    4,
                    [0x11; 32],
                    5,
                    &[peer_recipient(so, so.me.id)],
                )
                .unwrap()
                .1,
                confirmed_at_ms: 5,
            };
            so.e2ee.pending_epochs.insert((synthetic_ch, 5), ep_item);
            let h_dec = [0xABu8; 32];
            so.transfers.decrypting_attachments.insert(h_dec, std::time::Instant::now());
            so.transfers.download_queue.clear();
            so.request_attachment_download(h_dec, true);
            assert!(
                so.transfers.download_queue.is_empty(),
                "Save click while decrypting_attachments active MUST NOT enqueue a duplicate download"
            );
            let mut imgs = Vec::new();
            let mut saves = Vec::new();
            let mut errs = Vec::new();
            cescord_client_core::core::transfer_ctrl::handle_bg_op_result(
                so,
                cescord_client_core::core::state::BgOpResult::AttachmentDecrypted {
                    hash: h_dec,
                    filename: "dok.bin".into(),
                    plain_bytes: cescord_client_core::Zeroizing::new(vec![1, 2, 3, 4]),
                    decoded_image: None,
                    open_save_dialog: false,
                },
                &mut imgs,
                &mut saves,
                &mut errs,
            );
            assert_eq!(saves.len(), 1);
            assert!(!so.transfers.decrypting_attachments.contains_key(&h_dec));
        }

        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::OlderMessages {
                channel_id: 777,
                epochs: Vec::new(),
                messages: vec![EncryptedChatMessage {
                    id: 10,
                    channel_id: 777,
                    sender_id: 0,
                    sender_name: "System".into(),
                    sender_color: [0, 0, 0],
                    timestamp_unix_ms: 1,
                    edited_at_ms: None,
                    pinned: false,
                    payload: MessageBody::SystemNotice("notice".into()),
                    reactions: Vec::new(),
                }],
            },
        );
        if let SessionMode::Connected(ref mut so) = owner_re.session {
            assert!(
                so.e2ee.stalled_epoch_bridges
                    .get(&777)
                    .is_none_or(|&(_, c)| c < 3),
                "SystemNotice-only OlderMessages page MUST NOT mark bridge permanently stalled"
            );
            // Simulate silent server dropping 3 retries without any ChannelEpochs reply.
            for _ in 0..5 {
                so.e2ee.last_epoch_sync_req.clear();
                so.e2ee.queued_epoch_syncs.clear();
                so.e2ee.last_paced_sync_at = std::time::Instant::now() - Duration::from_secs(1);
                drive_paced_e2ee_queues(so);
            }
            assert!(
                !so.e2ee.queued_epoch_syncs.iter().any(|&(c, _)| c == 777),
                "Silent server dropping ChannelEpochs MUST stop retrying after MAX_BRIDGE_STALLS=3"
            );
        }

        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::OlderMessages {
                channel_id: 777,
                epochs: Vec::new(),
                messages: Vec::new(),
            },
        );
        if let SessionMode::Connected(ref so) = owner_re.session {
            assert!(so.history.history_exhausted_channels.contains(&777));
        }

        srv.shutdown_graceful().await;
        drop(owner_re);
        drop(peer);
        drop(newcomer);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v8_client_db_v6_to_v7_migration_preserves_pins_and_creates_prekey_and_edit_ledger() {
    let root = temp_test_root("v8_client_v6_to_v7");
    let client_dir = root.join("client");
    fs::create_dir_all(&client_dir).unwrap();

    let server_fp = [0x42u8; 32];
    let peer_fp = [0x77u8; 32];
    let scope = fp_scope_key(&server_fp);
    let ep1_pair = [0xA1u8; 64];

    // 1. Seed a legacy v6 `client_trust_v6.redb` database on disk.
    {
        let legacy_path = client_dir.join("client_trust_v6.redb");
        let db = Database::create(&legacy_path).unwrap();
        let wtx = db.begin_write().unwrap();
        {
            let mut meta = wtx.open_table(CLIENT_META_TABLE).unwrap();
            meta.insert("schema_version", 6u32.to_le_bytes().as_slice())
                .unwrap();
            let mut servers = wtx.open_table(TRUSTED_SERVERS_TABLE).unwrap();
            servers.insert("127.0.0.1:4242", &server_fp).unwrap();
            let mut peers = wtx.open_table(TRUSTED_PEERS_TABLE).unwrap();
            peers.insert((scope.as_str(), 2u64), &peer_fp).unwrap();
            let mut safety = wtx.open_table(VERIFIED_SAFETY_TABLE).unwrap();
            safety.insert((scope.as_str(), 2u64), &peer_fp).unwrap();
            let mut ch_tbl = wtx.open_table(EPOCH_CHAIN_V6_TABLE).unwrap();
            ch_tbl
                .insert((scope.as_str(), 2u64, 1u64), &ep1_pair)
                .unwrap();
        }
        wtx.commit().unwrap();
    }

    // 2. Open TofuTrustStore: must migrate atomically to `client_trust_v8.redb`,
    //    preserving pins/safety while clearing pre-v8 epoch chains!
    let store = TofuTrustStore::open(&client_dir).unwrap();
    let v8_path = client_dir.join("client_trust_v8.redb");
    assert!(v8_path.exists());

    assert_eq!(store.get_pinned("127.0.0.1:4242").unwrap(), Some(server_fp));
    assert_eq!(store.get_pinned_peer(&scope, 2).unwrap(), Some(peer_fp));
    assert!(
        store
            .load_verified_safety_peers(&scope, &[(2, peer_fp)])
            .unwrap()
            .contains(&2)
    );
    let (chains_this, chains_prev) = store.load_epoch_chains(&scope).unwrap();
    assert!(
        chains_this.is_empty() && chains_prev.is_empty(),
        "v8 migration must clear pre-v8 epoch chain rows"
    );

    // Verify new DPAPI tables: SignedPrekey ring, Epoch secrets cache, Edit ledger, and SecretToken session.
    let id = HybridUserIdentity::generate().unwrap();
    let pk_state = store
        .ensure_or_rotate_prekeys(
            "127.0.0.1:4242",
            Some(&server_fp),
            "alice",
            &id,
            1_000_000,
            false,
        )
        .unwrap();
    assert_eq!(pk_state.active_bundle.prekey_id, 1);

    let secret_epoch_2 = Zeroizing::new([0xCCu8; 32]);
    store
        .save_epoch_records_batch(
            &scope,
            &[EpochPersistRecord {
                channel_id: 2,
                epoch_id: 2,
                prev_hash: [0xA1u8; 32],
                this_hash: [0xB2u8; 32],
                secret: Some(secret_epoch_2.clone()),
            }],
        )
        .unwrap();
    let loaded_secs = store.load_epoch_secrets_for_ids(&scope, &[(2, 2)]).unwrap();
    assert_eq!(loaded_secs.get(&(2, 2)), Some(&secret_epoch_2));
    assert_eq!(store.purge_epoch_secrets(&scope).unwrap(), 1);
    assert!(
        store
            .load_epoch_secrets_for_ids(&scope, &[(2, 2)])
            .unwrap()
            .is_empty()
    );

    store
        .record_edit_revisions_batch(&scope, &[(2, 55, 2, 2000), (2, 55, 1, 1000)])
        .unwrap();
    let revs = store.load_edit_revisions(&scope).unwrap();
    assert_eq!(revs.get(&(2, 55)), Some(&(2, 2000)));

    let tok = SecretToken::new([0x99u8; 32]);
    store
        .save_last_session("127.0.0.1:4242", Some(server_fp), "alice", &tok, &id)
        .unwrap();
    let (saved, loaded_tok) = store.load_last_session().unwrap().unwrap();
    assert_eq!(saved.server_fp, Some(server_fp));
    assert_eq!(loaded_tok.as_bytes(), tok.as_bytes());

    // Test .cescord-id encrypted backup export + import into a brand-new client store.
    store
        .save_user_vault(
            "127.0.0.1:4242",
            Some(&server_fp),
            "alice",
            "backup-pw-99",
            &id,
        )
        .unwrap();
    let backup = store
        .export_identity_backup_from_store(
            "127.0.0.1:4242",
            Some(&server_fp),
            "alice",
            "backup-pw-99",
        )
        .unwrap();
    drop(store);
    let import_dir = root.join("client_new_pc");
    let new_store = TofuTrustStore::open(&import_dir).unwrap();
    let restored_id = new_store
        .import_identity_backup_into_store(
            "127.0.0.1:4242",
            Some(&server_fp),
            "alice",
            "backup-pw-99",
            &backup,
        )
        .unwrap();
    assert_eq!(restored_id.fingerprint(), id.fingerprint());
    drop(new_store);

    // Check schema version on raw v8 redb file directly.
    let raw_v8 = Database::open(&v8_path).unwrap();
    let rtx = raw_v8.begin_read().unwrap();
    let meta = rtx.open_table(CLIENT_META_TABLE).unwrap();
    let ver_bytes = meta.get("schema_version").unwrap().unwrap();
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&ver_bytes.value()[..4]);
    assert_eq!(u32::from_le_bytes(arr), CLIENT_SCHEMA_VERSION);

    drop(rtx);
    drop(raw_v8);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hermite_resampler_chunk_seam_continuity_has_no_spike() {
    use cescord_client_core::audio::codec::StreamingResampler;
    let src_rate = 48_000u32;
    let dst_rate = 16_000u32;
    let total = 4800usize;
    let wave: Vec<f32> = (0..total)
        .map(|i| {
            let t = i as f32 / src_rate as f32;
            (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.6
        })
        .collect();

    let mut one_shot = StreamingResampler::default();
    let mut ref_out = Vec::new();
    one_shot.process_into_with_skew(&wave, src_rate, dst_rate, 1.0, &mut ref_out);

    let mut chunked = StreamingResampler::default();
    let mut chunk_out = Vec::new();
    let mut tmp = Vec::new();
    for chunk in wave.chunks(480) {
        chunked.process_into_with_skew(chunk, src_rate, dst_rate, 1.0, &mut tmp);
        chunk_out.extend_from_slice(&tmp);
    }

    let compare_len = ref_out.len().min(chunk_out.len());
    assert!(compare_len > 500);
    let max_diff = ref_out
        .iter()
        .zip(chunk_out.iter())
        .take(compare_len)
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    assert!(
        max_diff < 1e-4,
        "StreamingResampler 10ms chunk seams must match continuous signal (max_diff={max_diff})"
    );
}
