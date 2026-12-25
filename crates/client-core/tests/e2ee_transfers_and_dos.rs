mod common;
use cescord_client_core::core::e2ee_ctrl::{apply_signed_epoch, drive_paced_e2ee_queues};
use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_client_core::core::{ensure_channel_epoch, send_active_message};
use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_proto::{
    ActionErrorScope, ChannelKind, ControlClientFrame, ControlServerFrame, PlainChatContent,
    SignedGroupEpoch,
};
use cescord_server::{ServerConfig, start_server};
use common::{peer_recipient, pump_until, register_controller, temp_test_root, test_server_cfg};
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn many_channels_paced_login_kick_and_300_epoch_bridge_with_queued_inline_images() {
    let rt_owned = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );
    let rt_run = Arc::clone(&rt_owned);
    rt_run.block_on(async move {
        let root = std::env::temp_dir().join(format!(
            "cescord_scale_bridge_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let _ = fs::remove_dir_all(&root);
        let srv_dir = root.join("server");
        let storage = cescord_server::storage::ServerStorage::open(&srv_dir, "ScaleLab".into(), 60_000)
            .unwrap()
            .0;

        // Pre-seed 30 extra channels (36 total channels > 26!) and a 300-epoch chain on #general (ch 2).
        for i in 1..=30 {
            storage
                .topology()
                .create_channel(1, "SCALE", &format!("room-{i}"), ChannelKind::Text, "")
                .unwrap();
        }
        drop(storage);

        let mut srv = start_server(ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            srv_dir.clone(),
            "ScaleLab".into(),
        ))
        .await
        .unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_s".into();
        owner.display_name_input = "Owner".into();
        owner.password_input = "pw-scale-1".into();
        owner.password_confirm_input = "pw-scale-1".into();
        let auth_o = owner.build_auth_request().unwrap();
        owner.begin_connect(auth_o, false);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut member = AppController::new(Arc::clone(&rt_owned), root.join("member"));
        member.server_addr_input = addr.clone();
        member.auth_tab = AuthTab::Register;
        member.username_input = "member_s".into();
        member.display_name_input = "Member".into();
        member.password_input = "pw-scale-1".into();
        member.password_confirm_input = "pw-scale-1".into();
        member.invite_code_input = invite.clone();
        let auth_m = member.build_auth_request().unwrap();
        member.begin_connect(auth_m, false);
        pump_until(&mut member, |a| matches!(a.session, SessionMode::Connected(_))).await;
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(2).is_ok())
        })
        .await;

        let mut troll = AppController::new(Arc::clone(&rt_owned), root.join("troll"));
        troll.server_addr_input = addr.clone();
        troll.auth_tab = AuthTab::Register;
        troll.username_input = "troll_s".into();
        troll.display_name_input = "Troll".into();
        troll.password_input = "pw-scale-1".into();
        troll.password_confirm_input = "pw-scale-1".into();
        troll.invite_code_input = invite;
        let auth_t = troll.build_auth_request().unwrap();
        troll.begin_connect(auth_t, false);
        pump_until(&mut troll, |a| matches!(a.session, SessionMode::Connected(ref s) if s.me.id == 3)).await;
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;
        pump_until(&mut member, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;

        // Establish Epoch 1 across 18 channels (`>13`) cleanly via paced ensure/wait so kick later hits 18 active channels!
        let mut active_cids = Vec::new();
        {
            let SessionMode::Connected(ref s) = owner.session else {
                panic!()
            };
            for ch in &s.channels {
                if ch.kind == ChannelKind::Text && ch.guild_id == 1 {
                    active_cids.push(ch.id);
                }
            }
        }
        assert!(active_cids.len() >= 30);
        for &cid in active_cids.iter().take(18) {
            if let SessionMode::Connected(ref mut s) = owner.session {
                ensure_channel_epoch(s, cid, false);
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = owner.process_events();
            let _ = member.process_events();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            let _ = owner.process_events();
            let _ = member.process_events();
            let done = matches!(member.session, SessionMode::Connected(ref s)
                if active_cids.iter().take(18).all(|cid| s.e2ee.keyring.active_epoch(*cid) >= 1));
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(matches!(member.session, SessionMode::Connected(ref s)
            if active_cids.iter().take(18).all(|cid| s.e2ee.keyring.active_epoch(*cid) >= 1)));

        // Re-login `member` onto the 36-channel server: AuthOk must load #general without hitting burst rate limit!
        member.logout();
        drop(member);
        let mut member_re = AppController::new(Arc::clone(&rt_owned), root.join("member"));
        member_re.server_addr_input = addr.clone();
        member_re.auth_tab = AuthTab::Login;
        member_re.username_input = "member_s".into();
        member_re.password_input = "pw-scale-1".into();
        let auth_mr = member_re.build_auth_request().unwrap();
        member_re.begin_connect(auth_mr, false);
        let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < sync_deadline {
            let _ = member_re.process_events();
            let _ = owner.process_events();
            if let SessionMode::Connected(ref s) = member_re.session
                && active_cids.iter().take(18).all(|cid| s.e2ee.keyring.active_epoch(*cid) >= 1)
                && s.messages.get(&2).is_some_and(|v| !v.is_empty())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(
            member_re.banner_message.is_none(),
            "Login on 36-channel server must pace background sync without rate-limit ActionError: {:?}",
            member_re.banner_message
        );

        // Kick troll across 18 active channels (`>13`): owner's paced rotator must advance ALL 18 without hitting rate limit!
        if let SessionMode::Connected(ref s) = owner.session {
            s.conn.send(ControlClientFrame::KickUser {
                user_id: 3,
                reason: "18ch paced kick".into(),
            });
        }
        let kick_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while tokio::time::Instant::now() < kick_deadline {
            let _ = owner.process_events();
            let _ = member_re.process_events();
            let _ = troll.process_events();
            if let SessionMode::Connected(ref s) = member_re.session
                && active_cids.iter().take(18).all(|cid| s.e2ee.keyring.active_epoch(*cid) >= 2)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        if let SessionMode::Connected(ref s) = member_re.session {
            for &cid in active_cids.iter().take(18) {
                assert!(
                    s.e2ee.keyring.active_epoch(cid) >= 2,
                    "Channel {cid} must finish post-kick rotation cleanly without rate-limit drop"
                );
            }
        } else {
            panic!();
        }
        assert!(
            owner.banner_message.is_none(),
            "18-channel kick rotation must NEVER self-DoS owner rate limiter: {:?}",
            owner.banner_message
        );

        // Upload 6 small images concurrently & request all 6 at once via `ensure_inline_image_ready` -> zero semaphore ActionErrors!
        let tiny_png = {
            use image::{ImageBuffer, Rgba};
            let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
                ImageBuffer::from_pixel(4, 4, Rgba([245, 195, 65, 255]));
            let mut cursor = std::io::Cursor::new(Vec::new());
            img.write_to(&mut cursor, image::ImageFormat::Png).unwrap();
            cursor.into_inner()
        };
        let mut hashes = Vec::new();
        for idx in 0..6u64 {
            let tid = 200 + idx;
            let ticket = {
                let SessionMode::Connected(ref mut s) = owner.session else {
                    panic!()
                };
                let t = s
                    .conn
                    .upload_e2ee_file(
                        2,
                        1,
                        tid,
                        format!("duck_{idx}.png"),
                        "image/png".into(),
                        tiny_png.clone(),
                    )
                    .unwrap();
                s.transfers.pending_uploads.insert(tid, t);
                tid
            };
            pump_until(&mut owner, |a| {
                matches!(a.session, SessionMode::Connected(ref s) if !s.transfers.pending_uploads.contains_key(&ticket) && s.transfers.pending_attachment.is_some())
            })
            .await;
            if let SessionMode::Connected(ref mut s) = owner.session {
                let att = s.transfers.pending_attachment.as_ref().unwrap().2.clone();
                hashes.push(att.meta.hash);
                s.ui.draft = format!("img #{idx}");
                send_active_message(s);
            }
        }
        pump_until(&mut member_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if hashes.iter().all(|h| s.transfers.attachment_keys.contains_key(h)))
        })
        .await;

        member_re.banner_message = None;
        if let SessionMode::Connected(ref mut s) = member_re.session {
            for &h in &hashes {
                s.ensure_inline_image_ready(h);
            }
            assert!(
                s.transfers.wire_downloads_inflight.len() <= 2,
                "Client download scheduler must never send >2 simultaneous DownloadAttachment requests"
            );
        }
        let mut decoded_count = 0usize;
        let img_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < img_deadline {
            let (imgs, _) = member_re.process_events();
            decoded_count += imgs.len();
            if let SessionMode::Connected(ref s) = member_re.session
                && hashes.iter().all(|h| s.transfers.file_downloads.contains_key(h))
                && decoded_count >= 6
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            decoded_count >= 6 && member_re.banner_message.is_none(),
            "All 6 concurrent inline images must download cleanly through 2-slot queue with zero banner errors (decoded={decoded_count}, banner={:?})",
            member_re.banner_message
        );

        // Verify re-decode from RAM (`file_downloads`) when UI texture cache evicts an image without re-hitting network:
        let first_h = hashes[0];
        if let SessionMode::Connected(ref mut s) = member_re.session {
            s.ensure_inline_image_ready(first_h);
            assert!(
                s.transfers.wire_downloads_inflight.is_empty(),
                "Re-decoding an evicted texture still in file_downloads MUST NOT hit the network"
            );
        }
        let mut redecoded = false;
        let re_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < re_deadline {
            let (imgs, _) = member_re.process_events();
            if imgs.iter().any(|i| i.hash == first_h) {
                redecoded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(redecoded, "Evicted texture must re-decode cleanly from RAM cache");

        // Top-down backward epoch bridge across >256-epoch gap (min_known = 300 bridging down to Epoch 5!).
        let old_ch = 2u64;
        srv.shutdown_graceful().await;
        drop(owner);
        drop(member_re);
        drop(troll);

        let dir_bridge = root.join("bridge_srv");
        let mut br_srv = start_server(ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            dir_bridge.clone(),
            "Bridge300".into(),
        ))
        .await
        .unwrap();
        let br_addr = br_srv.tcp_addr.to_string();

        let mut alice_b = AppController::new(Arc::clone(&rt_owned), root.join("alice_b"));
        alice_b.server_addr_input = br_addr.clone();
        alice_b.auth_tab = AuthTab::Register;
        alice_b.username_input = "alice_br".into();
        alice_b.display_name_input = "AliceBr".into();
        alice_b.password_input = "pw-br-123".into();
        alice_b.password_confirm_input = "pw-br-123".into();
        let ab_req = alice_b.build_auth_request().unwrap();
        alice_b.begin_connect(ab_req, false);
        pump_until(&mut alice_b, |a| matches!(a.session, SessionMode::Connected(_))).await;
        if let SessionMode::Connected(ref mut s) = alice_b.session {
            ensure_channel_epoch(s, old_ch, false);
        }
        pump_until(&mut alice_b, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(old_ch) >= 1)
        })
        .await;

        // Build 300 chained epochs on server via fast direct storage calls while server runs?
        // Wait: `br_srv` owns the redb file lock; drive rapid epochs using `ProposeGroupEpoch` (wait: 300 * 3 tok = 900 tok).
        // Better: stop `br_srv`, open `ServerStorage`, push Epochs 1..=300 + old message in Epoch 5, then restart `br_srv`!
        let (alice_id_obj, alice_spk, ep1_prop) = {
            let SessionMode::Connected(ref s) = alice_b.session else {
                panic!()
            };
            let ep1_h = *s.e2ee.epoch_hashes.get(&(old_ch, 1)).unwrap();
            (
                s.user_identity.clone(),
                s.e2ee.active_prekey.clone().unwrap(),
                ep1_h,
            )
        };
        alice_b.logout();
        drop(alice_b);
        br_srv.shutdown_graceful().await;
        drop(br_srv);
        tokio::time::sleep(Duration::from_millis(100)).await;

        {
            let (st_seed, _) =
                cescord_server::storage::ServerStorage::open(&dir_bridge, "Bridge300".into(), 60_000)
                    .unwrap();
            let alice_prof = st_seed.users().get_user_profile(1).unwrap().unwrap();
            let mut prev_h = ep1_prop;
            let pk_list = vec![(1, alice_id_obj.public_keys(), alice_spk)];
            for ep in 2..=300u64 {
                let (ek, prop) =
                    create_epoch_proposal(&alice_id_obj, 1, old_ch, ep - 1, prev_h, ep, &pk_list)
                        .unwrap();
                prev_h = group_proposal_hash(&prop);
                let res = st_seed.epochs().propose_epoch_cas(prop).unwrap();
                assert!(matches!(
                    res,
                    cescord_server::storage::repo::epochs::EpochCasOutcome::Confirmed(_)
                ));
                if ep == 5 {
                    let old_env = seal_chat_payload(
                        &ek,
                        &alice_id_obj,
                        1,
                        1,
                        500,
                        ChatOpContext::New,
                        &PlainChatContent {
                            body: "Sejarah Epoch 5 dari celah 300 epoch!".into(),
                            reply_to: None,
                            reply_preview: None,
                            attachment: None,
                        },
                    )
                    .unwrap();
                    st_seed
                        .messages()
                        .add_encrypted_message(old_ch, &alice_prof, old_env, Vec::new())
                        .unwrap();
                }
            }
        }

        let mut br_srv2 = start_server(ServerConfig::local_default(
            br_addr.parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            dir_bridge.clone(),
            "Bridge300".into(),
        ))
        .await
        .unwrap();

        let mut alice_re = AppController::new(Arc::clone(&rt_owned), root.join("alice_b"));
        alice_re.server_addr_input = br_addr;
        alice_re.auth_tab = AuthTab::Login;
        alice_re.username_input = "alice_br".into();
        alice_re.password_input = "pw-br-123".into();
        let req_re = alice_re.build_auth_request().unwrap();
        alice_re.begin_connect(req_re, false);

        let br_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while tokio::time::Instant::now() < br_deadline {
            let _ = alice_re.process_events();
            if let SessionMode::Connected(ref s) = alice_re.session
                && s.messages.get(&old_ch).is_some_and(|v| {
                    v.iter()
                        .any(|m| m.body == "Sejarah Epoch 5 dari celah 300 epoch!" && m.locked_notice.is_none())
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if let SessionMode::Connected(ref s) = alice_re.session {
            assert!(
                s.messages.get(&old_ch).is_some_and(|v| {
                    v.iter()
                        .any(|m| m.body == "Sejarah Epoch 5 dari celah 300 epoch!" && m.locked_notice.is_none())
                }),
                "Top-down backward bridge MUST cross 300-epoch gap cleanly and decrypt Epoch 5 message (ep_hashes={})",
                s.e2ee.epoch_hashes.len()
            );
            assert!(s.moderation.equivocation_alerts.is_empty());
        } else {
            panic!();
        }

        br_srv2.shutdown_graceful().await;
        drop(alice_re);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn peer_preempted_kick_queue_flush_historical_kick_guard_and_upload_failure_isolation() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt_owned = Arc::new(rt);

    rt_owned.block_on(async {
        let root = temp_test_root("kick_prune_hist_upload_iso");
        let srv_dir = root.join("srv");
        let cfg = ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            srv_dir,
            "Prune & Upload Isolation".into(),
        );
        let mut srv = start_server(cfg).await.unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_p".into();
        owner.password_input = "pw-owner-1".into();
        owner.password_confirm_input = "pw-owner-1".into();
        let r_o = owner.build_auth_request().unwrap();
        owner.begin_connect(r_o, false);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut peer = AppController::new(Arc::clone(&rt_owned), root.join("peer"));
        peer.server_addr_input = addr.clone();
        peer.auth_tab = AuthTab::Register;
        peer.username_input = "peer_p".into();
        peer.password_input = "pw-peer-1".into();
        peer.password_confirm_input = "pw-peer-1".into();
        peer.invite_code_input = invite.clone();
        let r_p = peer.build_auth_request().unwrap();
        peer.begin_connect(r_p, false);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut eve = AppController::new(Arc::clone(&rt_owned), root.join("eve"));
        eve.server_addr_input = addr.clone();
        eve.auth_tab = AuthTab::Register;
        eve.username_input = "eve_p".into();
        eve.password_input = "pw-eve-1".into();
        eve.password_confirm_input = "pw-eve-1".into();
        eve.invite_code_input = invite;
        let r_e = eve.build_auth_request().unwrap();
        eve.begin_connect(r_e, false);
        pump_until(&mut eve, |a| matches!(a.session, SessionMode::Connected(_))).await;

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
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3 && s.e2ee.peer_trust.get_verified_keys(1).is_ok()
            )
        })
        .await;

        let ch3 = 3u64;
        if let SessionMode::Connected(ref mut so) = owner.session {
            ensure_channel_epoch(so, ch3, false);
        }
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(ch3) >= 1
                        && s.e2ee.epoch_rosters
                            .get(&(ch3, s.e2ee.keyring.active_epoch(ch3)))
                            .is_some_and(|r| r.contains(&2) && r.contains(&3))
            )
        })
        .await;
        let ch3_ep1 = match &owner.session {
            SessionMode::Connected(s) => s.e2ee.keyring.active_epoch(ch3),
            _ => unreachable!(),
        };
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(ch3) >= ch3_ep1
            )
        })
        .await;

        // 1. MEDIUM: Owner has `(ch3, 3)` queued in `queued_kick_rotations` + pending outgoing msg,
        //    and Peer rotates `ch3` FIRST excluding uid=3 (`GroupEpochConfirmed`).
        //    Owner MUST prune `(ch3, 3)` and flush `pending_outgoing[ch3]` without stalling or double-rotating!
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.moderation.kicked_users.insert(3);
            so.e2ee.keyring.raise_min_live_epoch(ch3, ch3_ep1 + 1);
            so.e2ee.queued_kick_rotations.push_back((ch3, 3));
            so.selected_channel = ch3;
            so.ui.draft = "Pesan tertahan lalu ter-flush pasca preempt peer".into();
            send_active_message(so);
            assert_eq!(so.history.pending_outgoing.get(&ch3).map(|v| v.len()).unwrap_or(0), 1);
        }
        if let SessionMode::Connected(ref mut sp) = peer.session {
            sp.moderation.kicked_users.insert(3);
            let recips = vec![peer_recipient(sp, sp.me.id), peer_recipient(sp, 1)];
            let prev_h = *sp.e2ee.epoch_hashes.get(&(ch3, ch3_ep1)).unwrap();
            let (_, prop) = create_epoch_proposal(
                &sp.user_identity,
                sp.me.id,
                ch3,
                ch3_ep1,
                prev_h,
                ch3_ep1 + 1,
                &recips,
            )
            .unwrap();
            sp.conn.send(ControlClientFrame::ProposeGroupEpoch(prop));
        }

        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.e2ee.keyring.active_epoch(ch3) == ch3_ep1 + 1
                        && !s.e2ee.queued_kick_rotations.iter().any(|&(c, _)| c == ch3)
                        && s.history.pending_outgoing.get(&ch3).is_none_or(|v| v.is_empty())
                        && s.messages
                            .get(&ch3)
                            .is_some_and(|v| v.iter().any(|m| m.body == "Pesan tertahan lalu ter-flush pasca preempt peer" && m.locked_notice.is_none()))
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.messages
                        .get(&ch3)
                        .is_some_and(|v| v.iter().any(|m| m.body == "Pesan tertahan lalu ter-flush pasca preempt peer" && m.locked_notice.is_none()))
            )
        })
        .await;

        // Also verify safety net in `drive_paced_e2ee_queues`: popping a satisfied `(ch3, 3)` flushes pending_outgoing.
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.e2ee.queued_kick_rotations.push_back((ch3, 3));
            so.history.pending_outgoing.entry(ch3).or_default().push(
                cescord_client_core::core::state::QueuedE2eeWrite::New {
                    content: PlainChatContent {
                        body: "Safety net flush OK".into(),
                        reply_to: None,
                        reply_preview: None,
                        attachment: None,
                    },
                    backup: None,
                },
            );
            so.e2ee.last_paced_rotation_at = std::time::Instant::now() - Duration::from_secs(1);
            drive_paced_e2ee_queues(so);
            assert!(
                so.history.pending_outgoing.get(&ch3).is_none_or(|v| v.is_empty()),
                "drive_paced_e2ee_queues safety net must flush pending_outgoing if kick rotation was unnecessary"
            );
            assert_eq!(so.e2ee.keyring.active_epoch(ch3), ch3_ep1 + 1);
        }

        // 2. LOW-MEDIUM guards + LOW `trim_channel_messages` reset:
        //    (a) `process_pending_kick_rotations` MUST NOT drop `pending_kick_rotations` while queued in `queued_epoch_syncs`.
        //    (b) Historical epoch `< known_server_epochs` without kicked user MUST NOT clear `pending_kick_rotations`.
        //    (c) `trim_channel_messages` resets `history_exhausted_channels`.
        if let SessionMode::Connected(ref mut so) = owner.session {
            let ch_hist = 444u64;
            so.e2ee.known_server_epochs.insert(ch_hist, 5);
            so.e2ee.queued_epoch_syncs.push_front((ch_hist, 5));
            let past = std::time::Instant::now() - Duration::from_secs(1);
            so.e2ee.pending_kick_rotations.insert(
                ch_hist,
                cescord_client_core::core::state::PendingKickRotation {
                    kicked_uid: 3,
                    primary_uid: 2,
                    primary_deadline: past,
                    hard_deadline: past + Duration::from_secs(5),
                },
            );
            cescord_client_core::core::e2ee_ctrl::process_pending_kick_rotations(so);
            assert!(
                so.e2ee.pending_kick_rotations.contains_key(&ch_hist),
                "Active queued sync MUST NOT drop pending_kick_rotations when deadline passes"
            );

            let (_, hist_prop1) = create_epoch_proposal(
                &so.user_identity,
                so.me.id,
                ch_hist,
                0,
                [0u8; 32],
                1,
                &[peer_recipient(so, so.me.id)],
            )
            .unwrap();
            apply_signed_epoch(
                so,
                &SignedGroupEpoch {
                    proposal: hist_prop1,
                    confirmed_at_ms: 1,
                },
                false,
            );
            assert!(
                so.e2ee.pending_kick_rotations.contains_key(&ch_hist),
                "Historical epoch (1 < known 5) without kicked user MUST NOT clear pending_kick_rotations"
            );

            so.history.history_exhausted_channels.insert(ch_hist);
            so.messages.insert(
                ch_hist,
                (1..=5u64)
                    .map(|id| cescord_client_core::core::state::DecryptedChatMessage {
                        id,
                        channel_id: ch_hist,
                        sender_id: 1,
                        sender_name: "owner".into(),
                        sender_color: [1, 2, 3],
                        timestamp_unix_ms: id,
                        edited_at_ms: None,
                        edit_revision: 0,
                        pinned: false,
                        body: format!("m{id}"),
                        reply_to: None,
                        reply_preview: None,
                        attachment: None,
                        reactions: Vec::new(),
                        locked_notice: None,
                    })
                    .collect(),
            );
            so.trim_channel_messages(ch_hist, 3);
            assert!(
                !so.history.history_exhausted_channels.contains(&ch_hist),
                "trim_channel_messages draining oldest messages must reset history_exhausted_channels"
            );
        }

        // 3. LOW #1: Symmetrical `AttachmentUploadFailed { transfer_id }` + `Ready` gating + non-upload ActionError safety.
        let bad_file = root.join("denied.bin");
        let good_file = root.join("ok.bin");
        fs::write(&bad_file, vec![0xAAu8; 1024]).unwrap();
        fs::write(&good_file, vec![0xBBu8; 4096]).unwrap();

        let (tid_bad, tid_ok) = if let SessionMode::Connected(ref mut so) = owner.session {
            so.selected_channel = 99999; // non-existent channel -> server rejects UploadAttachmentStart!
            let tid1 = so.transfers.next_transfer_id;
            cescord_client_core::core::upload_file_for_session(so, &bad_file);
            so.selected_channel = 2;
            let tid2 = so.transfers.next_transfer_id;
            cescord_client_core::core::upload_file_for_session(so, &good_file);
            (tid1, tid2)
        } else {
            panic!();
        };

        // Wait until both PreparedUpload tickets have entered `pending_uploads` or worker.
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if !s.transfers.pending_uploads.contains_key(&tid_bad)
                        && s.pending_attachment_for_active().is_some()
                        && s.transfers.pending_uploads.is_empty()
            )
        })
        .await;
        assert!(
            owner
                .banner_message
                .as_ref()
                .is_some_and(|(m, is_err)| *is_err && m.contains("Not authorized to upload")),
            "Rejected upload must display explicit AttachmentUploadFailed reason banner while healthy concurrent upload completes"
        );
        // Verify an unrelated ActionError containing the word "lampiran" never wipes healthy pending_uploads.
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.transfers.pending_uploads.insert(
                tid_ok,
                cescord_client_core::net::EncryptedUploadTicket {
                    transfer_id: tid_ok,
                    channel_id: 2,
                    sender_id: 1,
                    original_filename: "ok.bin".into(),
                    mime: "application/octet-stream".into(),
                    original_size_bytes: 10,
                    file_key: [1u8; 32],
                    file_nonce: [2u8; 12],
                    started_at: std::time::Instant::now(),
                },
            );
        }
        handle_server_frame(
            &mut owner,
            ControlServerFrame::ActionError("Pesan biasa menyebut lampiran gagal.".into()),
        );
        if let SessionMode::Connected(ref so) = owner.session {
            assert!(
                so.transfers.pending_uploads.contains_key(&tid_ok),
                "Unrelated ActionError mentioning 'lampiran' MUST NOT wipe active upload tickets"
            );
        }

        srv.shutdown_graceful().await;
        drop(owner);
        drop(peer);
        drop(eve);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v8_scoped_action_error_isolation_and_invite_code_owner_controls() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v8_scoped_err_invite");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V8InviteScope"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let old_invite = srv.invite_code().unwrap();

        let mut owner = register_controller(
            &rt,
            root.join("owner"),
            &addr,
            "owner_inv",
            "Owner Inv",
            "pw-inv-1",
            None,
        )
        .await;
        let mut bob = register_controller(
            &rt,
            root.join("bob"),
            &addr,
            "bob_inv",
            "Bob Inv",
            "pw-inv-2",
            Some(&old_invite),
        )
        .await;

        // 1. Owner can fetch and rotate invite code; non-owner is rejected!
        if let SessionMode::Connected(ref so) = owner.session {
            so.conn.send(ControlClientFrame::GetInviteCode);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.moderation.invite_code.as_deref() == Some(old_invite.as_str()))
        })
        .await;

        if let SessionMode::Connected(ref sb) = bob.session {
            sb.conn.send(ControlClientFrame::RotateInviteCode);
        }
        pump_until(&mut bob, |a| {
            a.banner_message.as_ref().is_some_and(|(_, is_err)| *is_err)
        })
        .await;
        if let SessionMode::Connected(ref sb) = bob.session {
            assert!(sb.moderation.invite_code.is_none());
        }

        if let SessionMode::Connected(ref so) = owner.session {
            so.conn.send(ControlClientFrame::RotateInviteCode);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.moderation.invite_code.as_ref().is_some_and(|c| c != &old_invite))
        })
        .await;
        let new_invite = match &owner.session {
            SessionMode::Connected(s) => s.moderation.invite_code.clone().unwrap(),
            _ => panic!(),
        };

        // Old invite fails; new invite registers charlie cleanly.
        let mut bad_reg = AppController::new(Arc::clone(&rt), root.join("charlie_bad"));
        bad_reg.server_addr_input = addr.clone();
        bad_reg.auth_tab = AuthTab::Register;
        bad_reg.username_input = "charlie_i".into();
        bad_reg.display_name_input = "Charlie".into();
        bad_reg.password_input = "pw-inv-3".into();
        bad_reg.password_confirm_input = "pw-inv-3".into();
        bad_reg.invite_code_input = old_invite;
        let bad_req = bad_reg.build_auth_request().unwrap();
        bad_reg.begin_connect(bad_req, false);
        pump_until(&mut bad_reg, |a| {
            matches!(a.session, SessionMode::Disconnected)
                && a.banner_message
                    .as_ref()
                    .is_some_and(|(m, is_err)| *is_err && m.contains("invite code"))
        })
        .await;

        let charlie = register_controller(
            &rt,
            root.join("charlie_ok"),
            &addr,
            "charlie_i",
            "Charlie",
            "pw-inv-3",
            Some(&new_invite),
        )
        .await;

        // 2. ScopedActionError::EpochProposal(2) MUST clear ch=2 inflight ONLY without wiping ch=3 inflight or unrelated history flags.
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.e2ee.epoch_proposal_inflight.insert(2, Instant::now());
            so.e2ee.epoch_proposal_inflight.insert(3, Instant::now());
            so.history.history_load_inflight.insert(2, Instant::now());
            so.history.history_load_inflight.insert(3, Instant::now());
        }
        handle_server_frame(
            &mut owner,
            ControlServerFrame::ScopedActionError {
                scope: ActionErrorScope::EpochProposal(2),
                message: "Simulasi collision channel 2".into(),
            },
        );
        if let SessionMode::Connected(ref so) = owner.session {
            assert!(!so.e2ee.epoch_proposal_inflight.contains_key(&2));
            assert!(
                so.e2ee.epoch_proposal_inflight.contains_key(&3),
                "ScopedActionError(EpochProposal(2)) MUST NOT wipe channel 3 inflight proposal!"
            );
            assert!(
                so.history.history_load_inflight.contains_key(&2)
                    && so.history.history_load_inflight.contains_key(&3),
                "ScopedActionError(EpochProposal(2)) MUST NOT reset unrelated history queues!"
            );
        }

        srv.shutdown_graceful().await;
        drop(owner);
        drop(bob);
        drop(charlie);
        let _ = fs::remove_dir_all(&root);
    });
}
