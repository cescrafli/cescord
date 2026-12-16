use cescord_client_core::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord_client_core::core::chat_ctrl::decrypt_edit_into_message;
use cescord_client_core::core::e2ee_ctrl::{
    apply_signed_epoch, drive_paced_e2ee_queues, peer_safety_number, verify_peer_safety_number,
};
use cescord_client_core::core::frame_handlers::handle_server_frame;
use cescord_client_core::core::state::{AppController, AuthTab, DecodedImageReady, SessionMode};
use cescord_client_core::core::transfer_ctrl::detect_mime;
use cescord_client_core::core::{
    ensure_channel_epoch, join_voice_channel, leave_voice_channel, send_active_message,
};
use cescord_client_core::net::{AuthRequest, ClientEvent, connect_client};
use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash, open_epoch_proposal};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{
    ChannelKind, ControlClientFrame, ControlServerFrame, EncryptedChatMessage, MessageBody,
    PlainChatContent, PresenceStatus, Role, SignedGroupEpoch, SoundEffect, UserPublicBundle,
    VoicePayloadKind,
};
use cescord_server::{ServerConfig, start_server};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

async fn recv_server_frame<F>(
    rx: &mut mpsc::UnboundedReceiver<ClientEvent>,
    mut pred: F,
) -> ControlServerFrame
where
    F: FnMut(&ControlServerFrame) -> bool,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.expect("event channel closed unexpectedly");
            if let ClientEvent::Server(frame) = ev
                && pred(&frame)
            {
                return frame;
            }
        }
    })
    .await
    .expect("timed out waiting for expected ControlServerFrame")
}

async fn pump_until<F>(ctrl: &mut AppController, mut pred: F) -> Vec<DecodedImageReady>
where
    F: FnMut(&AppController) -> bool,
{
    let mut collected_imgs = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        let (imgs, _) = ctrl.process_events();
        collected_imgs.extend(imgs);
        if pred(ctrl) {
            return collected_imgs;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state_desc = match &ctrl.session {
        SessionMode::Disconnected => format!("Disconnected banner={:?}", ctrl.banner_message),
        SessionMode::Connecting(s) => format!("Connecting({s})"),
        SessionMode::Connected(s) => format!(
            "Connected(uid={}, ep2={:?}, inflight={:?}, banner={:?})",
            s.me.id,
            s.keyring.active_epoch(2),
            s.epoch_proposal_inflight.keys().collect::<Vec<_>>(),
            ctrl.banner_message
        ),
    };
    panic!("pump_until timed out waiting for condition: {state_desc}");
}

fn temp_test_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cescord_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cluster_e2ee_concurrent_rotation_kick_replay_bitflip_and_tofu_attacks() {
    let rt_owned = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );
    let rt_run = Arc::clone(&rt_owned);
    rt_run.block_on(async move {
        let root = std::env::temp_dir().join(format!(
            "cescord_adv_cluster_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let _ = fs::remove_dir_all(&root);
        let server_dir = root.join("server");
        let c1_root = root.join("client1");
        let c2_root = root.join("client2");
        let c3_root = root.join("client3");

        let mut srv = start_server(ServerConfig::local_default(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            server_dir.clone(),
            "CesCord Adversarial Lab".into(),
        ))
        .await
        .unwrap();
        let addr = srv.tcp_addr.to_string();

        // 1. Register 3 full AppControllers (Owner = Ketua, Member = Warga, Eve = Rogue)
        let mut app1 = AppController::new(Arc::clone(&rt_owned), c1_root.clone());
        app1.server_addr_input = addr.clone();
        app1.auth_tab = AuthTab::Register;
        app1.username_input = "ketua".into();
        app1.display_name_input = "Ketua Bebek".into();
        app1.password_input = "pass-ketua-pqc".into();
        app1.password_confirm_input = "pass-ketua-pqc".into();
        let auth1 = app1.build_auth_request().unwrap();
        app1.begin_connect(auth1, false);
        assert!(
            app1.password_input.is_empty(),
            "password buffer must be zeroized right on begin_connect"
        );
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= 1)
        })
        .await;

        let mut app2 = AppController::new(Arc::clone(&rt_owned), c2_root.clone());
        app2.server_addr_input = addr.clone();
        app2.auth_tab = AuthTab::Register;
        app2.username_input = "warga".into();
        app2.display_name_input = "Warga Bebek".into();
        app2.password_input = "pass-warga-pqc".into();
        app2.password_confirm_input = "pass-warga-pqc".into();
        let auth2 = app2.build_auth_request().unwrap();
        app2.begin_connect(auth2, false);
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.role == Role::Warga)
        })
        .await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(2).is_ok())
        })
        .await;

        let mut app3 = AppController::new(Arc::clone(&rt_owned), c3_root.clone());
        app3.server_addr_input = addr.clone();
        app3.auth_tab = AuthTab::Register;
        app3.username_input = "eve".into();
        app3.display_name_input = "Eve".into();
        app3.password_input = "pass-eve-pqc".into();
        app3.password_confirm_input = "pass-eve-pqc".into();
        let auth3 = app3.build_auth_request().unwrap();
        app3.begin_connect(auth3, false);
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.id == 3)
        })
        .await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;

        // Verify on-demand audio: VoiceEngine is NOT running while idle in text chat!
        {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            assert!(
                s1.voice.is_none(),
                "VoiceEngine must stay stopped when not in voice channel or mic test"
            );
        }

        // Test Safety Number symmetry & out-of-band verification persistence
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let SessionMode::Connected(ref s2) = app2.session else {
                panic!()
            };
            let (sn12, ver12) = peer_safety_number(s1, 2).expect("safety number 1->2");
            let (sn21, ver21) = peer_safety_number(s2, 1).expect("safety number 2->1");
            assert_eq!(sn12, sn21, "Safety Numbers MUST be symmetric");
            assert!(!ver12 && !ver21);
            verify_peer_safety_number(s1, &c1_root, 2).unwrap();
            assert!(peer_safety_number(s1, 2).unwrap().1);
        }

        // Test client-side server equivocation & gap-skipping rejection
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let cur = s1.keyring.active_epoch(2);
            let roster = vec![
                (1, s1.user_identity.public_keys()),
                (2, s1.peer_trust.get_verified_keys(2).unwrap().clone()),
                (3, s1.peer_trust.get_verified_keys(3).unwrap().clone()),
            ];
            let (_, forked_prop) = create_epoch_proposal(
                &s1.user_identity,
                1,
                2,
                cur,
                [0xEFu8; 32],
                cur + 1,
                &roster,
            )
            .unwrap();
            let bogus = SignedGroupEpoch {
                proposal: forked_prop,
                confirmed_at_ms: 1,
            };
            apply_signed_epoch(s1, &bogus);
            assert!(
                !s1.equivocation_alerts.is_empty(),
                "Client must flag server fork/equivocation when prev_epoch_hash disagrees!"
            );
            assert_eq!(
                s1.keyring.active_epoch(2),
                cur,
                "Forked epoch must NEVER install into keyring"
            );

            // Gap-skip attempt (ep cur+2 without cur+1): must be buffered, NOT installed bypassing chain!
            let (_, skip_prop) = create_epoch_proposal(
                &s1.user_identity,
                1,
                2,
                cur + 1,
                [0x44u8; 32],
                cur + 2,
                &roster,
            )
            .unwrap();
            apply_signed_epoch(
                s1,
                &SignedGroupEpoch {
                    proposal: skip_prop,
                    confirmed_at_ms: 2,
                },
            );
            assert_eq!(s1.keyring.active_epoch(2), cur);
            assert!(s1.pending_epochs.contains_key(&(2, cur + 2)));
            s1.pending_epochs.remove(&(2, cur + 2));
        }

        // 2. Ensure both Ketua & Warga have converged on the same active epoch hash before competing rotation.
        let s1_cur = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.epoch_rosters
                .keys()
                .filter(|(c, _)| *c == 2)
                .map(|(_, e)| *e)
                .max()
                .unwrap_or(0)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.epoch_hashes.contains_key(&(2, s1_cur)))
        })
        .await;

        // Test CONCURRENT ROTATION COLLISION with hash chaining
        let (prev_ep, prop_a, prop_b) = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            let SessionMode::Connected(ref s2) = app2.session else {
                panic!()
            };
            let cur = s1_cur;
            let prev_hash1 = if cur == 0 {
                [0u8; 32]
            } else {
                *s1.epoch_hashes.get(&(2, cur)).expect("epoch hash on s1")
            };
            let prev_hash2 = if cur == 0 {
                [0u8; 32]
            } else {
                *s2.epoch_hashes.get(&(2, cur)).expect("epoch hash on s2")
            };
            assert_eq!(prev_hash1, prev_hash2);
            let roster1 = vec![
                (1, s1.user_identity.public_keys()),
                (2, s1.peer_trust.get_verified_keys(2).unwrap().clone()),
                (3, s1.peer_trust.get_verified_keys(3).unwrap().clone()),
            ];
            let roster2 = vec![
                (1, s2.peer_trust.get_verified_keys(1).unwrap().clone()),
                (2, s2.user_identity.public_keys()),
                (3, s2.peer_trust.get_verified_keys(3).unwrap().clone()),
            ];
            let (_, pa) =
                create_epoch_proposal(&s1.user_identity, 1, 2, cur, prev_hash1, cur + 1, &roster1)
                    .unwrap();
            let (_, pb) =
                create_epoch_proposal(&s2.user_identity, 2, 2, cur, prev_hash2, cur + 1, &roster2)
                    .unwrap();
            s1.conn.send(ControlClientFrame::ProposeGroupEpoch(pa.clone()));
            s2.conn.send(ControlClientFrame::ProposeGroupEpoch(pb.clone()));
            (cur, pa.new_epoch, pb.new_epoch)
        };
        assert_eq!(prop_a, prev_ep + 1);
        assert_eq!(prop_b, prev_ep + 1);

        let target_ep = prev_ep + 1;
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == target_ep)
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == target_ep)
        })
        .await;
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == target_ep)
        })
        .await;

        // Verify bidirectional chain check catches forged historical epoch (prev_epoch_hash of ep 2 rejects forged ep 1).
        assert!(target_ep >= 2);
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let real_ep1_hash = *s1.epoch_hashes.get(&(2, 1)).expect("ep1 hash");
            let roster = vec![
                (1, s1.user_identity.public_keys()),
                (2, s1.peer_trust.get_verified_keys(2).unwrap().clone()),
                (3, s1.peer_trust.get_verified_keys(3).unwrap().clone()),
            ];
            let (_, forged_prev) = create_epoch_proposal(
                &s1.user_identity,
                1,
                2,
                0,
                [0u8; 32],
                1,
                &roster,
            )
            .unwrap();
            let alerts_before = s1.equivocation_alerts.len();
            s1.epoch_hashes.remove(&(2, 1));
            apply_signed_epoch(
                s1,
                &SignedGroupEpoch {
                    proposal: forged_prev,
                    confirmed_at_ms: 1,
                },
            );
            assert!(
                s1.equivocation_alerts.len() > alerts_before,
                "Bidirectional forward chain check MUST reject forged historical epoch 1!"
            );
            s1.epoch_hashes.insert((2, 1), real_ep1_hash);
        }

        // 3. Test E2EE encrypted attachment + channel/sender binding + full 8 MiB GUI BgOpResult upload + streaming download + ciphertext blindness
        let full_8m_plain = vec![0x3Cu8; cescord_proto::MAX_ATTACHMENT_BYTES];
        let secret_file = b"RAHASIA_FILE_TIDAK_BOLEH_TERBACA_SERVER_XYZ".to_vec();
        let (_, tid_small) = {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let t8 = 98;
            cescord_client_core::core::seal_and_send_upload_op(
                2,
                1,
                t8,
                "full_8mib.bin".into(),
                &full_8m_plain,
                &s1.bg_tx,
                &s1.wakeup,
            );
            let t_small = 99;
            (t8, t_small)
        };
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.pending_uploads.contains_key(&98) && s.pending_attachment.as_ref().is_some_and(|(_, name, _)| name == "full_8mib.bin"))
        })
        .await;
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let hash_8m = s1.pending_attachment.as_ref().unwrap().2.meta.hash;
            s1.request_attachment_download(hash_8m, false);
            s1.pending_attachment = None;

            // Inject unsolicited AttachmentDownloadStart for an unrequested hash -> must be ignored.
            let fake_hash = [0xDEu8; 32];
            let _ = s1.bg_tx;
            app1.event_tx
                .send(ClientEvent::Server(ControlServerFrame::AttachmentDownloadStart {
                    hash: fake_hash,
                    total_bytes: 1024,
                }))
                .unwrap();
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.file_downloads.values().any(|(n, b)| n == "full_8mib.bin" && b == &full_8m_plain))
        })
        .await;
        if let SessionMode::Connected(ref s1) = app1.session {
            assert!(
                !s1.inflight_downloads.contains_key(&[0xDEu8; 32]),
                "unsolicited AttachmentDownloadStart must never allocate inflight buffer"
            );
        }

        // Oversized message draft (> MAX_PLAINTEXT_BODY_LEN) must NOT clear draft or swallow error silently.
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let huge = "X".repeat(cescord_proto::MAX_PLAINTEXT_BODY_LEN + 10);
            s1.ui.draft = huge.clone();
            send_active_message(s1);
            assert_eq!(s1.ui.draft, huge, "failed send must preserve user draft");
            s1.ui.draft.clear();
        }
        pump_until(&mut app1, |a| a.banner_message.is_some()).await;
        app1.banner_message = None;

        let ticket = {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let tid = tid_small;
            let t = s1
                .conn
                .upload_e2ee_file(
                    2,
                    1,
                    tid,
                    "rahasia.bin".into(),
                    "application/octet-stream".into(),
                    secret_file.clone(),
                )
                .unwrap();
            s1.pending_uploads.insert(tid, t);
            tid
        };
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.pending_uploads.contains_key(&ticket) && s.pending_attachment.is_some())
        })
        .await;

        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            s1.selected_channel = 2;
            s1.ui.draft = "Pesan **rahasia E2EE** sebelum kick!".into();
            send_active_message(s1);
        }

        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("rahasia E2EE"))))
        })
        .await;
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("rahasia E2EE"))))
        })
        .await;

        let blobs_dir = server_dir.join("attachments");
        for entry in fs::read_dir(&blobs_dir).unwrap().flatten() {
            let raw_disk = fs::read(entry.path()).unwrap();
            assert_ne!(raw_disk, secret_file, "Server disk blob must be E2EE ciphertext!");
        }

        // 4. Test KICK MEMBER: Ketua kicks Eve (uid=3) -> Eve disconnects, banned, epoch advances, min_live_epoch enforced!
        let eve_identity = {
            let SessionMode::Connected(ref s3) = app3.session else {
                panic!()
            };
            s3.user_identity.clone()
        };
        let ketua_pub = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.user_identity.public_keys()
        };

        {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.conn.send(ControlClientFrame::KickUser {
                user_id: 3,
                reason: "Pengujian kick E2EE".into(),
            });
        }

        pump_until(&mut app3, |a| matches!(a.session, SessionMode::Disconnected)).await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) > target_ep)
        })
        .await;
        let post_kick_ep = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            assert!(
                !s1.keyring.is_epoch_allowed_live(2, target_ep),
                "Pre-kick epoch MUST be disallowed for live traffic after member kick!"
            );
            s1.keyring.active_epoch(2)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == post_kick_ep)
        })
        .await;

        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            s1.ui.draft = "Rahasia setelah Eve di-kick!".into();
            send_active_message(s1);
        }
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Rahasia setelah Eve di-kick!")))
        })
        .await;

        // Verify Eve's saved token was revoked & sealed key is not raw plaintext in SavedClientSession
        {
            let tofu3 = app3.trust_store.clone().unwrap();
            let (saved3, eve_tok) = tofu3.load_last_session().unwrap().unwrap();
            assert!(!saved3.sealed_auto_key.is_empty());
            assert!(!saved3.sealed_token.is_empty());
            let (eve_tx, _) = mpsc::unbounded_channel();
            assert!(
                connect_client(
                    &addr,
                    AuthRequest::LoginWithToken {
                        username: "eve".into(),
                        token: eve_tok,
                    },
                    Some(tofu3),
                    false,
                    eve_tx,
                    None,
                )
                .await
                .is_err(),
                "Revoked kicked session token must be rejected"
            );
        }

        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel();
        let raw_client = {
            let tofu2 = app2.trust_store.clone().unwrap();
            let (_, tok2) = tofu2.load_last_session().unwrap().unwrap();
            connect_client(
                &addr,
                AuthRequest::LoginWithToken {
                    username: "warga".into(),
                    token: tok2,
                },
                Some(tofu2),
                false,
                raw_tx,
                None,
            )
            .await
            .unwrap()
        };
        let _ = recv_server_frame(&mut raw_rx, |f| matches!(f, ControlServerFrame::AuthOk { .. })).await;
        raw_client.send(ControlClientFrame::RequestChannelEpochs {
            channel_id: 2,
            from_epoch: post_kick_ep,
        });
        let ep_frame = recv_server_frame(&mut raw_rx, |f| {
            matches!(f, ControlServerFrame::ChannelEpochs { channel_id: 2, .. })
        })
        .await;
        if let ControlServerFrame::ChannelEpochs { epochs, .. } = ep_frame {
            let post_prop = epochs
                .into_iter()
                .find(|e| e.proposal.new_epoch == post_kick_ep)
                .unwrap();
            assert!(
                open_epoch_proposal(&eve_identity, 3, &post_prop.proposal, &ketua_pub).is_err(),
                "Kicked member Eve must NOT be able to unwrap post-kick epoch key!"
            );
        }

        // 5. Test LIVE UDP E2EE VOICE encryption between client1 & client2 (VoiceEngine starts on demand!)
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            join_voice_channel(s1, 5);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= 1)
        })
        .await;
        let voice_ep = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.keyring.active_epoch(5)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= voice_ep)
        })
        .await;
        {
            let SessionMode::Connected(ref mut s2) = app2.session else {
                panic!()
            };
            join_voice_channel(s2, 5);
            assert!(s2.voice.is_some());
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            let mut adpcm = AdpcmEncoder::default();
            let pcm: Vec<i16> = (0..VOICE_FRAME_SAMPLES)
                .map(|i| ((i * 250) % 9000) as i16)
                .collect();
            let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm);
            s1.conn.send_voice(VoicePayloadKind::AdpcmFrame {
                sample_rate: VOICE_SAMPLE_RATE,
                pred_sample,
                step_index,
                data,
            });
            s1.conn
                .send_voice(VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum));
        }

        let mut got_voice = false;
        let voice_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < voice_deadline {
            let ev = raw_rx.try_recv();
            if let Ok(ClientEvent::Voice(_)) = ev {
                got_voice = true;
                break;
            }
            let _ = app2.process_events();
            if let SessionMode::Connected(ref s2) = app2.session
                && s2.voice.as_ref().is_some_and(|v| v.is_user_speaking(1))
            {
                got_voice = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            got_voice,
            "E2EE UDP audio must be relayed and decrypted by peer in voice room"
        );
        {
            let SessionMode::Connected(ref mut s2) = app2.session else {
                panic!()
            };
            leave_voice_channel(s2);
            assert!(
                s2.voice.is_none(),
                "VoiceEngine must shut down when leaving voice channel"
            );
        }

        // 6. Test PEER TOFU KEY CHANGE REJECTION inside AppController
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let fake_warga = HybridUserIdentity::generate().unwrap();
            let dec = s1.peer_trust.ingest_bundle(UserPublicBundle {
                user_id: 2,
                key_version: 99,
                keys: fake_warga.public_keys(),
            });
            assert!(matches!(
                dec,
                cescord_crypto::tofu::TofuDecision::KeyMismatch { .. }
            ));
            assert!(s1.peer_trust.has_conflict(2));
            assert!(s1.peer_trust.get_verified_keys(2).is_err());

            let _ = ensure_channel_epoch(s1, 2, true);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) > post_kick_ep)
        })
        .await;
        {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            let newest = s1.keyring.active_epoch(2);
            let roster = s1.epoch_rosters.get(&(2, newest)).unwrap();
            assert!(
                !roster.contains(&2),
                "Conflicted Peer TOFU user MUST be excluded from group key wrapping!"
            );
        }

        // 7. Test SERVER TOFU MISMATCH rejection on swapped server identity
        srv.shutdown_graceful().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut rogue = start_server(ServerConfig::local_default(
            addr.parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            root.join("rogue_server"),
            "MITM Fake Server".into(),
        ))
        .await
        .unwrap();

        let (mitm_tx, mut mitm_rx) = mpsc::unbounded_channel();
        let mitm_res = {
            let tofu2 = app2.trust_store.clone().unwrap();
            let (_, tok2) = tofu2.load_last_session().unwrap().unwrap();
            connect_client(
                &addr,
                AuthRequest::LoginWithToken {
                    username: "warga".into(),
                    token: tok2,
                },
                Some(tofu2),
                false,
                mitm_tx,
                None,
            )
            .await
        };
        assert!(mitm_res.is_err(), "Server TOFU mismatch MUST reject MITM server");
        let got_mismatch_ev = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(ev) = mitm_rx.recv().await {
                if matches!(ev, ClientEvent::TofuMismatch { .. }) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(got_mismatch_ev);

        let _ = PresenceStatus::Online;
        let _ = ChannelKind::WarungTeks;
        let _ = MessageBody::SystemNotice(String::new());

        rogue.shutdown_graceful().await;
        drop(raw_client);
        drop(app1);
        drop(app2);
        drop(app3);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn fallback_kick_rotator_and_90_epoch_multipage_sync_with_history_decrypt() {
    let rt_owned = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );
    let rt_run = Arc::clone(&rt_owned);
    rt_run.block_on(async move {
        let root = std::env::temp_dir().join(format!(
            "cescord_fallback_kick_{}",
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
            "FallbackTest".into(),
        ))
        .await
        .unwrap();
        let addr = srv.tcp_addr.to_string();

        let register = |tag: &'static str| {
            let rt = Arc::clone(&rt_owned);
            let dir = root.join(tag);
            let addr_c = addr.clone();
            async move {
                let mut app = AppController::new(rt, dir);
                app.server_addr_input = addr_c;
                app.auth_tab = AuthTab::Register;
                app.username_input = tag.into();
                app.display_name_input = tag.into();
                app.password_input = "pw-fallback-1".into();
                app.password_confirm_input = "pw-fallback-1".into();
                let auth = app.build_auth_request().unwrap();
                app.begin_connect(auth, false);
                pump_until(&mut app, |a| matches!(a.session, SessionMode::Connected(_))).await;
                app
            }
        };

        let mut owner = register("owner_fb").await;
        let mut hansip = register("hansip_fb").await;
        let mut warga_a = register("warga_fb_a").await;
        let warga_b = register("warga_fb_b").await;

        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.users.len() >= 4 && [2u64,3,4].iter().all(|id| s.peer_trust.get_verified_keys(*id).is_ok()))
        })
        .await;

        // Owner promotes `hansip_fb` to Role::Hansip.
        if let SessionMode::Connected(ref s) = owner.session {
            s.conn.send(ControlClientFrame::SetUserRole {
                user_id: 2,
                role: Role::Hansip,
            });
        }
        pump_until(&mut hansip, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.role == Role::Hansip && s.users.len() >= 4 && [1u64,3,4].iter().all(|id| s.peer_trust.get_verified_keys(*id).is_ok()))
        })
        .await;
        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.users.iter().any(|u| u.id == 2 && u.role == Role::Hansip))
        })
        .await;

        // Establish Channel 2 AND Channel 3 while online, then rotate Channel 2 across 90 epochs while Hansip sleeps/relogins!
        if let SessionMode::Connected(ref mut s) = owner.session {
            ensure_channel_epoch(s, 2, true);
            ensure_channel_epoch(s, 3, true);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= 2 && s.keyring.active_epoch(3) >= 1)
        })
        .await;
        pump_until(&mut hansip, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= 2)
        })
        .await;

        // Owner sends a historical message inside Epoch 2 before rotating 90 epochs.
        if let SessionMode::Connected(ref mut s) = owner.session {
            s.selected_channel = 2;
            s.ui.draft = "Pesan sejarah Epoch 2 sebelum lompat 90 epoch!".into();
            send_active_message(s);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("lompat 90 epoch"))))
        })
        .await;

        // Hansip disconnects while keeping its trusted local store at Epoch 2; meanwhile Owner rotates Channel 2 to Epoch 72 (>64-epoch page!).
        hansip.logout();
        drop(hansip);

        let target_72 = 72u64;
        for step in 3..=target_72 {
            if step > 12 {
                tokio::time::sleep(Duration::from_millis(205)).await;
            }
            if let SessionMode::Connected(ref mut s) = owner.session {
                let prev = s.keyring.active_epoch(2);
                let prev_h = *s.epoch_hashes.get(&(2, prev)).expect("prev hash");
                let roster = vec![
                    (1, s.user_identity.public_keys()),
                    (2, s.peer_trust.get_verified_keys(2).unwrap().clone()),
                    (3, s.peer_trust.get_verified_keys(3).unwrap().clone()),
                    (4, s.peer_trust.get_verified_keys(4).unwrap().clone()),
                ];
                let (_, prop) = create_epoch_proposal(
                    &s.user_identity,
                    1,
                    2,
                    prev,
                    prev_h,
                    prev + 1,
                    &roster,
                )
                .unwrap();
                s.conn.send(ControlClientFrame::ProposeGroupEpoch(prop));
            }
            pump_until(&mut owner, |a| {
                matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= step)
            })
            .await;
        }

        // Reconnect Hansip: slim AuthOk sees active_epoch 72 on ch 2 (70-epoch gap > 64 limit!) and ch 3 unopened locally!
        let mut hansip_re = AppController::new(Arc::clone(&rt_owned), root.join("hansip_fb"));
        hansip_re.server_addr_input = addr.clone();
        hansip_re.auth_tab = AuthTab::Login;
        hansip_re.username_input = "hansip_fb".into();
        hansip_re.password_input = "pw-fallback-1".into();
        let auth_re = hansip_re.build_auth_request().unwrap();
        hansip_re.begin_connect(auth_re, false);

        // Must bridge 3..=66 -> 67..=72 automatically AND decrypt Epoch 2 historical message off-thread!
        pump_until(&mut hansip_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.keyring.active_epoch(2) == target_72
                && s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("lompat 90 epoch") && m.locked_notice.is_none())))
        })
        .await;

        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == target_72)
        })
        .await;

        // Notice Channel 3 on `hansip_re` was synced via slim AuthOk (`RequestChannelEpochs` requested ep 1),
        // now simulate unopened Channel 3 scenario: clear local Channel 3 roster cache while keeping `known_server_epochs[&3] >= 1`.
        let ch3_pre_ep = {
            let SessionMode::Connected(ref s) = owner.session else {
                panic!()
            };
            s.keyring.active_epoch(3)
        };
        if let SessionMode::Connected(ref mut s) = hansip_re.session {
            s.epoch_rosters.retain(|(cid, _), _| *cid != 3);
            s.epoch_hashes.retain(|(cid, _), _| *cid != 3);
            s.epoch_prev_hashes.retain(|(cid, _), _| *cid != 3);
        }

        // Owner kicks warga_b (uid=4) and disconnects immediately before proposing replacement epochs.
        // Hansip (candidate #1 remaining after Owner!) must NOT be skipped at 3s and must rotate BOTH Ch 2 & unopened Ch 3!
        if let SessionMode::Connected(ref s) = owner.session {
            s.conn.send(ControlClientFrame::KickUser {
                user_id: 4,
                reason: "fallback 4-role test".into(),
            });
        }
        pump_until(&mut hansip_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.kicked_users.contains(&4))
        })
        .await;
        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.kicked_users.contains(&4))
        })
        .await;
        drop(owner);
        drop(warga_b);

        let started_wait = tokio::time::Instant::now();
        pump_until(&mut hansip_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.keyring.active_epoch(2) > target_72 && s.keyring.active_epoch(3) > ch3_pre_ep)
        })
        .await;
        // Verify candidate #1 (Hansip) rotated in ~3s (< 5.8s), NOT skipped to the 6s Warga fallback!
        assert!(
            started_wait.elapsed() < Duration::from_secs(6),
            "Hansip fallback candidate #1 took {:?} (must rotate at ~3s without being skipped!)",
            started_wait.elapsed()
        );
        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.keyring.active_epoch(2) > target_72 && s.keyring.active_epoch(3) > ch3_pre_ep)
        })
        .await;

        srv.shutdown_graceful().await;
        drop(hansip_re);
        drop(warga_a);
        let _ = fs::remove_dir_all(&root);
    });
}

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
        alice.begin_connect(auth_a, false);
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= 1)
        })
        .await;

        // Alice sends two genuine New messages: first "Jangan transfer uangnya!", then "Gas, setuju banget!"
        if let SessionMode::Connected(ref mut s) = alice.session {
            s.selected_channel = 2;
            s.ui.draft = "Jangan transfer uangnya!".into();
            send_active_message(s);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Jangan transfer uangnya!")))
        })
        .await;

        if let SessionMode::Connected(ref mut s) = alice.session {
            s.ui.draft = "Gas, setuju banget!".into();
            send_active_message(s);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Gas, setuju banget!")))
        })
        .await;

        let (msg1_id, msg2_id, forged_from_new, forged_swapped_2, forged_swapped_1) = {
            let SessionMode::Connected(ref s) = alice.session else {
                panic!()
            };
            let list = s.messages.get(&2).unwrap();
            let m1 = list.iter().find(|m| m.body == "Jangan transfer uangnya!").unwrap();
            let m2 = list.iter().find(|m| m.body == "Gas, setuju banget!").unwrap();
            let ek = s.keyring.active_key(2).unwrap().clone();
            let fake_new_seq99 = seal_chat_payload(
                &ek,
                &s.user_identity,
                s.me.id,
                s.keyring.sender_instance_id(),
                99,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Gas, setuju banget!".into(),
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
                s.keyring.sender_instance_id(),
                50,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Baris asli B".into(),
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
                s.keyring.sender_instance_id(),
                49,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Baris asli A".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            (m1.id, m2.id, fake_new_seq99, env_seq50, env_seq49)
        };

        // Inject malicious server `MessageEdited { message_id: msg1_id }` carrying a valid `New` payload!
        alice
            .event_tx
            .send(ClientEvent::Server(ControlServerFrame::MessageEdited {
                channel_id: 2,
                message_id: msg1_id,
                edited_at_ms: 999_999,
                envelope: forged_from_new,
            }))
            .unwrap();
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == msg1_id && m.locked_notice.is_some())))
        })
        .await;
        if let SessionMode::Connected(ref s) = alice.session {
            let m1 = s.messages[&2].iter().find(|m| m.id == msg1_id).unwrap();
            assert_ne!(m1.body, "Gas, setuju banget!");
        }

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
            .send(ClientEvent::Server(ControlServerFrame::OlderMessages {
                channel_id: 2,
                epochs: Vec::new(),
                messages: vec![row_first, row_second],
            }))
            .unwrap();
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.id == msg2_id + 5001 && m.locked_notice.as_deref().is_some_and(|n| n.contains("Urutan sequence")))))
        })
        .await;

        srv.shutdown_graceful().await;
        drop(alice);
        let _ = fs::remove_dir_all(&root);
    });
}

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
                .create_channel(1, "SCALE", &format!("room-{i}"), ChannelKind::WarungTeks, "")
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
        let auth_m = member.build_auth_request().unwrap();
        member.begin_connect(auth_m, false);
        pump_until(&mut member, |a| matches!(a.session, SessionMode::Connected(_))).await;
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(2).is_ok())
        })
        .await;

        let mut troll = AppController::new(Arc::clone(&rt_owned), root.join("troll"));
        troll.server_addr_input = addr.clone();
        troll.auth_tab = AuthTab::Register;
        troll.username_input = "troll_s".into();
        troll.display_name_input = "Troll".into();
        troll.password_input = "pw-scale-1".into();
        troll.password_confirm_input = "pw-scale-1".into();
        let auth_t = troll.build_auth_request().unwrap();
        troll.begin_connect(auth_t, false);
        pump_until(&mut troll, |a| matches!(a.session, SessionMode::Connected(ref s) if s.me.id == 3)).await;
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;
        pump_until(&mut member, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;

        // Establish Epoch 1 across 18 channels (`>13`) cleanly via paced ensure/wait so kick later hits 18 active channels!
        let mut active_cids = Vec::new();
        {
            let SessionMode::Connected(ref s) = owner.session else {
                panic!()
            };
            for ch in &s.channels {
                if ch.kind == ChannelKind::WarungTeks && ch.guild_id == 1 {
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
                if active_cids.iter().take(18).all(|cid| s.keyring.active_epoch(*cid) >= 1));
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(matches!(member.session, SessionMode::Connected(ref s)
            if active_cids.iter().take(18).all(|cid| s.keyring.active_epoch(*cid) >= 1)));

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
                && active_cids.iter().take(18).all(|cid| s.keyring.active_epoch(*cid) >= 1)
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
                && active_cids.iter().take(18).all(|cid| s.keyring.active_epoch(*cid) >= 2)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        if let SessionMode::Connected(ref s) = member_re.session {
            for &cid in active_cids.iter().take(18) {
                assert!(
                    s.keyring.active_epoch(cid) >= 2,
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
                s.pending_uploads.insert(tid, t);
                tid
            };
            pump_until(&mut owner, |a| {
                matches!(a.session, SessionMode::Connected(ref s) if !s.pending_uploads.contains_key(&ticket) && s.pending_attachment.is_some())
            })
            .await;
            if let SessionMode::Connected(ref mut s) = owner.session {
                let att = s.pending_attachment.as_ref().unwrap().2.clone();
                hashes.push(att.meta.hash);
                s.ui.draft = format!("img #{idx}");
                send_active_message(s);
            }
        }
        pump_until(&mut member_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if hashes.iter().all(|h| s.attachment_keys.contains_key(h)))
        })
        .await;

        member_re.banner_message = None;
        if let SessionMode::Connected(ref mut s) = member_re.session {
            for &h in &hashes {
                s.ensure_inline_image_ready(h);
            }
            assert!(
                s.wire_downloads_inflight.len() <= 2,
                "Client download scheduler must never send >2 simultaneous DownloadAttachment requests"
            );
        }
        let mut decoded_count = 0usize;
        let img_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < img_deadline {
            let (imgs, _) = member_re.process_events();
            decoded_count += imgs.len();
            if let SessionMode::Connected(ref s) = member_re.session
                && hashes.iter().all(|h| s.file_downloads.contains_key(h))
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
                s.wire_downloads_inflight.is_empty(),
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
        pump_until(&mut alice_b, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(old_ch) >= 1)
        })
        .await;

        // Build 300 chained epochs on server via fast direct storage calls while server runs?
        // Wait: `br_srv` owns the redb file lock; drive rapid epochs using `ProposeGroupEpoch` (wait: 300 * 3 tok = 900 tok).
        // Better: stop `br_srv`, open `ServerStorage`, push Epochs 1..=300 + old message in Epoch 5, then restart `br_srv`!
        let (alice_id_obj, ep1_prop) = {
            let SessionMode::Connected(ref s) = alice_b.session else {
                panic!()
            };
            let ep1_h = *s.epoch_hashes.get(&(old_ch, 1)).unwrap();
            (s.user_identity.clone(), ep1_h)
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
            let mut prev_h = ep1_prop;
            let pk_list = vec![(1, alice_id_obj.public_keys())];
            let mut ep5_key = None;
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
                    ep5_key = Some(ek);
                }
            }
            let ek5 = ep5_key.unwrap();
            let old_env = seal_chat_payload(
                &ek5,
                &alice_id_obj,
                1,
                9090,
                1,
                ChatOpContext::New,
                &PlainChatContent {
                    body: "Sejarah Epoch 5 dari celah 300 epoch!".into(),
                    reply_to: None,
                    reply_preview: None,
                    attachment: None,
                },
            )
            .unwrap();
            let alice_prof = st_seed.users().get_user_profile(1).unwrap().unwrap();
            st_seed
                .messages()
                .add_encrypted_message(old_ch, &alice_prof, old_env, Vec::new())
                .unwrap();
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
                s.epoch_hashes.len()
            );
            assert!(s.equivocation_alerts.is_empty());
        } else {
            panic!();
        }

        br_srv2.shutdown_graceful().await;
        drop(alice_re);
        let _ = fs::remove_dir_all(&root);
    });
}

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
        app1.begin_connect(bad_req, false);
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
        app1.begin_connect(req1, false);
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
        let req2 = app2.build_auth_request().unwrap();
        app2.begin_connect(req2, false);
        pump_until(&mut app2, |a| matches!(a.session, SessionMode::Connected(_))).await;
        assert!(app2.pending_auth.is_none());

        // 2. TCP Wakeup notification when peer sends a message without polling UI first.
        pump_until(&mut app1, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 2 && s.peer_trust.get_verified_keys(2).is_ok()
            )
        })
        .await;
        if let SessionMode::Connected(ref mut s1) = app1.session {
            ensure_channel_epoch(s1, 2, false);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= 1 && s.epoch_rosters.get(&(2, s.keyring.active_epoch(2))).is_some_and(|r| r.contains(&2)))
        })
        .await;
        let ch2_shared_ep = match &app1.session {
            SessionMode::Connected(s) => s.keyring.active_epoch(2),
            _ => unreachable!(),
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) >= ch2_shared_ep)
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
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= 1)
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= 1)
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
        while tokio::time::Instant::now() < voice_deadline {
            // Deliberately DO NOT call `app2.process_events()` here!
            if let SessionMode::Connected(ref s2) = app2.session
                && s2.voice.as_ref().is_some_and(|v| v.is_user_speaking(1))
            {
                heard_directly = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            heard_directly,
            "UDP voice must bypass egui process_events() and reach VoiceEngine mixer directly"
        );
        assert!(
            wake2.load(Ordering::Relaxed) > before_udp_wake,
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
                s1.ui.draft = format!("lampiran {label}");
                send_active_message(s1);
            }
        }
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().filter(|m| m.attachment.is_some()).count() == 3))
        })
        .await;

        let (bad_hash, h1, h2, target_mid, ep2_key, s1_uid, s1_inst, next_seq1, next_seq2) = {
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
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!();
            };
            let ep = s1.keyring.active_epoch(2);
            let ek = s1.keyring.get_key(2, ep).unwrap().clone();
            let uid = s1.me.id;
            let inst = s1.keyring.sender_instance_id();
            let sq1 = s1.keyring.next_text_seq(2, ep).unwrap();
            let sq2 = s1.keyring.next_text_seq(2, ep).unwrap();
            (hashes[0], hashes[1], hashes[2], mid, ek, uid, inst, sq1, sq2)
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
                && matches!(app2.session, SessionMode::Connected(ref s) if s.undecodable_images.contains(&bad_hash))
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
                s2.undecodable_images.contains(&bad_hash),
                "Corrupt PNG must be recorded in undecodable_images"
            );
            s2.ensure_inline_image_ready(bad_hash);
            assert!(
                !s2.decoding_images.contains(&bad_hash),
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
                s1_inst,
                next_seq1,
                ChatOpContext::Edit {
                    message_id: target_mid,
                },
                &PlainChatContent {
                    body: "Versi Terbaru".into(),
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
                s1_inst,
                next_seq2,
                ChatOpContext::Edit {
                    message_id: target_mid,
                },
                &PlainChatContent {
                    body: "Versi Lama".into(),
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
            assert_eq!(target.body, "Versi Terbaru");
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

        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_r".into();
        owner.password_input = "pw-owner-1".into();
        owner.password_confirm_input = "pw-owner-1".into();
        let req_o = owner.build_auth_request().unwrap();
        owner.begin_connect(req_o, false);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut peer = AppController::new(Arc::clone(&rt_owned), root.join("peer"));
        peer.server_addr_input = addr.clone();
        peer.auth_tab = AuthTab::Register;
        peer.username_input = "peer_r".into();
        peer.password_input = "pw-peer-1".into();
        peer.password_confirm_input = "pw-peer-1".into();
        let req_p = peer.build_auth_request().unwrap();
        peer.begin_connect(req_p, false);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut bad_user = AppController::new(Arc::clone(&rt_owned), root.join("bad_u"));
        bad_user.server_addr_input = addr.clone();
        bad_user.auth_tab = AuthTab::Register;
        bad_user.username_input = "bad_r".into();
        bad_user.password_input = "pw-bad-1".into();
        bad_user.password_confirm_input = "pw-bad-1".into();
        let req_b = bad_user.build_auth_request().unwrap();
        bad_user.begin_connect(req_b, false);
        pump_until(&mut bad_user, |a| matches!(a.session, SessionMode::Connected(_))).await;

        // Owner waits until peer & bad_user bundles are synced before activating shared epochs on ch 2 & ch 3.
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3
                        && s.peer_trust.get_verified_keys(2).is_ok()
                        && s.peer_trust.get_verified_keys(3).is_ok()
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
                    if s.keyring.active_epoch(2) >= 1
                        && s.keyring.active_epoch(ch3) >= 1
                        && s.epoch_rosters
                            .get(&(2, s.keyring.active_epoch(2)))
                            .is_some_and(|r| r.contains(&3))
                        && s.epoch_rosters
                            .get(&(ch3, s.keyring.active_epoch(ch3)))
                            .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        let (ep2_pre_kick, ep3_pre_kick) = match &owner.session {
            SessionMode::Connected(s) => (s.keyring.active_epoch(2), s.keyring.active_epoch(ch3)),
            _ => unreachable!(),
        };
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.epoch_rosters.contains_key(&(ch3, ep3_pre_kick))
                        && s.epoch_rosters.contains_key(&(2, ep2_pre_kick))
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
        owner_re.begin_connect(req_re, false);

        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.epoch_rosters.contains_key(&(ch3, ep3_pre_kick))
                        && s.keyring.active_epoch(ch3) >= ep3_pre_kick
                        && s.keyring.active_epoch(2) >= ep2_pre_kick
            )
        })
        .await;

        if let SessionMode::Connected(ref s) = owner_re.session {
            assert!(
                s.epoch_rosters.contains_key(&(ch3, ep3_pre_kick)),
                "Post-restart client MUST hydrate non-active channel epoch_rosters even when epoch_hashes already persisted it"
            );
        } else {
            panic!();
        }

        // Kick `bad_r` AFTER restart & verify BOTH `ch2` and non-active channel `ch3` rotate cleanly!
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            s.conn.send(ControlClientFrame::KickUser {
                user_id: 3,
                reason: "uji rotasi restart".into(),
            });
        }
        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.keyring.active_epoch(ch3) > ep3_pre_kick
                        && s.keyring.active_epoch(2) > ep2_pre_kick
            )
        })
        .await;

        // Iterative 420-epoch pending chain drain (no recursion / stack overflow on Windows 1 MiB stack)
        // + stalled empty ChannelEpochs stopping infinite retry storms.
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            let synthetic_ch = 999u64;
            let mut prev_h = [0u8; 32];
            let recips = vec![(s.me.id, s.user_identity.public_keys())];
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
                apply_signed_epoch(s, item);
            }
            assert!(s.pending_epochs.len() >= 400);
            apply_signed_epoch(s, &chain[0]);
            assert_eq!(
                s.keyring.active_epoch(synthetic_ch),
                420,
                "All 420 chained pending epochs must drain iteratively without stack overflow"
            );

            // Empty `ChannelEpochs` for an unresolved channel marks `stalled_epoch_bridges` so `drive_paced_e2ee_queues` stops retrying.
            let stalled_ch = 888u64;
            s.pending_epochs.insert((stalled_ch, 5), chain[4].clone());
        }
        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::ChannelEpochs {
                channel_id: 888,
                epochs: Vec::new(),
            },
        );
        if let SessionMode::Connected(ref mut s) = owner_re.session {
            s.last_epoch_sync_req.clear();
            s.queued_epoch_syncs.clear();
            drive_paced_e2ee_queues(s);
            assert!(
                !s.queued_epoch_syncs.iter().any(|&(c, _)| c == 888),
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

        // 1. Register Owner (uid=1) & Peer (uid=2), sync ch 3 so roster is ONLY {1, 2}.
        let mut owner = AppController::new(Arc::clone(&rt_owned), root.join("owner"));
        owner.server_addr_input = addr.clone();
        owner.auth_tab = AuthTab::Register;
        owner.username_input = "owner_g".into();
        owner.password_input = "pw-owner-1".into();
        owner.password_confirm_input = "pw-owner-1".into();
        let r_o = owner.build_auth_request().unwrap();
        owner.begin_connect(r_o, false);
        pump_until(&mut owner, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut peer = AppController::new(Arc::clone(&rt_owned), root.join("peer"));
        peer.server_addr_input = addr.clone();
        peer.auth_tab = AuthTab::Register;
        peer.username_input = "peer_g".into();
        peer.password_input = "pw-peer-1".into();
        peer.password_confirm_input = "pw-peer-1".into();
        let r_p = peer.build_auth_request().unwrap();
        peer.begin_connect(r_p, false);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 2 && s.peer_trust.get_verified_keys(2).is_ok()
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
                    if s.keyring.active_epoch(2) >= 1 && s.keyring.active_epoch(ch3) >= 1
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.keyring.active_epoch(2) >= 1 && s.keyring.active_epoch(ch3) >= 1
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
        let r_n = newcomer.build_auth_request().unwrap();
        newcomer.begin_connect(r_n, false);
        pump_until(&mut newcomer, |a| {
            matches!(a.session, SessionMode::Connected(_))
        })
        .await;

        // Rotate ch 2 to include Newcomer, leaving ch 3 strictly at roster {1, 2}.
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3 && s.peer_trust.get_verified_keys(3).is_ok()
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
                    if s.epoch_rosters
                        .get(&(2, s.keyring.active_epoch(2)))
                        .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.epoch_rosters
                        .get(&(2, s.keyring.active_epoch(2)))
                        .is_some_and(|r| r.contains(&3))
            )
        })
        .await;
        let ch2_pre_kick = match &owner.session {
            SessionMode::Connected(s) => s.keyring.active_epoch(2),
            _ => unreachable!(),
        };
        let ch3_ep = match &owner.session {
            SessionMode::Connected(s) => s.keyring.active_epoch(ch3),
            _ => unreachable!(),
        };

        // 3. Scenario A: On Peer (non-rotator), MemberKicked puts ch 2 into `pending_kick_rotations`.
        // Calling `send_active_message` & `flush_pending_messages` MUST queue locally instead of sealing with pre-kick key!
        handle_server_frame(
            &mut peer,
            ControlServerFrame::MemberKicked {
                user_id: 3,
                reason: "uji kick".into(),
            },
        );
        if let SessionMode::Connected(ref mut sp) = peer.session {
            assert!(
                !sp.keyring.is_epoch_allowed_live(2, ch2_pre_kick),
                "Pre-kick epoch must be blocked immediately"
            );
            assert!(
                !ensure_channel_epoch(sp, 2, false),
                "ensure_channel_epoch MUST return false while post-kick epoch is still pending"
            );
            sp.ui.draft = "Pesan aman pasca rotasi".into();
            send_active_message(sp);
            cescord_client_core::core::chat_ctrl::flush_pending_messages(sp, 2);
            assert_eq!(
                sp.pending_outgoing.get(&2).map(|v| v.len()).unwrap_or(0),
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
                reason: "uji kick gate".into(),
            });
        }
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s) if s.keyring.active_epoch(2) > ch2_pre_kick
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.keyring.active_epoch(2) > ch2_pre_kick
                        && s.pending_outgoing.get(&2).is_none_or(|v| v.is_empty())
                        && s.messages
                            .get(&2)
                            .is_some_and(|v| v.iter().any(|m| m.body == "Pesan aman pasca rotasi" && m.locked_notice.is_none()))
            )
        })
        .await;
        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.messages
                        .get(&2)
                        .is_some_and(|v| v.iter().any(|m| m.body == "Pesan aman pasca rotasi" && m.locked_notice.is_none()))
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
        owner_re.begin_connect(req_re, false);

        // Wait only until AuthOk arrives (ch3 is queued, NOT synced yet!).
        pump_until(&mut owner_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.epoch_rosters.contains_key(&(ch3, ch3_ep)))
        })
        .await;

        handle_server_frame(
            &mut owner_re,
            ControlServerFrame::MemberKicked {
                user_id: 3,
                reason: "uji kick".into(),
            },
        );
        if let SessionMode::Connected(ref s) = owner_re.session {
            assert!(
                s.keyring.is_epoch_allowed_live(ch3, ch3_ep),
                "Must NOT blindly raise min_live_epoch for unhydrated ch3 before inspecting its roster"
            );
        }

        pump_until(&mut owner_re, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.epoch_rosters.contains_key(&(ch3, ch3_ep))
                        && !s.pending_kick_rotations.contains_key(&ch3)
                        && s.keyring.is_epoch_allowed_live(ch3, ch3_ep)
            )
        })
        .await;

        if let SessionMode::Connected(ref mut so) = owner_re.session {
            so.selected_channel = ch3;
            so.ui.draft = "Ch3 bebas lockout!".into();
            send_active_message(so);
        }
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
                    &[(so.me.id, so.user_identity.public_keys())],
                )
                .unwrap()
                .1,
                confirmed_at_ms: 5,
            };
            so.pending_epochs.insert((synthetic_ch, 5), ep_item);
            let h_dec = [0xABu8; 32];
            so.decrypting_attachments.insert(h_dec);
            so.download_queue.clear();
            so.request_attachment_download(h_dec, true);
            assert!(
                so.download_queue.is_empty(),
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
                    plain_bytes: vec![1, 2, 3, 4],
                    decoded_image: None,
                    open_save_dialog: false,
                },
                &mut imgs,
                &mut saves,
                &mut errs,
            );
            assert_eq!(saves.len(), 1);
            assert!(!so.decrypting_attachments.contains(&h_dec));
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
                so.stalled_epoch_bridges
                    .get(&777)
                    .is_none_or(|&(_, c)| c < 3),
                "SystemNotice-only OlderMessages page MUST NOT mark bridge permanently stalled"
            );
            // Simulate silent server dropping 3 retries without any ChannelEpochs reply.
            for _ in 0..5 {
                so.last_epoch_sync_req.clear();
                so.queued_epoch_syncs.clear();
                so.last_paced_sync_at = std::time::Instant::now() - Duration::from_secs(1);
                drive_paced_e2ee_queues(so);
            }
            assert!(
                !so.queued_epoch_syncs.iter().any(|&(c, _)| c == 777),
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
            assert!(so.history_exhausted_channels.contains(&777));
        }

        srv.shutdown_graceful().await;
        drop(owner_re);
        drop(peer);
        drop(newcomer);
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
        let r_p = peer.build_auth_request().unwrap();
        peer.begin_connect(r_p, false);
        pump_until(&mut peer, |a| matches!(a.session, SessionMode::Connected(_))).await;

        let mut eve = AppController::new(Arc::clone(&rt_owned), root.join("eve"));
        eve.server_addr_input = addr.clone();
        eve.auth_tab = AuthTab::Register;
        eve.username_input = "eve_p".into();
        eve.password_input = "pw-eve-1".into();
        eve.password_confirm_input = "pw-eve-1".into();
        let r_e = eve.build_auth_request().unwrap();
        eve.begin_connect(r_e, false);
        pump_until(&mut eve, |a| matches!(a.session, SessionMode::Connected(_))).await;

        pump_until(&mut owner, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3
                        && s.peer_trust.get_verified_keys(2).is_ok()
                        && s.peer_trust.get_verified_keys(3).is_ok()
            )
        })
        .await;
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s)
                    if s.users.len() >= 3 && s.peer_trust.get_verified_keys(1).is_ok()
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
                    if s.keyring.active_epoch(ch3) >= 1
                        && s.epoch_rosters
                            .get(&(ch3, s.keyring.active_epoch(ch3)))
                            .is_some_and(|r| r.contains(&2) && r.contains(&3))
            )
        })
        .await;
        let ch3_ep1 = match &owner.session {
            SessionMode::Connected(s) => s.keyring.active_epoch(ch3),
            _ => unreachable!(),
        };
        pump_until(&mut peer, |a| {
            matches!(
                a.session,
                SessionMode::Connected(ref s) if s.keyring.active_epoch(ch3) >= ch3_ep1
            )
        })
        .await;

        // 1. MEDIUM: Owner has `(ch3, 3)` queued in `queued_kick_rotations` + pending outgoing msg,
        //    and Peer rotates `ch3` FIRST excluding uid=3 (`GroupEpochConfirmed`).
        //    Owner MUST prune `(ch3, 3)` and flush `pending_outgoing[ch3]` without stalling or double-rotating!
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.kicked_users.insert(3);
            so.keyring.raise_min_live_epoch(ch3, ch3_ep1 + 1);
            so.queued_kick_rotations.push_back((ch3, 3));
            so.selected_channel = ch3;
            so.ui.draft = "Pesan tertahan lalu ter-flush pasca preempt peer".into();
            send_active_message(so);
            assert_eq!(so.pending_outgoing.get(&ch3).map(|v| v.len()).unwrap_or(0), 1);
        }
        if let SessionMode::Connected(ref mut sp) = peer.session {
            sp.kicked_users.insert(3);
            let recips = vec![
                (sp.me.id, sp.user_identity.public_keys()),
                (1, sp.peer_trust.get_verified_keys(1).unwrap().clone()),
            ];
            let prev_h = *sp.epoch_hashes.get(&(ch3, ch3_ep1)).unwrap();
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
                    if s.keyring.active_epoch(ch3) == ch3_ep1 + 1
                        && !s.queued_kick_rotations.iter().any(|&(c, _)| c == ch3)
                        && s.pending_outgoing.get(&ch3).is_none_or(|v| v.is_empty())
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
            so.queued_kick_rotations.push_back((ch3, 3));
            so.pending_outgoing.entry(ch3).or_default().push(
                cescord_client_core::core::state::QueuedE2eeWrite::New {
                    content: PlainChatContent {
                        body: "Safety net flush OK".into(),
                        reply_to: None,
                        reply_preview: None,
                        attachment: None,
                    },
                },
            );
            so.last_paced_rotation_at = std::time::Instant::now() - Duration::from_secs(1);
            drive_paced_e2ee_queues(so);
            assert!(
                so.pending_outgoing.get(&ch3).is_none_or(|v| v.is_empty()),
                "drive_paced_e2ee_queues safety net must flush pending_outgoing if kick rotation was unnecessary"
            );
            assert_eq!(so.keyring.active_epoch(ch3), ch3_ep1 + 1);
        }

        // 2. LOW-MEDIUM guards + LOW `trim_channel_messages` reset:
        //    (a) `process_pending_kick_rotations` MUST NOT drop `pending_kick_rotations` while queued in `queued_epoch_syncs`.
        //    (b) Historical epoch `< known_server_epochs` without kicked user MUST NOT clear `pending_kick_rotations`.
        //    (c) `trim_channel_messages` resets `history_exhausted_channels`.
        if let SessionMode::Connected(ref mut so) = owner.session {
            let ch_hist = 444u64;
            so.known_server_epochs.insert(ch_hist, 5);
            so.queued_epoch_syncs.push_front((ch_hist, 5));
            let past = std::time::Instant::now() - Duration::from_secs(1);
            so.pending_kick_rotations.insert(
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
                so.pending_kick_rotations.contains_key(&ch_hist),
                "Active queued sync MUST NOT drop pending_kick_rotations when deadline passes"
            );

            let (_, hist_prop1) = create_epoch_proposal(
                &so.user_identity,
                so.me.id,
                ch_hist,
                0,
                [0u8; 32],
                1,
                &[(so.me.id, so.user_identity.public_keys())],
            )
            .unwrap();
            apply_signed_epoch(
                so,
                &SignedGroupEpoch {
                    proposal: hist_prop1,
                    confirmed_at_ms: 1,
                },
            );
            assert!(
                so.pending_kick_rotations.contains_key(&ch_hist),
                "Historical epoch (1 < known 5) without kicked user MUST NOT clear pending_kick_rotations"
            );

            so.history_exhausted_channels.insert(ch_hist);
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
                !so.history_exhausted_channels.contains(&ch_hist),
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
            let tid1 = so.next_transfer_id;
            cescord_client_core::core::upload_file_for_session(so, &bad_file);
            so.selected_channel = 2;
            let tid2 = so.next_transfer_id;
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
                    if !s.pending_uploads.contains_key(&tid_bad)
                        && s.pending_attachment_for_active().is_some()
                        && s.pending_uploads.is_empty()
            )
        })
        .await;
        assert!(
            owner
                .banner_message
                .as_ref()
                .is_some_and(|(m, is_err)| *is_err && m.contains("Tidak punya akses upload")),
            "Rejected upload must display explicit AttachmentUploadFailed reason banner while healthy concurrent upload completes"
        );
        // Verify an unrelated ActionError containing the word "lampiran" never wipes healthy pending_uploads.
        if let SessionMode::Connected(ref mut so) = owner.session {
            so.pending_uploads.insert(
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
                so.pending_uploads.contains_key(&tid_ok),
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
