mod common;
use cescord_client_core::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord_client_core::core::e2ee_ctrl::{
    apply_signed_epoch, peer_safety_number, purge_local_epoch_cache_now,
    rotate_my_signed_prekey_now, verify_peer_safety_number,
};
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_client_core::core::{
    ensure_channel_epoch, join_voice_channel, leave_voice_channel, send_active_message,
};
use cescord_client_core::net::{AuthRequest, ClientEvent, connect_client};
use cescord_crypto::group_keys::{
    ChannelKeyring, create_epoch_proposal, open_epoch_proposal, unwrap_verified_epoch_proposal,
    verify_epoch_proposal_signature,
};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{
    ChannelKind, ControlClientFrame, ControlServerFrame, MAX_RATCHET_STEPS_PER_EPOCH, MessageBody,
    PresenceStatus, Role, SOFT_ROTATE_RATCHET_THRESHOLD, SignedGroupEpoch, SoundEffect,
    UserPublicBundle, VoicePayloadKind,
};
use cescord_server::{ServerConfig, start_server};
use common::{
    peer_recipient, pump_until, recv_server_frame, register_controller, temp_test_root,
    test_server_cfg,
};
use std::fs;
use std::sync::Arc;
use std::time::Duration;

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
        let invite = srv.invite_code().unwrap();

        // 1. Register 3 full AppControllers (Owner = Leader, Member = Member, Eve = Rogue)
        let mut app1 = AppController::new(Arc::clone(&rt_owned), c1_root.clone());
        app1.server_addr_input = addr.clone();
        app1.auth_tab = AuthTab::Register;
        app1.username_input = "leader".into();
        app1.display_name_input = "Leader Duck".into();
        app1.password_input = "pass-leader-pqc".into();
        app1.password_confirm_input = "pass-leader-pqc".into();
        let auth1 = app1.build_auth_request().unwrap();
        app1.begin_connect(auth1, None);
        assert!(
            !app1.password_input.is_empty(),
            "password buffer must be preserved during connect until AuthOk so failures don't clear it"
        );
        pump_until(&mut app1, |a| matches!(a.session, SessionMode::Connected(_))).await;
        assert!(
            app1.password_input.is_empty(),
            "password buffer must be zeroized right after AuthOk"
        );
        if let SessionMode::Connected(ref mut s) = app1.session {
            ensure_channel_epoch(s, 2, false);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1)
        })
        .await;

        let mut app2 = AppController::new(Arc::clone(&rt_owned), c2_root.clone());
        app2.server_addr_input = addr.clone();
        app2.auth_tab = AuthTab::Register;
        app2.username_input = "member".into();
        app2.display_name_input = "Member Duck".into();
        app2.password_input = "pass-member-pqc".into();
        app2.password_confirm_input = "pass-member-pqc".into();
        app2.invite_code_input = invite.clone();
        let auth2 = app2.build_auth_request().unwrap();
        app2.begin_connect(auth2, None);
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.role == Role::Member)
        })
        .await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(2).is_ok())
        })
        .await;

        let mut app3 = AppController::new(Arc::clone(&rt_owned), c3_root.clone());
        app3.server_addr_input = addr.clone();
        app3.auth_tab = AuthTab::Register;
        app3.username_input = "eve".into();
        app3.display_name_input = "Eve".into();
        app3.password_input = "pass-eve-pqc".into();
        app3.password_confirm_input = "pass-eve-pqc".into();
        app3.invite_code_input = invite.clone();
        let auth3 = app3.build_auth_request().unwrap();
        app3.begin_connect(auth3, None);
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.id == 3)
        })
        .await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(3).is_ok())
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_keys(3).is_ok())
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
            let cur = s1.e2ee.keyring.active_epoch(2);
            let roster = vec![
                peer_recipient(s1, 1),
                peer_recipient(s1, 2),
                peer_recipient(s1, 3),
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
            apply_signed_epoch(s1, &bogus, false);
            assert!(
                !s1.moderation.equivocation_alerts.is_empty(),
                "Client must flag server fork/equivocation when prev_epoch_hash disagrees!"
            );
            assert_eq!(
                s1.e2ee.keyring.active_epoch(2),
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
                false,
            );
            assert_eq!(s1.e2ee.keyring.active_epoch(2), cur);
            assert!(s1.e2ee.pending_epochs.contains_key(&(2, cur + 2)));
            s1.e2ee.pending_epochs.remove(&(2, cur + 2));
        }

        // 2. Ensure both Leader & Member have converged on the same active epoch hash before competing rotation.
        let s1_cur = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.e2ee.epoch_rosters
                .keys()
                .filter(|(c, _)| *c == 2)
                .map(|(_, e)| *e)
                .max()
                .unwrap_or(0)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.epoch_hashes.contains_key(&(2, s1_cur)))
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
                *s1.e2ee.epoch_hashes.get(&(2, cur)).expect("epoch hash on s1")
            };
            let prev_hash2 = if cur == 0 {
                [0u8; 32]
            } else {
                *s2.e2ee.epoch_hashes.get(&(2, cur)).expect("epoch hash on s2")
            };
            assert_eq!(prev_hash1, prev_hash2);
            let roster1 = vec![
                peer_recipient(s1, 1),
                peer_recipient(s1, 2),
                peer_recipient(s1, 3),
            ];
            let roster2 = vec![
                peer_recipient(s2, 1),
                peer_recipient(s2, 2),
                peer_recipient(s2, 3),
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
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == target_ep)
        })
        .await;
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == target_ep)
        })
        .await;
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == target_ep)
        })
        .await;

        // Verify bidirectional chain check catches forged historical epoch (prev_epoch_hash of ep 2 rejects forged ep 1).
        assert!(target_ep >= 2);
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let real_ep1_hash = *s1.e2ee.epoch_hashes.get(&(2, 1)).expect("ep1 hash");
            let roster = vec![
                peer_recipient(s1, 1),
                peer_recipient(s1, 2),
                peer_recipient(s1, 3),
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
            let alerts_before = s1.moderation.equivocation_alerts.len();
            s1.e2ee.epoch_hashes.remove(&(2, 1));
            apply_signed_epoch(
                s1,
                &SignedGroupEpoch {
                    proposal: forged_prev,
                    confirmed_at_ms: 1,
                },
                false,
            );
            assert!(
                s1.moderation.equivocation_alerts.len() > alerts_before,
                "Bidirectional forward chain check MUST reject forged historical epoch 1!"
            );
            s1.e2ee.epoch_hashes.insert((2, 1), real_ep1_hash);
        }

        // 3. Test E2EE encrypted attachment + channel/sender binding + full 8 MiB GUI BgOpResult upload + streaming download + ciphertext blindness
        let full_8m_plain = vec![0x3Cu8; cescord_proto::MAX_ATTACHMENT_BYTES];
        let secret_file = b"SECRET_FILE_MUST_NOT_BE_READABLE_BY_SERVER_XYZ".to_vec();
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
            matches!(a.session, SessionMode::Connected(ref s) if !s.transfers.pending_uploads.contains_key(&98) && s.transfers.pending_attachment.as_ref().is_some_and(|(_, name, _)| name == "full_8mib.bin"))
        })
        .await;
        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            let hash_8m = s1.transfers.pending_attachment.as_ref().unwrap().2.meta.hash;
            s1.request_attachment_download(hash_8m, false);
            s1.transfers.pending_attachment = None;

            // Inject unsolicited AttachmentDownloadStart for an unrequested hash -> must be ignored.
            let fake_hash = [0xDEu8; 32];
            let _ = s1.bg_tx;
            app1.event_tx
                .try_send_data(
                    ClientEvent::Server(ControlServerFrame::AttachmentDownloadStart {
                        hash: fake_hash,
                        total_bytes: 1024,
                    }),
                    256,
                )
                .unwrap();
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.transfers.file_downloads.values().any(|(n, b)| n == "full_8mib.bin" && b.as_slice() == full_8m_plain.as_slice()))
        })
        .await;
        if let SessionMode::Connected(ref s1) = app1.session {
            assert!(
                !s1.transfers.inflight_downloads.contains_key(&[0xDEu8; 32]),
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
                    "secret.bin".into(),
                    "application/octet-stream".into(),
                    secret_file.clone(),
                )
                .unwrap();
            s1.transfers.pending_uploads.insert(tid, t);
            tid
        };
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if !s.transfers.pending_uploads.contains_key(&ticket) && s.transfers.pending_attachment.is_some())
        })
        .await;

        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            s1.selected_channel = 2;
            s1.ui.draft = "E2EE **secret message** before kick!".into();
            send_active_message(s1);
        }

        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("secret message"))))
        })
        .await;
        pump_until(&mut app3, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("secret message"))))
        })
        .await;

        let blobs_dir = server_dir.join("attachments");
        for entry in fs::read_dir(&blobs_dir).unwrap().flatten() {
            let raw_disk = fs::read(entry.path()).unwrap();
            assert_ne!(raw_disk, secret_file, "Server disk blob must be E2EE ciphertext!");
        }

        // 4. Test KICK MEMBER: Leader kicks Eve (uid=3) -> Eve disconnects, banned, epoch advances, min_live_epoch enforced!
        let tofu3_pre = app3.trust_store.clone().unwrap();
        let (saved3_pre, eve_tok_pre) = tofu3_pre.load_last_session().unwrap().unwrap();
        let (eve_identity, eve_prekeys) = {
            let SessionMode::Connected(ref s3) = app3.session else {
                panic!()
            };
            (s3.user_identity.clone(), s3.e2ee.prekey_secrets.clone())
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
                reason: "E2EE kick test".into(),
            });
        }

        pump_until(&mut app3, |a| matches!(a.session, SessionMode::Disconnected)).await;

        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) > target_ep)
        })
        .await;
        let post_kick_ep = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            assert!(
                !s1.e2ee.keyring.is_epoch_allowed_live(2, target_ep),
                "Pre-kick epoch MUST be disallowed for live traffic after member kick!"
            );
            s1.e2ee.keyring.active_epoch(2)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == post_kick_ep)
        })
        .await;

        {
            let SessionMode::Connected(ref mut s1) = app1.session else {
                panic!()
            };
            s1.ui.draft = "Secret after Eve was kicked!".into();
            send_active_message(s1);
        }
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Secret after Eve was kicked!")))
        })
        .await;

        // Verify Eve's saved session was wiped locally on Kicked AND the captured token was revoked on server.
        {
            let tofu3 = app3.trust_store.clone().unwrap();
            assert!(
                tofu3.load_last_session().unwrap().is_none(),
                "Kicked client must clear saved auto-login session"
            );
            assert!(!saved3_pre.sealed_auto_key.is_empty());
            assert!(!saved3_pre.sealed_token.is_empty());
            let (eve_tx, _) = cescord_client_core::core::client_event_channel();
            assert!(
                connect_client(
                    &addr,
                    AuthRequest::LoginWithToken {
                        username: "eve".into(),
                        token: eve_tok_pre,
                    },
                    Some(tofu3),
                    None,
                    eve_tx,
                    None,
                )
                .await
                .is_err(),
                "Revoked kicked session token must be rejected"
            );
        }

        let (raw_tx, mut raw_rx) = cescord_client_core::core::client_event_channel();
        let raw_client = {
            let tofu2 = app2.trust_store.clone().unwrap();
            let (_, tok2) = tofu2.load_last_session().unwrap().unwrap();
            connect_client(
                &addr,
                AuthRequest::LoginWithToken {
                    username: "member".into(),
                    token: tok2,
                },
                Some(tofu2),
                None,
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
        drop(raw_client);
        // Under strict single-account takeover, the raw probe replaced app2 and Kicked cleared auto-login; re-login with password.
        pump_until(&mut app2, |a| matches!(a.session, SessionMode::Disconnected)).await;
        app2.auth_tab = AuthTab::Login;
        app2.username_input = "member".into();
        app2.password_input = "pass-member-pqc".into();
        let relogin_req = app2.build_auth_request().unwrap();
        app2.begin_connect(relogin_req, None);
        pump_until(&mut app2, |a| matches!(a.session, SessionMode::Connected(_))).await;
        if let SessionMode::Connected(ref mut s2) = app2.session {
            cescord_client_core::core::e2ee_ctrl::send_epoch_sync_request(s2, 5, 1);
        }
        if let ControlServerFrame::ChannelEpochs { epochs, .. } = ep_frame {
            let post_prop = epochs
                .into_iter()
                .find(|e| e.proposal.new_epoch == post_kick_ep)
                .unwrap();
            let eve_refs: Vec<_> = eve_prekeys.iter().collect();
            assert!(
                open_epoch_proposal(
                    3,
                    &eve_identity.fingerprint(),
                    &post_prop.proposal,
                    &ketua_pub,
                    &eve_refs,
                )
                .is_err(),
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
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(5) >= 1)
        })
        .await;
        let voice_ep = {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            s1.e2ee.keyring.active_epoch(5)
        };
        pump_until(&mut app2, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(5) >= voice_ep)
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
                .send_voice(VoicePayloadKind::Soundboard(SoundEffect::QuantumZap));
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
            let dec = s1.e2ee.peer_trust.ingest_bundle(UserPublicBundle {
                user_id: 2,
                key_version: 99,
                keys: fake_warga.public_keys(),
                signed_prekey: None,
            });
            assert!(matches!(
                dec,
                Ok(cescord_crypto::tofu::TofuDecision::KeyMismatch { .. })
            ));
            assert!(s1.e2ee.peer_trust.has_conflict(2));
            assert!(s1.e2ee.peer_trust.get_verified_keys(2).is_err());

            let _ = ensure_channel_epoch(s1, 2, true);
        }
        pump_until(&mut app1, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) > post_kick_ep)
        })
        .await;
        {
            let SessionMode::Connected(ref s1) = app1.session else {
                panic!()
            };
            let newest = s1.e2ee.keyring.active_epoch(2);
            let roster = s1.e2ee.epoch_rosters.get(&(2, newest)).unwrap();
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

        let (mitm_tx, mut mitm_rx) = cescord_client_core::core::client_event_channel();
        let mitm_res = {
            let tofu2 = app2.trust_store.clone().unwrap();
            let (_, tok2) = tofu2.load_last_session().unwrap().unwrap();
            connect_client(
                &addr,
                AuthRequest::LoginWithToken {
                    username: "member".into(),
                    token: tok2,
                },
                Some(tofu2),
                None,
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
        let _ = ChannelKind::Text;
        let _ = MessageBody::SystemNotice(String::new());

        rogue.shutdown_graceful().await;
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
        let invite = srv.invite_code().unwrap();

        let register = |tag: &'static str| {
            let rt = Arc::clone(&rt_owned);
            let dir = root.join(tag);
            let addr_c = addr.clone();
            let invite_c = invite.clone();
            async move {
                let mut app = AppController::new(rt, dir);
                app.server_addr_input = addr_c;
                app.auth_tab = AuthTab::Register;
                app.username_input = tag.into();
                app.display_name_input = tag.into();
                app.password_input = "pw-fallback-1".into();
                app.password_confirm_input = "pw-fallback-1".into();
                app.invite_code_input = invite_c;
                let auth = app.build_auth_request().unwrap();
                app.begin_connect(auth, None);
                pump_until(&mut app, |a| matches!(a.session, SessionMode::Connected(_))).await;
                app
            }
        };

        let mut owner = register("owner_fb").await;
        let mut hansip = register("hansip_fb").await;
        let mut warga_a = register("warga_fb_a").await;
        let warga_b = register("warga_fb_b").await;

        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.users.len() >= 4 && [2u64,3,4].iter().all(|id| s.e2ee.peer_trust.get_verified_keys(*id).is_ok()))
        })
        .await;

        // Owner promotes `hansip_fb` to Role::Moderator.
        if let SessionMode::Connected(ref s) = owner.session {
            s.conn.send(ControlClientFrame::SetUserRole {
                user_id: 2,
                role: Role::Moderator,
            });
        }
        pump_until(&mut hansip, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.me.role == Role::Moderator && s.users.len() >= 4 && [1u64,3,4].iter().all(|id| s.e2ee.peer_trust.get_verified_keys(*id).is_ok()))
        })
        .await;
        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.users.iter().any(|u| u.id == 2 && u.role == Role::Moderator))
        })
        .await;

        // Establish Channel 2 AND Channel 3 while online, then rotate Channel 2 across 90 epochs while Hansip sleeps/relogins!
        if let SessionMode::Connected(ref mut s) = owner.session {
            ensure_channel_epoch(s, 2, false);
            ensure_channel_epoch(s, 3, false);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.keyring.active_epoch(3) >= 1)
        })
        .await;
        if let SessionMode::Connected(ref mut s) = owner.session {
            ensure_channel_epoch(s, 2, true);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 2 && s.e2ee.keyring.active_epoch(3) >= 1)
        })
        .await;
        pump_until(&mut hansip, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 2)
        })
        .await;

        // Owner sends a historical message inside Epoch 2 before rotating 90 epochs.
        if let SessionMode::Connected(ref mut s) = owner.session {
            s.selected_channel = 2;
            s.ui.draft = "Epoch 2 history message before 90 epoch jump!".into();
            send_active_message(s);
        }
        pump_until(&mut owner, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("90 epoch jump"))))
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
                let prev = s.e2ee.keyring.active_epoch(2);
                let prev_h = *s.e2ee.epoch_hashes.get(&(2, prev)).expect("prev hash");
                let roster = vec![
                    peer_recipient(s, 1),
                    peer_recipient(s, 2),
                    peer_recipient(s, 3),
                    peer_recipient(s, 4),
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
                matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= step)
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
        hansip_re.begin_connect(auth_re, None);

        // Must bridge 3..=66 -> 67..=72 automatically AND decrypt Epoch 2 historical message off-thread!
        pump_until(&mut hansip_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.e2ee.keyring.active_epoch(2) == target_72
                && s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("90 epoch jump") && m.locked_notice.is_none())))
        })
        .await;

        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) == target_72)
        })
        .await;

        // Notice Channel 3 on `hansip_re` was synced via slim AuthOk (`RequestChannelEpochs` requested ep 1),
        // now simulate unopened Channel 3 scenario: clear local Channel 3 roster cache while keeping `known_server_epochs[&3] >= 1`.
        let ch3_pre_ep = {
            let SessionMode::Connected(ref s) = owner.session else {
                panic!()
            };
            s.e2ee.keyring.active_epoch(3)
        };
        if let SessionMode::Connected(ref mut s) = hansip_re.session {
            s.e2ee.epoch_rosters.retain(|(cid, _), _| *cid != 3);
            s.e2ee.epoch_hashes.retain(|(cid, _), _| *cid != 3);
            s.e2ee.epoch_prev_hashes.retain(|(cid, _), _| *cid != 3);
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
            matches!(a.session, SessionMode::Connected(ref s) if s.moderation.kicked_users.contains(&4))
        })
        .await;
        pump_until(&mut warga_a, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.moderation.kicked_users.contains(&4))
        })
        .await;
        drop(owner);
        drop(warga_b);

        let started_wait = tokio::time::Instant::now();
        pump_until(&mut hansip_re, |a| {
            matches!(a.session, SessionMode::Connected(ref s)
                if s.e2ee.keyring.active_epoch(2) > target_72 && s.e2ee.keyring.active_epoch(3) > ch3_pre_ep)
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
                if s.e2ee.keyring.active_epoch(2) > target_72 && s.e2ee.keyring.active_epoch(3) > ch3_pre_ep)
        })
        .await;

        srv.shutdown_graceful().await;
        drop(hansip_re);
        drop(warga_a);
        let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn v8_prekey_forward_secrecy_and_ratchet_soft_rotate() {
    let rt = common::make_runtime();
    let rt_run = Arc::clone(&rt);
    rt_run.block_on(async move {
        let root = temp_test_root("v8_prekey_fs_ratchet");
        let mut srv = start_server(test_server_cfg(root.join("server"), "V8PrekeyFS"))
            .await
            .unwrap();
        let addr = srv.tcp_addr.to_string();
        let invite = srv.invite_code().unwrap();

        let mut alice = register_controller(
            &rt,
            root.join("alice"),
            &addr,
            "alice_fs",
            "Alice FS",
            "pw-v8-fs-1",
            None,
        )
        .await;
        let mut bob = register_controller(
            &rt,
            root.join("bob"),
            &addr,
            "bob_fs",
            "Bob FS",
            "pw-v8-fs-2",
            Some(&invite),
        )
        .await;

        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_prekey(2).is_ok())
        })
        .await;
        if let SessionMode::Connected(ref mut sa) = alice.session {
            let _ = ensure_channel_epoch(sa, 2, false);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1)
        })
        .await;
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 1 && s.e2ee.peer_trust.get_verified_prekey(1).is_ok())
        })
        .await;

        // 1. Capture Bob's initial Prekey #1 secret + long-term static identity, then rotate Bob to Prekey #2.
        let (bob_static_leaked, bob_prekey1_leaked, bob_trust, bob_addr, server_fp) = {
            let SessionMode::Connected(ref mut sb) = bob.session else {
                panic!()
            };
            assert_eq!(sb.e2ee.active_prekey.as_ref().unwrap().prekey_id, 1);
            let st_leaked = sb.user_identity.clone();
            let pk1_leaked = sb.e2ee.prekey_secrets[0].clone();
            rotate_my_signed_prekey_now(sb);
            (
                st_leaked,
                pk1_leaked,
                sb.trust_store.clone().unwrap(),
                sb.server_addr.clone(),
                sb.conn.server_fingerprint,
            )
        };

        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.active_prekey.as_ref().is_some_and(|p| p.prekey_id == 2))
        })
        .await;
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.peer_trust.get_verified_prekey(2).is_ok_and(|p| p.prekey_id == 2))
        })
        .await;

        // Advance past the 24h grace period using TofuTrustStore so Prekey #1 is permanently purged & zeroized!
        let future_ms = cescord_client_core::unix_now_ms()
            + cescord_client_core::store::trust::PREKEY_GRACE_MS
            + 60_000;
        let expired_state = bob_trust
            .ensure_or_rotate_prekeys(
                &bob_addr,
                Some(&server_fp),
                "bob_fs",
                &bob_static_leaked,
                future_ms,
                false,
            )
            .unwrap();
        assert!(
            expired_state
                .secrets
                .iter()
                .all(|s| s.prekey_id != bob_prekey1_leaked.prekey_id),
            "Expired Prekey #1 must be permanently purged after 24h grace"
        );

        // 2. Alice proposes Epoch 2 using Bob's verified Prekey #2; leaked static key + Prekey #1 CANNOT unwrap it!
        {
            let SessionMode::Connected(ref mut sa) = alice.session else {
                panic!()
            };
            let prev = sa.e2ee.keyring.active_epoch(2);
            let prev_h = *sa.e2ee.epoch_hashes.get(&(2, prev)).unwrap();
            let recips = vec![peer_recipient(sa, 1), peer_recipient(sa, 2)];
            let (_, prop2) = create_epoch_proposal(
                &sa.user_identity,
                1,
                2,
                prev,
                prev_h,
                prev + 1,
                &recips,
            )
            .unwrap();
            let verified =
                verify_epoch_proposal_signature(&prop2, &sa.user_identity.public_keys())
                    .unwrap();
            assert!(
                unwrap_verified_epoch_proposal(
                    verified,
                    2,
                    &bob_static_leaked.fingerprint(),
                    &[&bob_prekey1_leaked],
                )
                .is_err(),
                "Leaked static identity + retired Prekey #1 MUST NOT unwrap Epoch 2 wrapped to Prekey #2!"
            );
            sa.conn.send(ControlClientFrame::ProposeGroupEpoch(prop2));
        }

        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 2)
        })
        .await;
        pump_until(&mut bob, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 2)
        })
        .await;

        // 3. Test "Purge Local Epoch Cache" clears DPAPI cache and keeps active live epoch operational.
        {
            let SessionMode::Connected(ref mut sa) = alice.session else {
                panic!()
            };
            assert!(sa.e2ee.keyring.has_epoch(2, 1));
            purge_local_epoch_cache_now(sa);
            assert!(!sa.e2ee.keyring.has_epoch(2, 1));
            assert!(sa.e2ee.keyring.has_epoch(2, sa.e2ee.keyring.active_epoch(2)));
        }
        pump_until(&mut alice, |a| {
            a.banner_message
                .as_ref()
                .is_some_and(|(m, is_err)| !is_err && m.to_ascii_lowercase().contains("cache"))
        })
        .await;
        if let SessionMode::Connected(ref sa) = alice.session {
            let disk = sa
                .trust_store
                .as_ref()
                .unwrap()
                .load_epoch_secrets_for_ids(&sa.server_scope, &[(2, 1), (2, 2)])
                .unwrap();
            assert!(
                disk.is_empty(),
                "Purging local epoch cache must delete DPAPI EPOCH_SECRETS_DPAPI_TABLE rows"
            );
        }

        // 3b. Verify Strict Ephemeral FS Mode disables disk writes, persists setting, and locks history.
        alice.banner_message = None;
        if let SessionMode::Connected(ref mut sa) = alice.session {
            cescord_client_core::core::set_strict_ephemeral_fs_mode(sa, true);
            assert!(sa.e2ee.strict_ephemeral_fs);
            assert!(!ensure_channel_epoch(sa, 2, true));
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 3)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        if let SessionMode::Connected(ref mut sa) = alice.session {
            let st = sa.trust_store.as_ref().unwrap();
            assert!(st.get_strict_ephemeral_fs(&sa.server_scope).unwrap());
            assert!(
                st.load_epoch_secrets_for_ids(&sa.server_scope, &[(2, 1), (2, 2), (2, 3)])
                    .unwrap()
                    .is_empty(),
                "Strict Ephemeral FS Mode must never write new epoch secrets to DPAPI disk cache"
            );
            let dummy_env = cescord_proto::EncryptedChatPayload {
                epoch: 1,
                sender_seq: 0,
                edit_revision: 0,
                signed_at_unix_ms: 1000,
                ciphertext: vec![1; 32],
                ed25519_sig: vec![2; 64],
                mldsa65_sig: vec![3; 64],
            };
            let hist_row = cescord_proto::EncryptedChatMessage {
                id: 99999,
                channel_id: 2,
                sender_id: 1,
                sender_name: "Alice FS".into(),
                sender_color: [1, 2, 3],
                timestamp_unix_ms: 1000,
                edited_at_ms: None,
                pinned: false,
                payload: MessageBody::E2ee(dummy_env),
                reactions: vec![],
            };
            cescord_client_core::core::history_ctrl::ingest_history_batch(
                sa,
                2,
                vec![hist_row],
                &std::collections::HashMap::new(),
            );
            let locked = sa.messages[&2].iter().find(|m| m.id == 99999).unwrap();
            assert!(
                locked
                    .locked_notice
                    .as_deref()
                    .is_some_and(|n| n.contains("Strict Ephemeral FS Mode")),
                "Historical rows must stay locked in Strict Ephemeral FS Mode"
            );
        }

        // 4. Test ChannelKeyring symmetric ratchet soft-rotation (3840) & hard limit (4096) without raw root retention.
        {
            let SessionMode::Connected(ref mut sa) = alice.session else {
                panic!()
            };
            let ep = sa.e2ee.keyring.active_epoch(2);
            let synthetic_ek = cescord_crypto::group_keys::ChannelEpochKey::from_raw(2, ep, [0x77; 32]);
            let mut local_ring = ChannelKeyring::new();
            let _ = local_ring.install_epoch(synthetic_ek, &[1], Some(1));
            for step in 0..SOFT_ROTATE_RATCHET_THRESHOLD {
                let (seq, _) = local_ring.next_text_message_key(2, ep).unwrap();
                assert_eq!(seq, step);
            }
            assert!(local_ring.needs_proactive_text_rotation(2, ep));
            for step in SOFT_ROTATE_RATCHET_THRESHOLD..MAX_RATCHET_STEPS_PER_EPOCH {
                let (seq, _) = local_ring.next_text_message_key(2, ep).unwrap();
                assert_eq!(seq, step);
            }
            assert!(local_ring.is_text_ratchet_exhausted(2, ep));
            assert!(local_ring.next_text_message_key(2, ep).is_err());

            // Cold-hydrated epoch (my_live_uid = None) lacks live sender chain -> must return Err and trigger rotation.
            let mut cold_ring = ChannelKeyring::new();
            let cold_ek = cescord_crypto::group_keys::ChannelEpochKey::from_raw(2, ep, [0x88; 32]);
            let _ = cold_ring.install_epoch(cold_ek, &[1], None);
            assert!(!cold_ring.has_live_sender_chain(2, ep));
            assert!(cold_ring.next_text_message_key(2, ep).is_err());

            // Drive actual session ratchet past soft threshold and confirm `ensure_channel_epoch` triggers auto-rotation.
            for _ in 0..SOFT_ROTATE_RATCHET_THRESHOLD {
                if sa.e2ee.keyring.next_text_message_key(2, ep).is_err() {
                    break;
                }
            }
            let _ = ensure_channel_epoch(sa, 2, false);
        }
        pump_until(&mut alice, |a| {
            matches!(a.session, SessionMode::Connected(ref s) if s.e2ee.keyring.active_epoch(2) >= 4)
        })
        .await;

        srv.shutdown_graceful().await;
        drop(alice);
        drop(bob);
        let _ = fs::remove_dir_all(&root);
    });
}
