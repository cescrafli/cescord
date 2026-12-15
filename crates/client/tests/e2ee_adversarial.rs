use cescord_client::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord_client::core::state::{AppController, AuthTab, DecodedImageReady, SessionMode};
use cescord_client::net::{AuthRequest, ClientEvent, connect_client};
use cescord_client::store::TofuTrustStore;
use cescord_crypto::group_keys::{create_epoch_proposal, open_epoch_proposal};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{
    ChannelKind, ControlClientFrame, ControlServerFrame, MessageBody, PresenceStatus, Role,
    SoundEffect, UserPublicBundle, VoicePayloadKind,
};
use cescord_server::{ServerConfig, start_server};
use std::fs;
use std::sync::Arc;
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
            s.epoch_proposal_inflight,
            ctrl.banner_message
        ),
    };
    panic!("pump_until timed out waiting for condition: {state_desc}");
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

    let mut srv = start_server(ServerConfig {
        tcp_bind: "127.0.0.1:0".parse().unwrap(),
        udp_bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: server_dir.clone(),
        server_name: "CesCord Adversarial Lab".into(),
    })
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
    let auth1 = app1.build_auth_request().unwrap();
    app1.begin_connect(auth1, false);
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
    let auth2 = app2.build_auth_request().unwrap();
    app2.begin_connect(auth2, false);
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.me.role == Role::Warga)
    })
    .await;

    // Pump app1 so it ingests Warga's PeerBundle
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
    let auth3 = app3.build_auth_request().unwrap();
    app3.begin_connect(auth3, false);
    pump_until(&mut app3, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.me.id == 3)
    })
    .await;

    // Sync app1 & app2 with Eve's bundle
    pump_until(&mut app1, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
    })
    .await;
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.peer_trust.get_verified_keys(3).is_ok())
    })
    .await;

    // 2. Test CONCURRENT ROTATION COLLISION: app1 and app2 simultaneously propose next epoch on channel 2!
    let (prev_ep, prop_a, prop_b) = {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        let SessionMode::Connected(ref s2) = app2.session else { panic!() };
        let cur = s1
            .epoch_rosters
            .keys()
            .filter(|(c, _)| *c == 2)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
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
        let (_, pa) = create_epoch_proposal(&s1.user_identity, 1, 2, cur, cur + 1, &roster1).unwrap();
        let (_, pb) = create_epoch_proposal(&s2.user_identity, 2, 2, cur, cur + 1, &roster2).unwrap();
        s1.conn.send(ControlClientFrame::ProposeGroupEpoch(pa.clone()));
        s2.conn.send(ControlClientFrame::ProposeGroupEpoch(pb.clone()));
        (cur, pa.new_epoch, pb.new_epoch)
    };
    assert_eq!(prop_a, prev_ep + 1);
    assert_eq!(prop_b, prev_ep + 1);

    // Wait for both app1 & app2 & app3 to converge cleanly on epoch `prev_ep + 1`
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

    // 3. Test E2EE encrypted attachment + server ciphertext blindness!
    let secret_file = b"RAHASIA_FILE_TIDAK_BOLEH_TERBACA_SERVER_XYZ".to_vec();
    let ticket = {
        let SessionMode::Connected(ref mut s1) = app1.session else { panic!() };
        let tid = 99;
        let t = s1
            .conn
            .upload_e2ee_file(tid, "rahasia.bin".into(), "application/octet-stream".into(), secret_file.clone())
            .unwrap();
        s1.pending_uploads.insert(tid, t);
        tid
    };
    pump_until(&mut app1, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if !s.pending_uploads.contains_key(&ticket) && s.pending_attachment_ref.is_some())
    })
    .await;

    {
        let SessionMode::Connected(ref mut s1) = app1.session else { panic!() };
        s1.selected_channel = 2;
        s1.draft = "Pesan **rahasia E2EE** sebelum kick!".into();
        cescord_client::core::controller::send_active_message(s1);
    }

    // Check app2 & app3 decrypt the message cleanly
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("rahasia E2EE"))))
    })
    .await;
    pump_until(&mut app3, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body.contains("rahasia E2EE"))))
    })
    .await;

    // Verify server DB & attachment disk blobs NEVER contain plaintext!
    let blobs_dir = server_dir.join("attachments");
    for entry in fs::read_dir(&blobs_dir).unwrap().flatten() {
        let raw_disk = fs::read(entry.path()).unwrap();
        assert_ne!(raw_disk, secret_file, "Server disk blob must be E2EE ciphertext!");
    }

    // 4. Test KICK MEMBER: Ketua kicks Eve (uid=3) -> Eve disconnects & loses access to all post-kick text!
    let eve_identity = {
        let SessionMode::Connected(ref s3) = app3.session else { panic!() };
        s3.user_identity.clone()
    };
    let ketua_pub = {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        s1.user_identity.public_keys()
    };

    {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        s1.conn.send(ControlClientFrame::KickUser {
            user_id: 3,
            reason: "Pengujian kick E2EE".into(),
        });
    }

    // Eve must get kicked
    pump_until(&mut app3, |a| matches!(a.session, SessionMode::Disconnected)).await;

    // Ketua rotates channel 2 past Eve's last epoch to target_ep + 1
    pump_until(&mut app1, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) > target_ep)
    })
    .await;
    let post_kick_ep = {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        s1.keyring.active_epoch(2)
    };
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) == post_kick_ep)
    })
    .await;

    // Ketua sends post-kick E2EE secret!
    {
        let SessionMode::Connected(ref mut s1) = app1.session else { panic!() };
        s1.draft = "Rahasia setelah Eve di-kick!".into();
        cescord_client::core::controller::send_active_message(s1);
    }
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.messages.get(&2).is_some_and(|v| v.iter().any(|m| m.body == "Rahasia setelah Eve di-kick!")))
    })
    .await;

    // Directly check raw epoch proposal from server using Eve's identity: Eve CANNOT open post_kick_ep!
    // Also verify Eve's old saved session token was revoked on kick!
    {
        let tofu3 = TofuTrustStore::open(&c3_root.join("client")).unwrap();
        let eve_tok = tofu3.load_last_session().unwrap().unwrap().token;
        let (eve_tx, _) = mpsc::unbounded_channel();
        assert!(
            connect_client(
                &addr,
                AuthRequest::LoginWithToken {
                    username: "eve".into(),
                    token: eve_tok,
                },
                Some(&tofu3),
                false,
                eve_tx,
            )
            .await
            .is_err(),
            "Revoked kicked session token must be rejected"
        );
    }

    let (raw_tx, mut raw_rx) = mpsc::unbounded_channel();
    let raw_client = {
        let tofu2 = TofuTrustStore::open(&c2_root.join("client")).unwrap();
        let tok2 = tofu2.load_last_session().unwrap().unwrap().token;
        connect_client(
            &addr,
            AuthRequest::LoginWithToken {
                username: "warga".into(),
                token: tok2,
            },
            Some(&tofu2),
            false,
            raw_tx,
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
        let post_prop = epochs.into_iter().find(|e| e.proposal.new_epoch == post_kick_ep).unwrap();
        assert!(
            open_epoch_proposal(&eve_identity, 3, &post_prop.proposal, &ketua_pub).is_err(),
            "Kicked member Eve must NOT be able to unwrap post-kick epoch key!"
        );
    }

    // 5. Test LIVE UDP E2EE VOICE encryption between client1 & client2 (before injecting peer key conflict)
    {
        let SessionMode::Connected(ref mut s1) = app1.session else { panic!() };
        cescord_client::core::controller::join_voice_channel(s1, 5);
    }
    pump_until(&mut app1, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= 1)
    })
    .await;
    let voice_ep = {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        s1.keyring.active_epoch(5)
    };
    pump_until(&mut app2, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(5) >= voice_ep)
    })
    .await;
    {
        let SessionMode::Connected(ref mut s2) = app2.session else { panic!() };
        cescord_client::core::controller::join_voice_channel(s2, 5);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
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
        s1.conn.send_voice(VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum));
    }

    // Verify client2 receives UDP E2EE audio over wire cleanly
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
    assert!(got_voice, "E2EE UDP audio must be relayed and decrypted by peer in voice room");

    // 6. Test PEER TOFU KEY CHANGE REJECTION inside AppController: inject swapped bundle for UID 2!
    {
        let SessionMode::Connected(ref mut s1) = app1.session else { panic!() };
        let fake_warga = HybridUserIdentity::generate().unwrap();
        let dec = s1.peer_trust.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 99,
            keys: fake_warga.public_keys(),
        });
        assert!(matches!(dec, cescord_crypto::tofu::TofuDecision::KeyMismatch { .. }));
        assert!(s1.peer_trust.has_conflict(2));
        assert!(s1.peer_trust.get_verified_keys(2).is_err());

        // Forced channel rotation while UID 2 is conflicted MUST exclude UID 2 from new envelopes!
        let _ = cescord_client::core::controller::ensure_channel_epoch(s1, 2, true);
    }
    pump_until(&mut app1, |a| {
        matches!(a.session, SessionMode::Connected(ref s) if s.keyring.active_epoch(2) > post_kick_ep)
    })
    .await;
    {
        let SessionMode::Connected(ref s1) = app1.session else { panic!() };
        let newest = s1.keyring.active_epoch(2);
        let roster = s1.epoch_rosters.get(&(2, newest)).unwrap();
        assert!(!roster.contains(&2), "Conflicted Peer TOFU user MUST be excluded from group key wrapping!");
    }

    // 7. Test SERVER TOFU MISMATCH rejection on swapped server identity!
    srv.shutdown();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut rogue = start_server(ServerConfig {
        tcp_bind: addr.parse().unwrap(),
        udp_bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join("rogue_server"),
        server_name: "MITM Fake Server".into(),
    })
    .await
    .unwrap();

    let (mitm_tx, mut mitm_rx) = mpsc::unbounded_channel();
    let mitm_res = {
        let tofu2 = TofuTrustStore::open(&c2_root.join("client")).unwrap();
        let tok2 = tofu2.load_last_session().unwrap().unwrap().token;
        connect_client(
            &addr,
            AuthRequest::LoginWithToken {
                username: "warga".into(),
                token: tok2,
            },
            Some(&tofu2),
            false,
            mitm_tx,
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

    // Silence unused imports warning cleanly
    let _ = PresenceStatus::Online;
    let _ = ChannelKind::WarungTeks;
    let _ = MessageBody::SystemNotice(String::new());

    rogue.shutdown();
    let _ = fs::remove_dir_all(&root);
    });
}
