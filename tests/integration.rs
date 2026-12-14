use cescord::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord::client_net::{AuthRequest, ClientEvent, connect_client};
use cescord::protocol::{
    ChannelKind, ClientFrame, PresenceStatus, ReactionKind, Role, ServerFrame, SoundEffect,
    VoicePayloadKind,
};
use cescord::server::{ServerConfig, start_server};
use cescord::storage::{TofuTrustStore, now_unix_ms};
use std::fs;
use std::time::Duration;
use tokio::sync::mpsc;

async fn recv_server_frame<F>(rx: &mut mpsc::UnboundedReceiver<ClientEvent>, mut pred: F) -> ServerFrame
where
    F: FnMut(&ServerFrame) -> bool,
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
    .expect("timed out waiting for expected ServerFrame")
}

#[tokio::test]
async fn multi_client_hybrid_pqc_dm_edit_pin_typing_presence_and_voice() {
    let root = std::env::temp_dir().join(format!("cescord_e2e_v2_{}", now_unix_ms()));
    let _ = fs::remove_dir_all(&root);
    let server_dir = root.join("server");
    let client1_dir = root.join("client1");
    let client2_dir = root.join("client2");
    let client3_dir = root.join("client3");

    let mut srv = start_server(ServerConfig {
        tcp_bind: "127.0.0.1:0".parse().unwrap(),
        udp_bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: server_dir.clone(),
        server_name: "CesCord E2E Lab".into(),
    })
    .await
    .unwrap();
    let addr = srv.tcp_addr.to_string();

    // Client 1 registers (Owner)
    let tofu1 = TofuTrustStore::open(&client1_dir).unwrap();
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let conn1 = connect_client(
        &addr,
        AuthRequest::Register {
            username: "ketua".into(),
            display_name: "Ketua Bebek".into(),
            password: "password-kuantum-1".into(),
            duck_color: [245, 195, 65],
        },
        Some(&tofu1),
        false,
        tx1,
    )
    .await
    .unwrap();

    let auth1 = recv_server_frame(&mut rx1, |f| matches!(f, ServerFrame::AuthOk { .. })).await;
    let (uid1, token1) = match auth1 {
        ServerFrame::AuthOk { user, token, .. } => {
            assert_eq!(user.role, Role::KetuaTongkrongan);
            (user.id, token)
        }
        other => panic!("unexpected auth1: {other:?}"),
    };

    // Client 2 registers (Member)
    let tofu2 = TofuTrustStore::open(&client2_dir).unwrap();
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = connect_client(
        &addr,
        AuthRequest::Register {
            username: "warga".into(),
            display_name: "Warga Bebek".into(),
            password: "password-kuantum-2".into(),
            duck_color: [61, 214, 208],
        },
        Some(&tofu2),
        false,
        tx2,
    )
    .await
    .unwrap();
    let auth2 = recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::AuthOk { .. })).await;
    let uid2 = match auth2 {
        ServerFrame::AuthOk { user, .. } => {
            assert_eq!(user.role, Role::Warga);
            user.id
        }
        _ => unreachable!(),
    };

    // Client 3 registers (Member, used to test DM privacy)
    let tofu3 = TofuTrustStore::open(&client3_dir).unwrap();
    let (tx3, mut rx3) = mpsc::unbounded_channel();
    let conn3 = connect_client(
        &addr,
        AuthRequest::Register {
            username: "pengamat".into(),
            display_name: "Pengamat".into(),
            password: "password-kuantum-3".into(),
            duck_color: [120, 220, 130],
        },
        Some(&tofu3),
        false,
        tx3,
    )
    .await
    .unwrap();
    let _ = recv_server_frame(&mut rx3, |f| matches!(f, ServerFrame::AuthOk { .. })).await;

    // Presence status update
    conn2.send(ClientFrame::SetPresenceStatus {
        status: PresenceStatus::Idle,
    });
    let pres = recv_server_frame(&mut rx1, |f| {
        matches!(f, ServerFrame::PresenceUpdated(users) if users.iter().any(|u| u.id == uid2 && u.presence == PresenceStatus::Idle))
    })
    .await;
    assert!(matches!(pres, ServerFrame::PresenceUpdated(_)));

    // Role enforcement: Warga cannot create a channel
    conn2.send(ClientFrame::CreateChannel {
        guild_id: 1,
        category: "TEXT CHANNELS".into(),
        name: "ilegal".into(),
        kind: ChannelKind::WarungTeks,
        topic: "nope".into(),
    });
    let err_frame = recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::ActionError(_))).await;
    assert!(matches!(err_frame, ServerFrame::ActionError(_)));

    // Typing indicator in channel 2 (#general)
    conn2.send(ClientFrame::TypingStart { channel_id: 2 });
    let typ = recv_server_frame(&mut rx1, |f| {
        matches!(f, ServerFrame::UserTyping { channel_id: 2, user_id, .. } if *user_id == uid2)
    })
    .await;
    assert!(matches!(typ, ServerFrame::UserTyping { .. }));

    // Ketua uploads BLAKE3 attachment and sends message in channel 2
    let file_bytes = b"CesCord quantum image bytes 1234567890".to_vec();
    let file_hash = *blake3::hash(&file_bytes).as_bytes();
    conn1
        .upload_file(77, "meme.png".into(), "image/png".into(), file_bytes.clone())
        .unwrap();
    let uploaded =
        recv_server_frame(&mut rx1, |f| matches!(f, ServerFrame::AttachmentUploaded { .. })).await;
    let meta = match uploaded {
        ServerFrame::AttachmentUploaded { meta, .. } => meta,
        other => panic!("expected AttachmentUploaded, got {other:?}"),
    };
    assert_eq!(meta.hash, file_hash);

    conn1.send(ClientFrame::SendMessage {
        channel_id: 2,
        body: "Halo dunia kuantum!".into(),
        reply_to: None,
        attachment: Some(meta),
    });
    let added2 = recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::MessageAdded(_))).await;
    let msg_id = match added2 {
        ServerFrame::MessageAdded(m) => {
            assert_eq!(m.body, "Halo dunia kuantum!");
            m.id
        }
        _ => unreachable!(),
    };

    // Ketua edits own message & pins it
    conn1.send(ClientFrame::EditMessage {
        channel_id: 2,
        message_id: msg_id,
        new_body: "Halo dunia **kuantum** (edited)!".into(),
    });
    let edited = recv_server_frame(&mut rx2, |f| {
        matches!(f, ServerFrame::MessageEdited { message_id, .. } if *message_id == msg_id)
    })
    .await;
    assert!(matches!(edited, ServerFrame::MessageEdited { .. }));

    // Warga cannot edit Ketua's message
    conn2.send(ClientFrame::EditMessage {
        channel_id: 2,
        message_id: msg_id,
        new_body: "dibajak".into(),
    });
    assert!(matches!(
        recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::ActionError(_))).await,
        ServerFrame::ActionError(_)
    ));

    conn1.send(ClientFrame::TogglePinMessage {
        channel_id: 2,
        message_id: msg_id,
    });
    let pinned = recv_server_frame(&mut rx2, |f| {
        matches!(f, ServerFrame::MessagePinned { message_id, pinned: true, .. } if *message_id == msg_id)
    })
    .await;
    assert!(matches!(pinned, ServerFrame::MessagePinned { .. }));

    // Open Direct Message between Ketua (uid1) and Warga (uid2); verify Pengamat (uid3) is isolated
    conn1.send(ClientFrame::OpenDm { peer_user_id: uid2 });
    let dm_frame = recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::DmOpened { .. })).await;
    let dm_id = match dm_frame {
        ServerFrame::DmOpened { channel, .. } => channel.id,
        _ => unreachable!(),
    };
    conn2.send(ClientFrame::SendMessage {
        channel_id: dm_id,
        body: "Rahasia berdua di DM".into(),
        reply_to: None,
        attachment: None,
    });
    let dm_msg = recv_server_frame(&mut rx1, |f| {
        matches!(f, ServerFrame::MessageAdded(m) if m.channel_id == dm_id)
    })
    .await;
    assert!(matches!(dm_msg, ServerFrame::MessageAdded(_)));

    // Client 3 trying to send into DM must fail!
    conn3.send(ClientFrame::SendMessage {
        channel_id: dm_id,
        body: "ikut campur".into(),
        reply_to: None,
        attachment: None,
    });
    assert!(matches!(
        recv_server_frame(&mut rx3, |f| matches!(f, ServerFrame::ActionError(_))).await,
        ServerFrame::ActionError(_)
    ));

    // Warga downloads attachment & reacts Quack
    conn2.send(ClientFrame::DownloadAttachment { hash: file_hash });
    let dl = recv_server_frame(&mut rx2, |f| matches!(f, ServerFrame::AttachmentData { .. })).await;
    assert!(matches!(dl, ServerFrame::AttachmentData { bytes, .. } if bytes == file_bytes));

    conn2.send(ClientFrame::ToggleReaction {
        channel_id: 2,
        message_id: msg_id,
        kind: ReactionKind::Kwek,
    });
    let rxn = recv_server_frame(&mut rx1, |f| matches!(f, ServerFrame::ReactionUpdated { .. })).await;
    assert!(matches!(rxn, ServerFrame::ReactionUpdated { reactions, .. } if !reactions.is_empty()));

    // Key ratcheting + post-ratchet message
    conn1.send(ClientFrame::RekeyNotice);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(ClientEvent::RekeyEpoch(ep)) = rx1.recv().await
                && ep >= 1
            {
                break;
            }
        }
    })
    .await
    .expect("rekey epoch must advance");

    conn1.send(ClientFrame::SendMessage {
        channel_id: 2,
        body: "Pesan setelah ratchet!".into(),
        reply_to: Some(msg_id),
        attachment: None,
    });
    let after_rekey = recv_server_frame(&mut rx2, |f| {
        matches!(f, ServerFrame::MessageAdded(m) if m.body == "Pesan setelah ratchet!")
    })
    .await;
    assert!(matches!(after_rekey, ServerFrame::MessageAdded(_)));

    // Both clients join voice channel 5 (#Lounge) and exchange encrypted UDP ADPCM + Soundboard
    conn1.send(ClientFrame::JoinVoice { channel_id: 5 });
    conn2.send(ClientFrame::JoinVoice { channel_id: 5 });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut adpcm = AdpcmEncoder::default();
    let pcm: Vec<i16> = (0..VOICE_FRAME_SAMPLES)
        .map(|i| ((i * 300) % 10000) as i16)
        .collect();
    let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm);
    conn1.send_voice(VoicePayloadKind::AdpcmFrame {
        sample_rate: VOICE_SAMPLE_RATE,
        pred_sample,
        step_index,
        data,
    });
    conn1.send_voice(VoicePayloadKind::Soundboard(SoundEffect::Kwek));

    tokio::time::timeout(Duration::from_secs(4), async {
        let mut got_adpcm = false;
        let mut got_sb = false;
        while !(got_adpcm && got_sb) {
            if let Some(ClientEvent::Voice(vp)) = rx2.recv().await {
                match vp.kind {
                    VoicePayloadKind::AdpcmFrame { .. } => got_adpcm = true,
                    VoicePayloadKind::Soundboard(SoundEffect::Kwek) => got_sb = true,
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("Client 2 must receive encrypted UDP ADPCM & Soundboard from Client 1");

    // Verify saved session auto-login token works (and preserves user 1)
    let saved_sess = cescord::storage::SavedClientSession {
        server_addr: addr.clone(),
        username: "ketua".into(),
        token: token1,
    };
    tofu1.save_last_session(&saved_sess).unwrap();
    let loaded = tofu1.load_last_session().unwrap().unwrap();
    assert_eq!(loaded.token, token1);

    let (tx_tok, mut rx_tok) = mpsc::unbounded_channel();
    let _conn_tok = connect_client(
        &addr,
        AuthRequest::LoginWithToken { token: token1 },
        Some(&tofu1),
        false,
        tx_tok,
    )
    .await
    .unwrap();
    let tok_ok = recv_server_frame(&mut rx_tok, |f| matches!(f, ServerFrame::AuthOk { .. })).await;
    assert!(matches!(tok_ok, ServerFrame::AuthOk { user, .. } if user.id == uid1));

    // Verify TOFU blocks changed server identity key
    srv.shutdown();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let rogue_dir = root.join("rogue_server");
    let mut rogue = start_server(ServerConfig {
        tcp_bind: addr.parse().unwrap(),
        udp_bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: rogue_dir,
        server_name: "Server Palsu".into(),
    })
    .await
    .unwrap();

    let (tx_mitm, _rx_mitm) = mpsc::unbounded_channel();
    let mitm_res = connect_client(
        &addr,
        AuthRequest::LoginWithToken { token: token1 },
        Some(&tofu1),
        false,
        tx_mitm,
    )
    .await;
    assert!(mitm_res.is_err());

    rogue.shutdown();
    let _ = fs::remove_dir_all(&root);
}
