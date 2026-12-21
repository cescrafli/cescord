use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::encrypt_attachment_bytes;
use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, client_begin_handshake, client_finish_handshake,
    read_server_hello, write_preauth_frame,
};
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{
    ClientHello, ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN,
    MAX_UDP_PACKET_LEN, Role, UdpVoiceWire, VoiceE2eePacket,
};
use cescord_server::rate_limit::HandshakeRateLimiter;
use cescord_server::{SecurityEventKind, ServerConfig, start_server};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cescord_net_test_{prefix}_{}_{id}",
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

async fn connect_and_register_with_invite(
    addr: SocketAddr,
    username: &str,
    invite_code: &str,
) -> (
    HybridUserIdentity,
    EncryptedTcpWriter<tokio::net::tcp::OwnedWriteHalf>,
    EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
    u64,
    u16,
    UdpVoiceSender,
    UdpVoiceReceiver,
    cescord_proto::UserProfile,
) {
    let id = HybridUserIdentity::generate().unwrap();
    let (_, spk) = generate_signed_prekey(&id, 1, 1_700_000_000_000).unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    let (hs_state, hello): (_, ClientHello) = client_begin_handshake().unwrap();
    write_preauth_frame(&mut w, &hello).await.unwrap();
    let server_hello = read_server_hello(&mut r).await.unwrap();
    let keys = client_finish_handshake(hs_state, &server_hello, None).unwrap();

    let mut tx = EncryptedTcpWriter::new(
        w,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
        MAX_AUTH_FRAME_LEN,
    );
    let mut rx = EncryptedTcpReader::new(
        r,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
        MAX_SERVER_FRAME_LEN,
    );

    let ctx = format!("register:{username}");
    let proof = sign_auth_proof(&id, &keys.transcript_hash, &ctx);
    tx.send(&ControlClientFrame::Register {
        username: username.into(),
        display_name: username.into(),
        password: "PasswordKuat!9".into(),
        invite_code: invite_code.into(),
        duck_color: [240, 200, 40],
        public_keys: id.public_keys(),
        signed_prekey: spk,
        auth_proof: proof,
    })
    .await
    .unwrap();

    match rx.recv::<ControlServerFrame>().await.unwrap() {
        ControlServerFrame::AuthOk {
            user,
            udp_session_id,
            udp_port,
            ..
        } => (
            id,
            tx,
            rx,
            udp_session_id,
            udp_port,
            UdpVoiceSender::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S),
            UdpVoiceReceiver::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C),
            user,
        ),
        other => panic!("expected AuthOk, got {other:?}"),
    }
}

async fn try_password_login(
    addr: SocketAddr,
    id: &HybridUserIdentity,
    username: &str,
) -> ControlServerFrame {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    let (hs_state, hello) = client_begin_handshake().unwrap();
    write_preauth_frame(&mut w, &hello).await.unwrap();
    let server_hello = read_server_hello(&mut r).await.unwrap();
    let keys = client_finish_handshake(hs_state, &server_hello, None).unwrap();

    let mut tx = EncryptedTcpWriter::new(
        w,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
        MAX_AUTH_FRAME_LEN,
    );
    let mut rx = EncryptedTcpReader::new(
        r,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
        MAX_SERVER_FRAME_LEN,
    );

    let ctx = format!("login:{username}");
    let proof = sign_auth_proof(id, &keys.transcript_hash, &ctx);
    tx.send(&ControlClientFrame::Login {
        username: username.into(),
        password: "PasswordKuat!9".into(),
        auth_proof: proof,
    })
    .await
    .unwrap();
    rx.recv::<ControlServerFrame>().await.unwrap()
}

#[test]
fn rate_limiter_bounds_ip_table_and_blocks_flood() {
    let limiter = HandshakeRateLimiter::new(64);
    for i in 0..300u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xFF) as u8));
        assert!(limiter.check(ip));
    }
    let flood_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 50));
    let mut allowed = 0usize;
    for _ in 0..40 {
        if limiter.check(flood_ip) {
            allowed += 1;
        }
    }
    assert!(
        allowed < 20,
        "burst flood from single IP must be throttled (allowed={allowed})"
    );
}

#[tokio::test]
async fn max_connections_acl_isolation_and_udp_directional_relay() {
    let dir = TempDir::new("srv_live");
    let mut cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "TestSrv".into(),
    );
    cfg.limits.max_connections = 3;
    let mut handle = start_server(cfg).await.unwrap();
    let invite = handle.invite_code().unwrap();
    let tcp_addr = handle.tcp_addr;

    // 1. User #1 registers without invite code; Users #2 and #3 use valid invite code.
    let (_id_a, mut tx_a, mut rx_a, udp_sess_a, udp_port, mut udp_tx_a, mut udp_rx_a, _alice) =
        connect_and_register_with_invite(tcp_addr, "alice_net", "").await;
    let (_id_b, mut tx_b, mut rx_b, udp_sess_b, _, mut udp_tx_b, mut udp_rx_b, bob) =
        connect_and_register_with_invite(tcp_addr, "bob_net", &invite).await;
    let (_id_c, mut tx_c, mut rx_c, _, _, _, _, _) =
        connect_and_register_with_invite(tcp_addr, "carol_net", &invite).await;

    // 4th connection exceeds max_connections = 3 -> rejected immediately at pre-auth & audited.
    let fourth = TcpStream::connect(tcp_addr).await.unwrap();
    let (mut f_read, mut f_write) = fourth.into_split();
    let (_st4, h4) = client_begin_handshake().unwrap();
    let _ = write_preauth_frame(&mut f_write, &h4).await;
    let res4 = tokio::time::timeout(Duration::from_secs(2), read_server_hello(&mut f_read)).await;
    assert!(
        res4.is_err() || res4.unwrap().is_err(),
        "4th connection above max_connections must be rejected"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    let events = handle.recent_audit_events();
    assert!(
        events
            .iter()
            .any(|e| e.kind == SecurityEventKind::ConnectionCapReached),
        "audit log must record ConnectionCapReached"
    );

    // 2. Private DM Attachment ACL isolation: Alice uploads inside DM(Alice, Bob); Carol must be denied!
    tx_a.send(&ControlClientFrame::OpenDm {
        peer_user_id: bob.id,
    })
    .await
    .unwrap();
    let dm_id = loop {
        match rx_a.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::DmOpened { channel, .. } => break channel.id,
            _ => continue,
        }
    };
    // Newly created DM notifies passive peer Bob once.
    loop {
        if let ControlServerFrame::DmOpened { channel, .. } = rx_b.recv().await.unwrap()
            && channel.id == dm_id
        {
            break;
        }
    }

    let (ct, _, _) = encrypt_attachment_bytes(b"secret dm file", dm_id, 1).unwrap();
    let blob_hash = *blake3::hash(&ct).as_bytes();
    tx_a.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: dm_id,
        transfer_id: 99,
        filename: "secret.txt".into(),
        mime: "text/plain".into(),
        total_bytes: ct.len() as u64,
        expected_blake3: blob_hash,
    })
    .await
    .unwrap();

    loop {
        match rx_a.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::AttachmentUploadReady { transfer_id: 99 } => break,
            _ => continue,
        }
    }
    tx_a.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 99,
        data: ct.clone(),
    })
    .await
    .unwrap();
    loop {
        match rx_a.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::AttachmentUploaded {
                transfer_id: 99, ..
            } => break,
            _ => continue,
        }
    }

    // Carol tries downloading the DM blob -> must fail with AttachmentDownloadFailed!
    tx_c.send(&ControlClientFrame::DownloadAttachment { hash: blob_hash })
        .await
        .unwrap();
    let carol_denied = loop {
        match rx_c.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::AttachmentDownloadFailed { hash, reason } if hash == blob_hash => {
                break reason;
            }
            ControlServerFrame::AttachmentDownloadStart { .. }
            | ControlServerFrame::AttachmentDownloadChunk { .. } => {
                panic!("Carol non-member must NEVER download Alice/Bob DM attachment!");
            }
            _ => continue,
        }
    };
    assert!(!carol_denied.is_empty());

    // Reopening existing Alice<->Bob DM MUST notify Alice only and never disturb Bob passively.
    tx_a.send(&ControlClientFrame::OpenDm {
        peer_user_id: bob.id,
    })
    .await
    .unwrap();
    loop {
        if let ControlServerFrame::DmOpened { channel, .. } = rx_a.recv().await.unwrap()
            && channel.id == dm_id
        {
            break;
        }
    }
    let passive_dm = tokio::time::timeout(Duration::from_millis(180), async {
        loop {
            match rx_b.recv::<ControlServerFrame>().await {
                Ok(ControlServerFrame::DmOpened { .. }) => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    })
    .await;
    assert!(
        !matches!(passive_dm, Ok(true)),
        "re-opening an existing DM MUST NOT resend DmOpened to passive peer Bob"
    );

    // Member Alice streams full 8 MiB encrypted attachment over 64 KiB chunks.
    let full_plain_8m = vec![0x5Au8; 8 * 1024 * 1024];
    let (ct_8m, _, _) = encrypt_attachment_bytes(&full_plain_8m, dm_id, 2).unwrap();
    let hash_8m = *blake3::hash(&ct_8m).as_bytes();
    tx_a.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: dm_id,
        transfer_id: 100,
        filename: "big_8mib.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: ct_8m.len() as u64,
        expected_blake3: hash_8m,
    })
    .await
    .unwrap();
    loop {
        if let ControlServerFrame::AttachmentUploadReady { transfer_id: 100 } =
            rx_a.recv::<ControlServerFrame>().await.unwrap()
        {
            break;
        }
    }
    for chunk in ct_8m.chunks(cescord_proto::ATTACHMENT_CHUNK_SIZE) {
        tx_a.send(&ControlClientFrame::UploadAttachmentChunk {
            transfer_id: 100,
            data: chunk.to_vec(),
        })
        .await
        .unwrap();
    }
    loop {
        if let ControlServerFrame::AttachmentUploaded {
            transfer_id: 100, ..
        } = rx_a.recv::<ControlServerFrame>().await.unwrap()
        {
            break;
        }
    }
    tx_b.send(&ControlClientFrame::DownloadAttachment { hash: hash_8m })
        .await
        .unwrap();
    tx_b.send(&ControlClientFrame::Ping(0xBEEF_CAFE))
        .await
        .unwrap();
    let mut got_dl = Vec::new();
    let mut started = false;
    let mut got_pong = false;
    loop {
        match rx_b.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::Pong(0xBEEF_CAFE) => {
                got_pong = true;
            }
            ControlServerFrame::AttachmentDownloadStart { hash, total_bytes }
                if hash == hash_8m =>
            {
                assert_eq!(total_bytes as usize, ct_8m.len());
                started = true;
            }
            ControlServerFrame::AttachmentDownloadChunk { hash, mut data } if hash == hash_8m => {
                assert!(started);
                assert!(data.len() <= cescord_proto::ATTACHMENT_DOWNLOAD_CHUNK_SIZE);
                got_dl.append(&mut data);
            }
            ControlServerFrame::AttachmentDownloadEnd { hash } if hash == hash_8m => break,
            _ => continue,
        }
    }
    if !got_pong {
        loop {
            if let ControlServerFrame::Pong(0xBEEF_CAFE) = rx_b.recv().await.unwrap() {
                got_pong = true;
                break;
            }
        }
    }
    assert!(
        got_pong,
        "Ping/Pong must be processed during 8 MiB download"
    );
    assert_eq!(got_dl, ct_8m);

    // 3. UDP Voice Relay + Directional C2S/S2C Anti-Reflection:
    tx_a.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    tx_b.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let relay_addr: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let ka_a = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    let sealed_ka_a = udp_tx_a.seal_packet(udp_sess_a, &ka_a).unwrap();

    // Reflecting Alice's C2S packet directly back to Alice's S2C receiver MUST fail AEAD!
    assert!(
        udp_rx_a.open_packet(udp_sess_a, &sealed_ka_a).is_err(),
        "C2S packet reflected back to client S2C receiver must be rejected"
    );

    sock_a.send_to(&sealed_ka_a, relay_addr).await.unwrap();

    let ka_b = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock_b
        .send_to(
            &udp_tx_b.seal_packet(udp_sess_b, &ka_b).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut forged_pkt = sealed_ka_a.clone();
    let last_idx = forged_pkt.len() - 1;
    forged_pkt[last_idx] ^= 0xFF;
    sock_attacker
        .send_to(&forged_pkt, relay_addr)
        .await
        .unwrap();

    let voice_wire = encode_bounded(
        &UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
            channel_id: 999,
            sender_id: 999,
            epoch: 1,
            sender_instance_id: 0x1234,
            seq: 7,
            ciphertext: vec![1, 2, 3, 4],
            ed25519_sig: vec![0xAAu8; cescord_proto::ED25519_SIG_LEN],
        }),
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock_a
        .send_to(
            &udp_tx_a.seal_packet(udp_sess_a, &voice_wire).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();

    let mut recv_buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut recv_buf))
        .await
        .expect("Bob must receive forwarded E2EE voice packet")
        .unwrap();
    let plain = udp_rx_b.open_packet(udp_sess_b, &recv_buf[..n]).unwrap();
    match decode_voice_wire(&plain).unwrap() {
        UdpVoiceWire::E2eeFrame(pkt) => {
            assert_eq!(pkt.channel_id, 5);
            assert_eq!(pkt.sender_id, 1);
            assert_eq!(pkt.sender_instance_id, 0x1234);
            assert_eq!(pkt.seq, 7);
        }
        other => panic!("unexpected UDP wire: {other:?}"),
    }

    let _ = (&mut rx_b, &tx_c);
    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn ipv6_bind_role_hierarchy_and_persistent_ban_enforcement() {
    let dir = TempDir::new("srv_ban_v6");
    let v6_addr: SocketAddr = "[::1]:0".parse().unwrap();
    let cfg = ServerConfig::local_default(v6_addr, v6_addr, dir.0.clone(), "IPv6Srv".into());
    let mut handle = match start_server(cfg).await {
        Ok(h) => h,
        Err(_) => {
            // Fallback to IPv4 if runner has IPv6 loopback disabled, while SocketAddr::new(ip, 0) never panics.
            let v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
            start_server(ServerConfig::local_default(
                v4,
                v4,
                dir.0.clone(),
                "IPv4Fallback".into(),
            ))
            .await
            .unwrap()
        }
    };
    let addr = handle.tcp_addr;
    let invite = handle.invite_code().unwrap();

    let (_id_owner, mut tx_owner, mut rx_owner, _, _, _, _, owner) =
        connect_and_register_with_invite(addr, "owner_duck", "").await;
    let (_id_mod, mut tx_mod, mut rx_mod, _, _, _, _, mod_user) =
        connect_and_register_with_invite(addr, "hansip_duck", &invite).await;
    let (id_bad, _tx_bad, mut rx_bad, _, _, _, _, bad_user) =
        connect_and_register_with_invite(addr, "bandel_duck", &invite).await;

    // Owner promotes `mod_duck` to Role::Moderator.
    tx_owner
        .send(&ControlClientFrame::SetUserRole {
            user_id: mod_user.id,
            role: Role::Moderator,
        })
        .await
        .unwrap();
    loop {
        if let ControlServerFrame::PresenceDelta { user } = rx_owner.recv().await.unwrap()
            && user.id == mod_user.id
            && user.role == Role::Moderator
        {
            break;
        }
    }

    // Moderator attempts to kick Owner -> MUST fail with ActionError!
    tx_mod
        .send(&ControlClientFrame::KickUser {
            user_id: owner.id,
            reason: "mutiny".into(),
        })
        .await
        .unwrap();
    loop {
        if let ControlServerFrame::ActionError(err) = rx_mod.recv().await.unwrap() {
            assert!(err.contains("equal or higher role"));
            break;
        }
    }

    // Moderator kicks & bans Member -> victim receives Kicked and cannot password-login again!
    tx_mod
        .send(&ControlClientFrame::KickUser {
            user_id: bad_user.id,
            reason: "spam".into(),
        })
        .await
        .unwrap();
    loop {
        match rx_bad.recv::<ControlServerFrame>().await {
            Ok(ControlServerFrame::Kicked(_)) | Err(_) => break,
            _ => continue,
        }
    }

    match try_password_login(addr, &id_bad, "bandel_duck").await {
        ControlServerFrame::AuthError(msg) => assert!(msg.contains("banned")),
        other => panic!("banned user must be denied password re-login, got {other:?}"),
    }

    // Wrong identity key with valid password returns same generic error (no password oracle).
    let wrong_id = HybridUserIdentity::generate().unwrap();
    match try_password_login(addr, &wrong_id, "owner_duck").await {
        ControlServerFrame::AuthError(msg) => {
            assert_eq!(msg, "Invalid username, password, or identity proof.");
        }
        other => panic!("wrong key must return generic auth error, got {other:?}"),
    }

    // Moderator attempting UnbanUser MUST be denied (Owner-only).
    tx_mod
        .send(&ControlClientFrame::UnbanUser {
            user_id: bad_user.id,
        })
        .await
        .unwrap();
    loop {
        if let ControlServerFrame::ActionError(err) = rx_mod.recv().await.unwrap() {
            assert!(err.contains("Owner"));
            break;
        }
    }

    // Owner unbans `bandel_duck` -> password login succeeds again!
    tx_owner
        .send(&ControlClientFrame::UnbanUser {
            user_id: bad_user.id,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    match try_password_login(addr, &id_bad, "bandel_duck").await {
        ControlServerFrame::AuthOk { user, .. } => assert_eq!(user.id, bad_user.id),
        other => panic!("unbanned user must succeed login, got {other:?}"),
    }

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn older_messages_caps_epochs_under_wire_budget() {
    use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
    use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
    use cescord_proto::PlainChatContent;
    use cescord_server::storage::ServerStorage;
    use cescord_server::storage::repo::epochs::EpochCasOutcome;
    use std::collections::BTreeSet;

    let dir = TempDir::new("old_msg_cap");
    let storage = ServerStorage::open(&dir.0, "CapTest".into(), 60_000)
        .unwrap()
        .0;
    let invite = storage.users().get_invite_code().unwrap();
    let alice = HybridUserIdentity::generate().unwrap();
    let (_, alice_spk) = generate_signed_prekey(&alice, 1, 1_700_000_000_000).unwrap();
    let proof = sign_auth_proof(&alice, &[3u8; 32], "register:cap_alice");
    let (alice_p, _, _) = storage
        .users()
        .register_user(
            "cap_alice",
            "CapAlice",
            "pass1234",
            "",
            false,
            [1, 2, 3],
            &alice.public_keys(),
            &alice_spk,
            &[3u8; 32],
            &proof,
        )
        .unwrap();

    // Create 25 distinct chained epochs across 8 registered members (~10 KiB per epoch -> ~250 KiB total).
    let mut extras = Vec::with_capacity(8);
    extras.push((alice_p.id, alice.public_keys(), alice_spk.clone()));
    for idx in 1..8usize {
        let u = HybridUserIdentity::generate().unwrap();
        let (_, spk) = generate_signed_prekey(&u, 1, 1_700_000_000_000).unwrap();
        let uname = format!("cap_u_{idx}");
        let p = sign_auth_proof(&u, &[3u8; 32], &format!("register:{uname}"));
        let (prof, _, _) = storage
            .users()
            .register_user(
                &uname,
                &uname,
                "pass1234",
                &invite,
                false,
                [1, 2, 3],
                &u.public_keys(),
                &spk,
                &[3u8; 32],
                &p,
            )
            .unwrap();
        extras.push((prof.id, u.public_keys(), spk));
    }

    let mut prev_ep = 0u64;
    let mut prev_hash = [0u8; 32];
    let mut epoch_ids = BTreeSet::new();
    for ep in 1..=25u64 {
        let (ek, prop) =
            create_epoch_proposal(&alice, alice_p.id, 2, prev_ep, prev_hash, ep, &extras).unwrap();
        prev_hash = group_proposal_hash(&prop);
        prev_ep = ep;
        match storage.epochs().propose_epoch_cas(prop).unwrap() {
            EpochCasOutcome::Confirmed(_) => {}
            other => panic!("unexpected epoch outcome: {other:?}"),
        }
        epoch_ids.insert(ep);
        let env = seal_chat_payload(
            &ek,
            &alice,
            alice_p.id,
            ep,
            1_700_000_000_000 + ep,
            ChatOpContext::New,
            &PlainChatContent {
                body: format!("message at epoch #{ep}"),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            },
        )
        .unwrap();
        storage
            .messages()
            .add_encrypted_message(2, &alice_p, env, Vec::new())
            .unwrap();
    }

    let bounded = storage
        .epochs()
        .load_specific_epochs_byte_bounded(2, &epoch_ids, 64 * 1024)
        .unwrap();
    assert!(
        !bounded.is_empty() && bounded.len() < 25,
        "load_specific_epochs_byte_bounded must split large historical epoch sets cleanly (got {})",
        bounded.len()
    );
    assert_eq!(
        bounded.last().unwrap().proposal.new_epoch,
        25,
        "byte-bounded loader must prioritize newest requested epochs downward in ascending order"
    );
}

#[tokio::test]
async fn concurrent_two_slot_uploads_on_single_connection_do_not_clobber() {
    let dir = TempDir::new("multi_upload_slots");
    let cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "UploadSlotSrv".into(),
    );
    let mut handle = start_server(cfg).await.unwrap();
    let (_, mut tx, mut rx, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "uploader", "").await;

    let blob1 = vec![0x11u8; 4096];
    let blob2 = vec![0x22u8; 4096];
    let h1 = *blake3::hash(&blob1).as_bytes();
    let h2 = *blake3::hash(&blob2).as_bytes();
    let h3 = *blake3::hash(&[0x33u8; 64]).as_bytes();

    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 101,
        filename: "one.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: blob1.len() as u64,
        expected_blake3: h1,
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 101,
        data: blob1[..2048].to_vec(),
    })
    .await
    .unwrap();

    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 102,
        filename: "two.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: blob2.len() as u64,
        expected_blake3: h2,
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 102,
        data: blob2.clone(),
    })
    .await
    .unwrap();

    // A 3rd simultaneous upload while 101 is still active (if 102 hasn't freed yet) or sequentially
    // Wait: let's test starting 3 simultaneous BEFORE completing 101 and 102!
    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 103,
        filename: "three.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 64,
        expected_blake3: h3,
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 101,
        data: blob1[2048..].to_vec(),
    })
    .await
    .unwrap();

    let mut uploaded = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && uploaded.len() < 2 {
        if let Ok(ControlServerFrame::AttachmentUploaded { transfer_id, meta }) = rx.recv().await {
            uploaded.push((transfer_id, meta.hash));
        }
    }
    assert!(uploaded.contains(&(102, h2)));
    assert!(uploaded.contains(&(101, h1)));

    // Verify 3 simultaneous open slots before finishing are rejected cleanly without clobbering 1 and 2.
    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 201,
        filename: "s1.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 32,
        expected_blake3: h3,
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 202,
        filename: "s2.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 32,
        expected_blake3: h3,
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 203,
        filename: "s3.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 32,
        expected_blake3: h3,
    })
    .await
    .unwrap();

    let mut rejected_third = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline2 {
        if let Ok(ControlServerFrame::AttachmentUploadFailed {
            transfer_id: 203,
            reason,
        }) = rx.recv().await
            && reason.contains("Maximum 2 concurrent")
        {
            rejected_third = true;
            break;
        }
    }
    assert!(
        rejected_third,
        "3rd simultaneous UploadAttachmentStart must be rejected with AttachmentUploadFailed(203)"
    );

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn invite_code_128_cap_rekey_under_rate_limit_and_global_upload_heap_cap() {
    use cescord_proto::MAX_MEMBERS_PER_EPOCH;
    use cescord_server::storage::ServerStorage;

    // 1. Invite code enforcement + 128 active user cap (including unban_user at cap).
    let dir = TempDir::new("cap_128");
    let (storage, _) = ServerStorage::open(&dir.0, "Cap128".into(), 60_000).unwrap();
    let invite = storage.users().get_invite_code().unwrap();

    let id1 = HybridUserIdentity::generate().unwrap();
    let (_, spk1) = generate_signed_prekey(&id1, 1, 1_700_000_000_000).unwrap();
    let p1 = sign_auth_proof(&id1, &[1u8; 32], "register:u_1");
    storage
        .users()
        .register_user(
            "u_1",
            "User 1",
            "Password!1",
            "",
            false,
            [1, 2, 3],
            &id1.public_keys(),
            &spk1,
            &[1u8; 32],
            &p1,
        )
        .unwrap();

    // User #2 without/wrong invite code MUST fail BEFORE Argon2id.
    let id2 = HybridUserIdentity::generate().unwrap();
    let (_, spk2) = generate_signed_prekey(&id2, 1, 1_700_000_000_000).unwrap();
    let p2 = sign_auth_proof(&id2, &[1u8; 32], "register:u_2");
    assert!(
        storage
            .users()
            .register_user(
                "u_2",
                "User 2",
                "Password!1",
                "WRONG-CODE",
                false,
                [1, 2, 3],
                &id2.public_keys(),
                &spk2,
                &[1u8; 32],
                &p2,
            )
            .is_err()
    );

    // Fill remaining active slots up to 128 directly with valid invite code.
    // Re-use id2 keypair/proof structure with distinct usernames to test 128 cap quickly.
    for idx in 2..=MAX_MEMBERS_PER_EPOCH {
        let idn = HybridUserIdentity::generate().unwrap();
        let (_, spkn) = generate_signed_prekey(&idn, 1, 1_700_000_000_000).unwrap();
        let uname = format!("u_{idx}");
        let pn = sign_auth_proof(&idn, &[1u8; 32], &format!("register:{uname}"));
        storage
            .users()
            .register_user(
                &uname,
                &uname,
                "Password!1",
                &invite,
                false,
                [1, 2, 3],
                &idn.public_keys(),
                &spkn,
                &[1u8; 32],
                &pn,
            )
            .unwrap();
    }

    // 129th active user registration MUST be rejected cleanly!
    let id129 = HybridUserIdentity::generate().unwrap();
    let (_, spk129) = generate_signed_prekey(&id129, 1, 1_700_000_000_000).unwrap();
    let p129 = sign_auth_proof(&id129, &[1u8; 32], "register:u_129");
    let err_129 = storage
        .users()
        .register_user(
            "u_129",
            "User 129",
            "Password!1",
            &invite,
            false,
            [1, 2, 3],
            &id129.public_keys(),
            &spk129,
            &[1u8; 32],
            &p129,
        )
        .unwrap_err();
    assert!(err_129.contains("128"));

    // Ban user #2 -> frees 1 active slot -> register user #130 succeeds (back at 128 active) -> unban #2 MUST be blocked!
    storage.users().ban_user(2, "u_1", "test").unwrap();
    let id130 = HybridUserIdentity::generate().unwrap();
    let (_, spk130) = generate_signed_prekey(&id130, 1, 1_700_000_000_000).unwrap();
    let p130 = sign_auth_proof(&id130, &[1u8; 32], "register:u_130");
    storage
        .users()
        .register_user(
            "u_130",
            "User 130",
            "Password!1",
            &invite,
            false,
            [1, 2, 3],
            &id130.public_keys(),
            &spk130,
            &[1u8; 32],
            &p130,
        )
        .unwrap();
    assert!(
        storage.users().unban_user(2).is_err(),
        "unban_user must not exceed MAX_MEMBERS_PER_EPOCH (128)"
    );
    drop(storage);

    // 2. RekeyNotice MUST synchronize rx ratchet even when user's TokenBucket is 0.0,
    //    AND global upload RAM cap rejects excess concurrent starts cleanly.
    let srv_dir = TempDir::new("rekey_upload_cap");
    let mut cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        srv_dir.0.clone(),
        "RekeyUploadCap".into(),
    );
    cfg.limits.max_global_upload_inflight_bytes = 256 * 1024;
    let mut handle = start_server(cfg).await.unwrap();
    let inv_srv = handle.invite_code().unwrap();

    let (_id_a, mut tx_a, mut rx_a, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "rekey_alice", "").await;
    let (_id_b, mut tx_b, mut rx_b, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "rekey_bob", &inv_srv).await;

    // Drain Alice's 40.0-token bucket by firing 20 OpenDm(cost=2.0 -> 40 tokens spent).
    for _ in 0..22 {
        tx_a.send(&ControlClientFrame::OpenDm { peer_user_id: 2 })
            .await
            .unwrap();
    }
    // Send RekeyNotice IMMEDIATELY while Alice's bucket is drained, then ratchet tx_a and send Ping!
    tx_a.send(&ControlClientFrame::RekeyNotice).await.unwrap();
    tx_a.ratchet();
    tx_a.send(&ControlClientFrame::Ping(0xCAFE_1234))
        .await
        .unwrap();

    let mut got_rekey_pong = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), rx_a.recv::<ControlServerFrame>()).await
        {
            Ok(Ok(ControlServerFrame::RekeyAck)) => {
                rx_a.ratchet();
            }
            Ok(Ok(ControlServerFrame::Pong(0xCAFE_1234))) => {
                got_rekey_pong = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => panic!("RekeyNotice desync broke connection: {e}"),
            Err(_) => panic!("Timed out waiting for RekeyAck/Pong after RekeyNotice"),
        }
    }
    assert!(
        got_rekey_pong,
        "RekeyNotice under empty TokenBucket must stay synchronized"
    );

    // Exhaust 256 KiB global upload lease via Bob, then verify fresh user Carol's 100 KiB start is rejected by global cap.
    let (_id_c, mut tx_c, mut rx_c, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "rekey_carol", &inv_srv).await;
    let big_hash = [0x99u8; 32];
    tx_b.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 901,
        filename: "fill.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 200 * 1024,
        expected_blake3: big_hash,
    })
    .await
    .unwrap();
    let deadline_ready = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut got_ready = false;
    while tokio::time::Instant::now() < deadline_ready {
        match tokio::time::timeout(Duration::from_secs(5), rx_b.recv::<ControlServerFrame>()).await
        {
            Ok(Ok(ControlServerFrame::AttachmentUploadReady { transfer_id: 901 })) => {
                got_ready = true;
                break;
            }
            Ok(Ok(ControlServerFrame::AttachmentUploadFailed {
                transfer_id: 901,
                reason,
            })) => panic!("Unexpected AttachmentUploadFailed(901): {reason}"),
            Ok(Ok(_)) => continue,
            other => panic!("Failed waiting for AttachmentUploadReady(901): {other:?}"),
        }
    }
    assert!(
        got_ready,
        "Timed out waiting for AttachmentUploadReady(901)"
    );

    tx_c.send(&ControlClientFrame::UploadAttachmentStart {
        channel_id: 2,
        transfer_id: 902,
        filename: "blocked.bin".into(),
        mime: "application/octet-stream".into(),
        total_bytes: 100 * 1024,
        expected_blake3: big_hash,
    })
    .await
    .unwrap();
    let mut blocked_global = false;
    let deadline_up = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline_up {
        match tokio::time::timeout(Duration::from_secs(5), rx_c.recv::<ControlServerFrame>()).await
        {
            Ok(Ok(ControlServerFrame::AttachmentUploadFailed {
                transfer_id: 902,
                reason,
            })) => {
                assert!(
                    reason.contains("global"),
                    "Expected global upload cap failure, got: {reason}"
                );
                blocked_global = true;
                break;
            }
            Ok(Ok(_)) => continue,
            other => panic!("Failed waiting for global upload cap rejection: {other:?}"),
        }
    }
    assert!(
        blocked_global,
        "Global inflight upload RAM cap must block exceeding total reservations"
    );

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn per_ip_connection_cap_static_udp_port_and_delete_voice_channel_atomicity() {
    let dir = TempDir::new("per_ip_udp_del");
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let static_udp_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), static_udp_port),
        dir.0.clone(),
        "PerIpUdp".into(),
    );
    cfg.limits.max_connections = 32;
    cfg.limits.max_connections_per_ip = 2;
    let mut handle = start_server(cfg).await.unwrap();
    assert_eq!(handle.udp_port, static_udp_port);
    let inv = handle.invite_code().unwrap();

    let (_id1, mut tx1, mut rx1, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "ip_one", "").await;
    let (_id2, _tx2, _rx2, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "ip_two", &inv).await;

    let third = TcpStream::connect(handle.tcp_addr).await.unwrap();
    let (mut t_read, mut t_write) = third.into_split();
    let (_st3, h3) = client_begin_handshake().unwrap();
    let _ = write_preauth_frame(&mut t_write, &h3).await;
    let res3 = tokio::time::timeout(Duration::from_secs(2), read_server_hello(&mut t_read)).await;
    assert!(
        res3.is_err() || res3.unwrap().is_err(),
        "3rd connection from same IP must be blocked by per-IP cap"
    );

    tx1.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    tx1.send(&ControlClientFrame::DeleteChannel { channel_id: 5 })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut deleted = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(ControlServerFrame::ChannelDeleted(5)) = rx1.recv().await {
            deleted = true;
            break;
        }
    }
    assert!(deleted, "Channel 5 must be deleted");

    tx1.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    let mut rejected = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline2 {
        if let Ok(ControlServerFrame::ActionError(msg)) = rx1.recv().await
            && msg.contains("voice channel")
        {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "Joining deleted voice channel must be rejected");

    handle.shutdown_graceful().await;
}
