use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::{ChatOpContext, encrypt_attachment_bytes, seal_chat_payload};
use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::group_keys::{create_epoch_proposal, group_proposal_hash};
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, client_begin_handshake, client_finish_handshake,
    read_server_hello, write_preauth_frame,
};
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{
    ClientHello, ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN, MAX_MEMBERS_PER_EPOCH,
    MAX_SERVER_FRAME_LEN, MAX_UDP_PACKET_LEN, PlainChatContent, Role, SecretToken, UdpVoiceWire,
    UserProfile, VoiceE2eePacket,
};
use cescord_server::rate_limit::HandshakeRateLimiter;
use cescord_server::storage::ServerStorage;
use cescord_server::storage::repo::epochs::EpochCasOutcome;
use cescord_server::{SecurityEventKind, ServerConfig, start_server};
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);
const RECV_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_PASSWORD: &str = "StrongPass!9";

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

async fn recv_frame(
    rx: &mut EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
) -> ControlServerFrame {
    tokio::time::timeout(RECV_TIMEOUT, rx.recv::<ControlServerFrame>())
        .await
        .expect("timed out waiting for server frame")
        .expect("failed reading server frame")
}

async fn recv_matching<T>(
    rx: &mut EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
    mut pred: impl FnMut(ControlServerFrame) -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + RECV_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for matching frame");
        let frame = tokio::time::timeout(rem, rx.recv::<ControlServerFrame>())
            .await
            .expect("timed out waiting for frame")
            .expect("failed reading frame");
        if let Some(val) = pred(frame) {
            return val;
        }
    }
}

async fn open_authed_transport(
    addr: SocketAddr,
) -> (
    cescord_crypto::transport::SessionKeyMaterial,
    EncryptedTcpWriter<tokio::net::tcp::OwnedWriteHalf>,
    EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    let (hs_state, hello): (_, ClientHello) = client_begin_handshake().unwrap();
    write_preauth_frame(&mut w, &hello).await.unwrap();
    let server_hello = read_server_hello(&mut r).await.unwrap();
    let keys = client_finish_handshake(hs_state, &server_hello, None).unwrap();

    let tx = EncryptedTcpWriter::new(
        w,
        keys.c2s_tcp_cipher.clone(),
        keys.rekey_chain_key.clone(),
        "c2s",
        MAX_AUTH_FRAME_LEN,
    );
    let rx = EncryptedTcpReader::new(
        r,
        keys.s2c_tcp_cipher.clone(),
        keys.rekey_chain_key.clone(),
        "s2c",
        MAX_SERVER_FRAME_LEN,
    );
    (keys, tx, rx)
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
    UserProfile,
    SecretToken,
) {
    let id = HybridUserIdentity::generate().unwrap();
    let (_, spk) = generate_signed_prekey(&id, 1, 1_700_000_000_000).unwrap();
    let (keys, mut tx, mut rx) = open_authed_transport(addr).await;

    let ctx = format!("register:{username}");
    let proof = sign_auth_proof(&id, &keys.transcript_hash, &ctx);
    tx.send(&ControlClientFrame::Register {
        username: username.into(),
        display_name: username.into(),
        password: TEST_PASSWORD.into(),
        invite_code: invite_code.into(),
        duck_color: [240, 200, 40],
        public_keys: id.public_keys(),
        signed_prekey: spk,
        auth_proof: proof,
    })
    .await
    .unwrap();

    match recv_frame(&mut rx).await {
        ControlServerFrame::AuthOk {
            user,
            token,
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
            token,
        ),
        other => panic!("expected AuthOk, got {other:?}"),
    }
}

async fn login_password_raw(
    addr: SocketAddr,
    id: &HybridUserIdentity,
    username: &str,
) -> (
    ControlServerFrame,
    EncryptedTcpWriter<tokio::net::tcp::OwnedWriteHalf>,
    EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
    UdpVoiceSender,
    UdpVoiceReceiver,
) {
    let (keys, mut tx, mut rx) = open_authed_transport(addr).await;
    let ctx = format!("login:{username}");
    let proof = sign_auth_proof(id, &keys.transcript_hash, &ctx);
    tx.send(&ControlClientFrame::Login {
        username: username.into(),
        password: TEST_PASSWORD.into(),
        auth_proof: proof,
    })
    .await
    .unwrap();
    let frame = recv_frame(&mut rx).await;
    (
        frame,
        tx,
        rx,
        UdpVoiceSender::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S),
        UdpVoiceReceiver::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C),
    )
}

async fn login_token_raw(
    addr: SocketAddr,
    id: &HybridUserIdentity,
    username: &str,
    token: &SecretToken,
) -> (
    ControlServerFrame,
    EncryptedTcpWriter<tokio::net::tcp::OwnedWriteHalf>,
    EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
) {
    let (keys, mut tx, mut rx) = open_authed_transport(addr).await;
    let ctx = format!("token:{username}");
    let proof = sign_auth_proof(id, &keys.transcript_hash, &ctx);
    tx.send(&ControlClientFrame::LoginWithToken {
        token: token.clone(),
        auth_proof: proof,
    })
    .await
    .unwrap();
    let frame = recv_frame(&mut rx).await;
    (frame, tx, rx)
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

    let (_id_a, mut tx_a, mut rx_a, udp_sess_a, udp_port, mut udp_tx_a, mut udp_rx_a, alice, _) =
        connect_and_register_with_invite(tcp_addr, "alice_net", "").await;
    let (_id_b, mut tx_b, mut rx_b, udp_sess_b, _, mut udp_tx_b, mut udp_rx_b, bob, _) =
        connect_and_register_with_invite(tcp_addr, "bob_net", &invite).await;
    let (_id_c, mut tx_c, mut rx_c, _, _, _, _, _, _) =
        connect_and_register_with_invite(tcp_addr, "carol_net", &invite).await;

    let fourth = TcpStream::connect(tcp_addr).await.unwrap();
    let (mut f_read, mut f_write) = fourth.into_split();
    let (_st4, h4) = client_begin_handshake().unwrap();
    let _ = write_preauth_frame(&mut f_write, &h4).await;
    let res4 = tokio::time::timeout(Duration::from_secs(2), read_server_hello(&mut f_read)).await;
    assert!(
        res4.is_err() || res4.unwrap().is_err(),
        "4th connection above max_connections must be rejected"
    );

    let audit_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if handle
            .recent_audit_events()
            .iter()
            .any(|e| e.kind == SecurityEventKind::ConnectionCapReached)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < audit_deadline,
            "audit log must record ConnectionCapReached"
        );
        tokio::task::yield_now().await;
    }

    // Private DM Attachment ACL isolation: Alice uploads inside DM(Alice, Bob); Carol must be denied.
    tx_a.send(&ControlClientFrame::OpenDm {
        peer_user_id: bob.id,
    })
    .await
    .unwrap();
    let dm_id = recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::DmOpened { channel, .. } => Some(channel.id),
        _ => None,
    })
    .await;
    recv_matching(&mut rx_b, |f| match f {
        ControlServerFrame::DmOpened { channel, .. } if channel.id == dm_id => Some(()),
        _ => None,
    })
    .await;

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
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::AttachmentUploadReady { transfer_id: 99 } => Some(()),
        _ => None,
    })
    .await;
    tx_a.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 99,
        data: ct.clone(),
    })
    .await
    .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::AttachmentUploaded {
            transfer_id: 99, ..
        } => Some(()),
        _ => None,
    })
    .await;

    tx_c.send(&ControlClientFrame::DownloadAttachment { hash: blob_hash })
        .await
        .unwrap();
    let carol_denied = recv_matching(&mut rx_c, |f| match f {
        ControlServerFrame::AttachmentDownloadFailed { hash, reason } if hash == blob_hash => {
            Some(reason)
        }
        ControlServerFrame::AttachmentDownloadStart { .. }
        | ControlServerFrame::AttachmentDownloadChunk { .. } => {
            panic!("Carol non-member must never download Alice/Bob DM attachment");
        }
        _ => None,
    })
    .await;
    assert!(!carol_denied.is_empty());

    // Reopening existing DM notifies Alice only, never Bob passively.
    tx_a.send(&ControlClientFrame::OpenDm {
        peer_user_id: bob.id,
    })
    .await
    .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::DmOpened { channel, .. } if channel.id == dm_id => Some(()),
        _ => None,
    })
    .await;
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
        "re-opening an existing DM must not resend DmOpened to passive peer Bob"
    );

    // Stream full 8 MiB encrypted attachment over 64 KiB chunks with concurrent Ping/Pong.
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
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::AttachmentUploadReady { transfer_id: 100 } => Some(()),
        _ => None,
    })
    .await;
    for chunk in ct_8m.chunks(cescord_proto::ATTACHMENT_CHUNK_SIZE) {
        tx_a.send(&ControlClientFrame::UploadAttachmentChunk {
            transfer_id: 100,
            data: chunk.to_vec(),
        })
        .await
        .unwrap();
    }
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::AttachmentUploaded {
            transfer_id: 100, ..
        } => Some(()),
        _ => None,
    })
    .await;

    tx_b.send(&ControlClientFrame::DownloadAttachment { hash: hash_8m })
        .await
        .unwrap();
    tx_b.send(&ControlClientFrame::Ping(0xBEEF_CAFE))
        .await
        .unwrap();
    let mut got_dl = Vec::new();
    let mut started = false;
    let mut got_pong = false;
    recv_matching(&mut rx_b, |f| match f {
        ControlServerFrame::Pong(0xBEEF_CAFE) => {
            got_pong = true;
            None
        }
        ControlServerFrame::AttachmentDownloadStart { hash, total_bytes } if hash == hash_8m => {
            assert_eq!(total_bytes as usize, ct_8m.len());
            started = true;
            None
        }
        ControlServerFrame::AttachmentDownloadChunk { hash, mut data } if hash == hash_8m => {
            assert!(started);
            assert!(data.len() <= cescord_proto::ATTACHMENT_DOWNLOAD_CHUNK_SIZE);
            got_dl.append(&mut data);
            None
        }
        ControlServerFrame::AttachmentDownloadEnd { hash } if hash == hash_8m => Some(()),
        _ => None,
    })
    .await;
    if !got_pong {
        recv_matching(&mut rx_b, |f| match f {
            ControlServerFrame::Pong(0xBEEF_CAFE) => Some(()),
            _ => None,
        })
        .await;
    }
    assert_eq!(got_dl, ct_8m);

    // UDP Voice Relay + Directional C2S/S2C Anti-Reflection.
    tx_a.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == alice.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    tx_b.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    recv_matching(&mut rx_b, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == bob.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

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
    let sealed_ka_b = udp_tx_b.seal_packet(udp_sess_b, &ka_b).unwrap();
    sock_b.send_to(&sealed_ka_b, relay_addr).await.unwrap();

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
    let sealed_voice = udp_tx_a.seal_packet(udp_sess_a, &voice_wire).unwrap();

    // Retry briefly until the server registers Bob's KeepAlive source address.
    let mut recv_buf = [0u8; 1500];
    let n = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            sock_b.send_to(&sealed_ka_b, relay_addr).await.unwrap();
            sock_a.send_to(&sealed_voice, relay_addr).await.unwrap();
            match tokio::time::timeout(Duration::from_millis(50), sock_b.recv_from(&mut recv_buf))
                .await
            {
                Ok(Ok((n, _))) => break n,
                _ => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "Bob must receive forwarded E2EE voice packet"
                    );
                }
            }
        }
    };
    let plain = udp_rx_b.open_packet(udp_sess_b, &recv_buf[..n]).unwrap();
    match decode_voice_wire(&plain).unwrap() {
        UdpVoiceWire::E2eeFrame(pkt) => {
            assert_eq!(pkt.channel_id, 5);
            assert_eq!(pkt.sender_id, alice.id);
            assert_eq!(pkt.sender_instance_id, 0x1234);
            assert_eq!(pkt.seq, 7);
        }
        other => panic!("unexpected UDP wire: {other:?}"),
    }

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn ipv6_loopback_bind_when_available() {
    let dir = TempDir::new("srv_v6_only");
    let v6_addr: SocketAddr = "[::1]:0".parse().unwrap();
    let cfg = ServerConfig::local_default(v6_addr, v6_addr, dir.0.clone(), "IPv6Srv".into());
    match start_server(cfg).await {
        Ok(mut handle) => {
            assert!(handle.tcp_addr.is_ipv6());
            let (_, _, _, _, _, _, _, _, _) =
                connect_and_register_with_invite(handle.tcp_addr, "v6_user", "").await;
            handle.shutdown_graceful().await;
        }
        Err(err) => {
            assert!(
                err.contains("10049")
                    || err.to_lowercase().contains("cannot assign")
                    || err.to_lowercase().contains("address family")
                    || err.to_lowercase().contains("not available"),
                "unexpected IPv6 bind failure: {err}"
            );
            eprintln!("skipping IPv6 loopback assertion (host has IPv6 disabled): {err}");
        }
    }
}

#[tokio::test]
async fn role_hierarchy_and_persistent_ban_enforcement() {
    let dir = TempDir::new("srv_ban");
    let v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut handle = start_server(ServerConfig::local_default(
        v4,
        v4,
        dir.0.clone(),
        "RoleSrv".into(),
    ))
    .await
    .unwrap();
    let addr = handle.tcp_addr;
    let invite = handle.invite_code().unwrap();

    let (_id_owner, mut tx_owner, mut rx_owner, _, _, _, _, owner, _) =
        connect_and_register_with_invite(addr, "owner_duck", "").await;
    let (_id_mod, mut tx_mod, mut rx_mod, _, _, _, _, mod_user, _) =
        connect_and_register_with_invite(addr, "mod_duck", &invite).await;
    let (id_bad, _tx_bad, mut rx_bad, _, _, _, _, bad_user, _) =
        connect_and_register_with_invite(addr, "bad_duck", &invite).await;

    // Owner promotes `mod_duck` to Role::Moderator.
    tx_owner
        .send(&ControlClientFrame::SetUserRole {
            user_id: mod_user.id,
            role: Role::Moderator,
        })
        .await
        .unwrap();
    recv_matching(&mut rx_owner, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == mod_user.id && user.role == Role::Moderator =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    // Moderator attempts to kick Owner -> rejected.
    tx_mod
        .send(&ControlClientFrame::KickUser {
            user_id: owner.id,
            reason: "mutiny".into(),
        })
        .await
        .unwrap();
    let kick_err = recv_matching(&mut rx_mod, |f| match f {
        ControlServerFrame::ActionError(err) => Some(err),
        _ => None,
    })
    .await;
    assert!(kick_err.contains("equal or higher role"));

    // Moderator kicks and bans `bad_duck`.
    tx_mod
        .send(&ControlClientFrame::KickUser {
            user_id: bad_user.id,
            reason: "spam".into(),
        })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + RECV_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "victim must be kicked/disconnected");
        match tokio::time::timeout(rem, rx_bad.recv::<ControlServerFrame>()).await {
            Ok(Ok(ControlServerFrame::Kicked(_))) | Ok(Err(_)) => break,
            Ok(Ok(_)) => continue,
            Err(_) => panic!("timed out waiting for kick notification"),
        }
    }

    match login_password_raw(addr, &id_bad, "bad_duck").await.0 {
        ControlServerFrame::AuthError(msg) => assert!(msg.contains("banned")),
        other => panic!("banned user must be denied password re-login, got {other:?}"),
    }

    // Wrong identity key with valid password returns identical generic error.
    let wrong_id = HybridUserIdentity::generate().unwrap();
    match login_password_raw(addr, &wrong_id, "owner_duck").await.0 {
        ControlServerFrame::AuthError(msg) => {
            assert_eq!(msg, "Invalid username, password, or identity proof.");
        }
        other => panic!("wrong key must return generic auth error, got {other:?}"),
    }

    // Moderator attempting UnbanUser must be denied (Owner-only).
    tx_mod
        .send(&ControlClientFrame::UnbanUser {
            user_id: bad_user.id,
        })
        .await
        .unwrap();
    let unban_err = recv_matching(&mut rx_mod, |f| match f {
        ControlServerFrame::ActionError(err) => Some(err),
        _ => None,
    })
    .await;
    assert!(unban_err.contains("Owner"));

    // Owner unbans `bad_duck` and waits for BannedUsersUpdated before retrying login.
    tx_owner
        .send(&ControlClientFrame::UnbanUser {
            user_id: bad_user.id,
        })
        .await
        .unwrap();
    recv_matching(&mut rx_owner, |f| match f {
        ControlServerFrame::BannedUsersUpdated(banned_users)
            if !banned_users.iter().any(|u| u.user_id == bad_user.id) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    match login_password_raw(addr, &id_bad, "bad_duck").await.0 {
        ControlServerFrame::AuthOk { user, .. } => assert_eq!(user.id, bad_user.id),
        other => panic!("unbanned user must succeed login, got {other:?}"),
    }

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn older_messages_caps_epochs_under_wire_budget() {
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
            TEST_PASSWORD,
            "",
            false,
            [1, 2, 3],
            &alice.public_keys(),
            &alice_spk,
            &[3u8; 32],
            &proof,
        )
        .unwrap();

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
                TEST_PASSWORD,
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
    let (_, mut tx, mut rx, _, _, _, _, _, _) =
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
    recv_matching(&mut rx, |f| match f {
        ControlServerFrame::AttachmentUploadReady { transfer_id: 101 } => Some(()),
        _ => None,
    })
    .await;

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
    recv_matching(&mut rx, |f| match f {
        ControlServerFrame::AttachmentUploadReady { transfer_id: 102 } => Some(()),
        _ => None,
    })
    .await;

    // A 3rd simultaneous start while 101 and 102 are open must be rejected cleanly.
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
    let rej_reason = recv_matching(&mut rx, |f| match f {
        ControlServerFrame::AttachmentUploadFailed {
            transfer_id: 103,
            reason,
        } => Some(reason),
        _ => None,
    })
    .await;
    assert!(rej_reason.contains("Maximum 2 concurrent"));

    // Both authorized slots 101 and 102 complete cleanly without clobbering each other.
    tx.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 101,
        data: blob1[..2048].to_vec(),
    })
    .await
    .unwrap();
    tx.send(&ControlClientFrame::UploadAttachmentChunk {
        transfer_id: 102,
        data: blob2.clone(),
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
    while uploaded.len() < 2 {
        let pair = recv_matching(&mut rx, |f| match f {
            ControlServerFrame::AttachmentUploaded { transfer_id, meta } => {
                Some((transfer_id, meta.hash))
            }
            _ => None,
        })
        .await;
        uploaded.push(pair);
    }
    assert!(uploaded.contains(&(102, h2)));
    assert!(uploaded.contains(&(101, h1)));

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn invite_code_128_cap_rekey_under_rate_limit_and_global_upload_heap_cap() {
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
            TEST_PASSWORD,
            "",
            false,
            [1, 2, 3],
            &id1.public_keys(),
            &spk1,
            &[1u8; 32],
            &p1,
        )
        .unwrap();

    let id2 = HybridUserIdentity::generate().unwrap();
    let (_, spk2) = generate_signed_prekey(&id2, 1, 1_700_000_000_000).unwrap();
    let p2 = sign_auth_proof(&id2, &[1u8; 32], "register:u_2");
    assert!(
        storage
            .users()
            .register_user(
                "u_2",
                "User 2",
                TEST_PASSWORD,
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

    let mut user2_id = 0u64;
    for idx in 2..=MAX_MEMBERS_PER_EPOCH {
        let idn = HybridUserIdentity::generate().unwrap();
        let (_, spkn) = generate_signed_prekey(&idn, 1, 1_700_000_000_000).unwrap();
        let uname = format!("u_{idx}");
        let pn = sign_auth_proof(&idn, &[1u8; 32], &format!("register:{uname}"));
        let (prof, _, _) = storage
            .users()
            .register_user(
                &uname,
                &uname,
                TEST_PASSWORD,
                &invite,
                false,
                [1, 2, 3],
                &idn.public_keys(),
                &spkn,
                &[1u8; 32],
                &pn,
            )
            .unwrap();
        if idx == 2 {
            user2_id = prof.id;
        }
    }

    let id129 = HybridUserIdentity::generate().unwrap();
    let (_, spk129) = generate_signed_prekey(&id129, 1, 1_700_000_000_000).unwrap();
    let p129 = sign_auth_proof(&id129, &[1u8; 32], "register:u_129");
    let err_129 = storage
        .users()
        .register_user(
            "u_129",
            "User 129",
            TEST_PASSWORD,
            &invite,
            false,
            [1, 2, 3],
            &id129.public_keys(),
            &spk129,
            &[1u8; 32],
            &p129,
        )
        .unwrap_err();
    assert!(err_129.to_string().contains("128"));

    storage.users().ban_user(user2_id, "u_1", "test").unwrap();
    let id130 = HybridUserIdentity::generate().unwrap();
    let (_, spk130) = generate_signed_prekey(&id130, 1, 1_700_000_000_000).unwrap();
    let p130 = sign_auth_proof(&id130, &[1u8; 32], "register:u_130");
    storage
        .users()
        .register_user(
            "u_130",
            "User 130",
            TEST_PASSWORD,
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
        storage.users().unban_user(user2_id).is_err(),
        "unban_user must not exceed MAX_MEMBERS_PER_EPOCH (128)"
    );
    drop(storage);

    // RekeyNotice must synchronize rx ratchet even when user's TokenBucket is empty.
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

    let (_id_a, mut tx_a, mut rx_a, _, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "rekey_alice", "").await;
    let (_id_b, mut tx_b, mut rx_b, _, _, _, _, bob, _) =
        connect_and_register_with_invite(handle.tcp_addr, "rekey_bob", &inv_srv).await;

    // Drain Alice's 40.0-token bucket by firing 22 OpenDm(cost=2.0 -> 44 tokens attempted).
    for _ in 0..22 {
        tx_a.send(&ControlClientFrame::OpenDm {
            peer_user_id: bob.id,
        })
        .await
        .unwrap();
    }
    tx_a.send(&ControlClientFrame::RekeyNotice).await.unwrap();
    tx_a.ratchet().expect("ratchet client tx");
    tx_a.send(&ControlClientFrame::Ping(0xCAFE_1234))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + RECV_TIMEOUT;
    let mut got_rekey_pong = false;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, rx_a.recv::<ControlServerFrame>()).await {
            Ok(Ok(ControlServerFrame::RekeyAck)) => {
                rx_a.ratchet().expect("ratchet client rx");
            }
            Ok(Ok(ControlServerFrame::Pong(0xCAFE_1234))) => {
                got_rekey_pong = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => panic!("RekeyNotice desync broke connection: {e}"),
            Err(_) => panic!("timed out waiting for RekeyAck/Pong after RekeyNotice"),
        }
    }
    assert!(
        got_rekey_pong,
        "RekeyNotice under empty TokenBucket must stay synchronized"
    );

    let (_id_c, mut tx_c, mut rx_c, _, _, _, _, _, _) =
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
    recv_matching(&mut rx_b, |f| match f {
        ControlServerFrame::AttachmentUploadReady { transfer_id: 901 } => Some(()),
        ControlServerFrame::AttachmentUploadFailed {
            transfer_id: 901,
            reason,
        } => panic!("unexpected AttachmentUploadFailed(901): {reason}"),
        _ => None,
    })
    .await;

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
    let blocked_reason = recv_matching(&mut rx_c, |f| match f {
        ControlServerFrame::AttachmentUploadFailed {
            transfer_id: 902,
            reason,
        } => Some(reason),
        _ => None,
    })
    .await;
    assert!(
        blocked_reason.contains("global"),
        "expected global upload cap failure, got: {blocked_reason}"
    );

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn single_account_takeover_evicts_old_session_and_rotates_token() {
    let dir = TempDir::new("single_session");
    let cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "SingleSess".into(),
    );
    let mut handle = start_server(cfg).await.unwrap();
    let addr = handle.tcp_addr;

    let (id_a, _tx1, mut rx1, _us1, _port, _utx1, _urx1, _alice, token1) =
        connect_and_register_with_invite(addr, "solo_alice", "").await;

    // Password login from a second device must evict session #1 and issue a rotated token2.
    let (frame2, _tx2, mut rx2, _utx2, _urx2) = login_password_raw(addr, &id_a, "solo_alice").await;
    let token2 = match frame2 {
        ControlServerFrame::AuthOk { token, .. } => token,
        other => panic!("expected AuthOk on takeover login, got {other:?}"),
    };
    assert_ne!(token1.as_bytes(), token2.as_bytes());

    let kicked1 = recv_matching(&mut rx1, |f| match f {
        ControlServerFrame::Kicked(reason) => Some(reason),
        _ => None,
    })
    .await;
    assert!(kicked1.starts_with("Session replaced"));

    // Burned token1 must fail LoginWithToken.
    match login_token_raw(addr, &id_a, "solo_alice", &token1).await.0 {
        ControlServerFrame::AuthError(_) => {}
        other => panic!("revoked token1 must fail LoginWithToken, got {other:?}"),
    }

    // Token login with token2 must evict session #2 and rotate to token3.
    let (frame3, _tx3, _rx3) = login_token_raw(addr, &id_a, "solo_alice", &token2).await;
    let token3 = match frame3 {
        ControlServerFrame::AuthOk { token, .. } => token,
        other => panic!("expected AuthOk on token2 takeover, got {other:?}"),
    };
    assert_ne!(token2.as_bytes(), token3.as_bytes());

    let kicked2 = recv_matching(&mut rx2, |f| match f {
        ControlServerFrame::Kicked(reason) => Some(reason),
        _ => None,
    })
    .await;
    assert!(kicked2.starts_with("Session replaced"));

    // Burned token2 must fail LoginWithToken.
    match login_token_raw(addr, &id_a, "solo_alice", &token2).await.0 {
        ControlServerFrame::AuthError(_) => {}
        other => panic!("revoked token2 must fail LoginWithToken, got {other:?}"),
    }

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn concurrent_join_voice_flood_does_not_stall_udp_relay() {
    let dir = TempDir::new("voice_flood");
    let cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "VoiceFlood".into(),
    );
    let mut handle = start_server(cfg).await.unwrap();
    let inv = handle.invite_code().unwrap();

    let (_id_a, mut tx_a, mut rx_a, us_a, udp_port, mut utx_a, _urx_a, alice, _) =
        connect_and_register_with_invite(handle.tcp_addr, "vf_alice", "").await;
    let (_id_b, mut tx_b, mut rx_b, us_b, _, mut utx_b, mut urx_b, bob, _) =
        connect_and_register_with_invite(handle.tcp_addr, "vf_bob", &inv).await;
    let (_id_c, mut tx_c, mut _rx_c, _, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "vf_carol", &inv).await;

    tx_a.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    tx_b.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == alice.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    recv_matching(&mut rx_b, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == bob.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    let relay_addr: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ka = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock_a
        .send_to(&utx_a.seal_packet(us_a, &ka).unwrap(), relay_addr)
        .await
        .unwrap();
    let sealed_ka_b = utx_b.seal_packet(us_b, &ka).unwrap();
    sock_b.send_to(&sealed_ka_b, relay_addr).await.unwrap();

    // Flood JoinVoice/LeaveVoice and bogus channel joins concurrently.
    let flood_task = tokio::spawn(async move {
        for _ in 0..30 {
            let _ = tx_c
                .send(&ControlClientFrame::JoinVoice { channel_id: 5 })
                .await;
            let _ = tx_c
                .send(&ControlClientFrame::JoinVoice { channel_id: 999 })
                .await;
            let _ = tx_c.send(&ControlClientFrame::LeaveVoice).await;
        }
    });

    let mut received = 0usize;
    let mut recv_buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    for seq in 1..=10u64 {
        let wire = encode_bounded(
            &UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
                channel_id: 5,
                sender_id: alice.id,
                epoch: 1,
                sender_instance_id: 77,
                seq,
                ciphertext: vec![0x42; 16],
                ed25519_sig: vec![0x55u8; cescord_proto::ED25519_SIG_LEN],
            }),
            MAX_UDP_PACKET_LEN,
        )
        .unwrap();
        let pkt = utx_a.seal_packet(us_a, &wire).unwrap();
        sock_b.send_to(&sealed_ka_b, relay_addr).await.unwrap();
        sock_a.send_to(&pkt, relay_addr).await.unwrap();
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(40), sock_b.recv_from(&mut recv_buf))
                    .await
                && let Ok(plain) = urx_b.open_packet(us_b, &recv_buf[..n])
                && matches!(decode_voice_wire(&plain), Ok(UdpVoiceWire::E2eeFrame(_)))
            {
                received += 1;
                break;
            }
        }
    }
    let _ = flood_task.await;
    assert!(
        received >= 5,
        "UDP relay must keep forwarding during concurrent JoinVoice flood (received={received}/10)"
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

    let (_id1, mut tx1, mut rx1, us1, udp_port, mut utx1, _urx1, u1, _) =
        connect_and_register_with_invite(handle.tcp_addr, "ip_one", "").await;
    let (_id2, mut tx2, mut rx2, us2, _, mut utx2, mut urx2, u2, _) =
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
    tx2.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    recv_matching(&mut rx1, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == u1.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    recv_matching(&mut rx2, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == u2.id && user.voice_channel == Some(5) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    let relay_addr: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();
    let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ka = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock1
        .send_to(&utx1.seal_packet(us1, &ka).unwrap(), relay_addr)
        .await
        .unwrap();
    let sealed_ka2 = utx2.seal_packet(us2, &ka).unwrap();
    sock2.send_to(&sealed_ka2, relay_addr).await.unwrap();

    tx1.send(&ControlClientFrame::DeleteChannel { channel_id: 5 })
        .await
        .unwrap();
    recv_matching(&mut rx1, |f| match f {
        ControlServerFrame::ChannelDeleted(5) => Some(()),
        _ => None,
    })
    .await;

    // After channel deletion, UDP relay must immediately stop forwarding packets for channel 5.
    let wire_after = encode_bounded(
        &UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
            channel_id: 5,
            sender_id: u1.id,
            epoch: 1,
            sender_instance_id: 9,
            seq: 1,
            ciphertext: vec![1, 2, 3],
            ed25519_sig: vec![0x77u8; cescord_proto::ED25519_SIG_LEN],
        }),
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock1
        .send_to(&utx1.seal_packet(us1, &wire_after).unwrap(), relay_addr)
        .await
        .unwrap();
    let mut buf = [0u8; 1500];
    let leaked = tokio::time::timeout(Duration::from_millis(120), sock2.recv_from(&mut buf)).await;
    assert!(
        leaked.is_err()
            || !leaked
                .unwrap()
                .is_ok_and(|(n, _)| { urx2.open_packet(us2, &buf[..n]).is_ok() }),
        "UDP packets must stop relaying after voice channel deletion"
    );

    tx1.send(&ControlClientFrame::JoinVoice { channel_id: 5 })
        .await
        .unwrap();
    let msg = recv_matching(&mut rx1, |f| match f {
        ControlServerFrame::ActionError(msg) => Some(msg),
        _ => None,
    })
    .await;
    assert!(
        msg.contains("voice channel"),
        "joining deleted voice channel must be rejected, got: {msg}"
    );

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn upload_chunk_proportional_cap_bogus_flood_and_role_demotion_refresh() {
    use cescord_server::text_plane::{
        MAX_CHUNKS_PER_UPLOAD, append_upload_chunk_step, start_upload_reassembly_step,
    };
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    // 1. Pure unit checks: 512 B upload caps at 4 chunks; 8 MiB caps at 512; u64 overflow rejected.
    let global_bytes = std::sync::Arc::new(AtomicUsize::new(0));
    let mut pending = HashMap::new();
    assert!(
        start_upload_reassembly_step(
            &mut pending,
            &global_bytes,
            16 * 1024 * 1024,
            2,
            1,
            "overflow.bin".into(),
            "application/octet-stream".into(),
            (1u64 << 32) + 100,
            [0u8; 32],
        )
        .is_err()
    );
    start_upload_reassembly_step(
        &mut pending,
        &global_bytes,
        16 * 1024 * 1024,
        2,
        10,
        "tiny.bin".into(),
        "application/octet-stream".into(),
        512,
        [1u8; 32],
    )
    .unwrap();
    assert_eq!(pending.get(&10).unwrap().max_chunks, 4);
    for _ in 0..4 {
        assert!(
            append_upload_chunk_step(&mut pending, 10, &[0x42u8])
                .unwrap()
                .is_none()
        );
    }
    let chunk_err = append_upload_chunk_step(&mut pending, 10, &[0x42u8])
        .err()
        .expect("5th 1-byte chunk on 512 B upload must fail");
    assert!(chunk_err.contains("Too many chunks"), "got: {chunk_err}");
    assert_eq!(global_bytes.load(std::sync::atomic::Ordering::Acquire), 0);

    start_upload_reassembly_step(
        &mut pending,
        &global_bytes,
        16 * 1024 * 1024,
        2,
        11,
        "big.bin".into(),
        "application/octet-stream".into(),
        (cescord_proto::MAX_ATTACHMENT_BYTES + 64) as u64,
        [2u8; 32],
    )
    .unwrap();
    assert_eq!(pending.get(&11).unwrap().max_chunks, MAX_CHUNKS_PER_UPLOAD);
    pending.clear();

    // 2. Live TCP: bogus UploadAttachmentChunk flood drains TokenBucket and suppresses replies.
    let dir = TempDir::new("chunk_flood_role");
    let cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "ChunkFlood".into(),
    );
    let mut handle = start_server(cfg).await.unwrap();
    let (id_a, mut tx_a, mut rx_a, _, _, _, _, _, _) =
        connect_and_register_with_invite(handle.tcp_addr, "owner_cf", "").await;
    tx_a.send(&ControlClientFrame::GetInviteCode).await.unwrap();
    let inv = recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::InviteCodeInfo { invite_code } => {
            Some(invite_code.as_str().to_string())
        }
        _ => None,
    })
    .await;
    let (id_b, mut tx_b, mut rx_b, _, _, _, _, u_b, tok_b) =
        connect_and_register_with_invite(handle.tcp_addr, "bob_cf", &inv).await;

    for i in 0..35u64 {
        tx_b.send(&ControlClientFrame::UploadAttachmentChunk {
            transfer_id: 90_000 + i,
            data: vec![1],
        })
        .await
        .unwrap();
    }
    tx_b.send(&ControlClientFrame::Ping(77)).await.unwrap();
    let mut fail_replies = 0usize;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), rx_b.recv::<ControlServerFrame>()).await
        {
            Ok(Ok(ControlServerFrame::AttachmentUploadFailed { .. })) => fail_replies += 1,
            Ok(Ok(ControlServerFrame::Pong(77))) => break,
            Ok(Ok(_)) => continue,
            other => panic!("unexpected frame during bogus chunk flood: {other:?}"),
        }
    }
    assert!(
        (1..=25).contains(&fail_replies),
        "bogus chunk flood must be throttled by TokenBucket, got {fail_replies} replies"
    );

    // 3. Role demotion updates `verify_active_login_admissible` authoritatively.
    tx_a.send(&ControlClientFrame::SetUserRole {
        user_id: u_b.id,
        role: cescord_proto::Role::Moderator,
    })
    .await
    .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == u_b.id && user.role == cescord_proto::Role::Moderator =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    tx_a.send(&ControlClientFrame::SetUserRole {
        user_id: u_b.id,
        role: cescord_proto::Role::Member,
    })
    .await
    .unwrap();
    recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::PresenceDelta { user }
            if user.id == u_b.id && user.role == cescord_proto::Role::Member =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    let (relog, _tx_b2, _rx_b2) = login_token_raw(handle.tcp_addr, &id_b, "bob_cf", &tok_b).await;
    match relog {
        ControlServerFrame::AuthOk { user, .. } => {
            assert_eq!(user.role, cescord_proto::Role::Member);
        }
        other => panic!("expected AuthOk with demoted Member role, got {other:?}"),
    }
    let _ = id_a;

    handle.shutdown_graceful().await;
}

#[tokio::test]
async fn parallel_voice_delete_relay_and_login_never_deadlocks() {
    let dir = TempDir::new("voice_del_stress");
    let cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "VoiceDelStress".into(),
    );
    let mut handle = start_server(cfg).await.unwrap();
    let addr = handle.tcp_addr;
    let udp_port = handle.udp_port;
    let relay_addr: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();

    let (id_a, mut tx_a, mut rx_a, us_a, _, mut utx_a, _, _, tok_a) =
        connect_and_register_with_invite(addr, "stress_owner", "").await;
    tx_a.send(&ControlClientFrame::GetInviteCode).await.unwrap();
    let inv = recv_matching(&mut rx_a, |f| match f {
        ControlServerFrame::InviteCodeInfo { invite_code } => {
            Some(invite_code.as_str().to_string())
        }
        _ => None,
    })
    .await;
    let (id_b, mut tx_b, mut rx_b, us_b, _, mut utx_b, _, _, tok_b) =
        connect_and_register_with_invite(addr, "stress_peer", &inv).await;

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ka = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    let mut stress_channels = Vec::new();
    for i in 0..8 {
        tx_a.send(&ControlClientFrame::CreateChannel {
            guild_id: 1,
            category: "VOICE CHANNELS".into(),
            name: format!("Stress {i}"),
            kind: cescord_proto::ChannelKind::Voice,
            topic: String::new(),
        })
        .await
        .unwrap();
        let ch = recv_matching(&mut rx_a, |f| match f {
            ControlServerFrame::ChannelCreated(c) if c.name == format!("Stress {i}") => Some(c.id),
            _ => None,
        })
        .await;
        stress_channels.push(ch);
    }

    let flood_handle = tokio::spawn(async move {
        for i in 0..200u64 {
            let pkt = utx_a.seal_packet(us_a, &ka).unwrap();
            let _ = sock_a.send_to(&pkt, relay_addr).await;
            let pkt_b = utx_b.seal_packet(us_b, &ka).unwrap();
            let _ = sock_b.send_to(&pkt_b, relay_addr).await;
            if i % 20 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        for cid in stress_channels {
            let _ = tx_b
                .send(&ControlClientFrame::JoinVoice { channel_id: cid })
                .await;
            let _ = tx_a
                .send(&ControlClientFrame::DeleteChannel { channel_id: cid })
                .await;
            let _ = recv_matching(&mut rx_a, |f| match f {
                ControlServerFrame::ChannelDeleted(d) if d == cid => Some(()),
                _ => None,
            })
            .await;
            let _ = tx_a.send(&ControlClientFrame::Ping(cid)).await;
            let _ = recv_matching(&mut rx_a, |f| match f {
                ControlServerFrame::Pong(p) if p == cid => Some(()),
                _ => None,
            })
            .await;
        }
        // Concurrent session replacement during voice cleanup must finish promptly.
        let (f_re, _tx_re, _rx_re) = login_token_raw(addr, &id_b, "stress_peer", &tok_b).await;
        assert!(matches!(f_re, ControlServerFrame::AuthOk { .. }));
        let _ = (&id_a, &tok_a, &mut rx_b);
    })
    .await
    .expect("parallel voice delete + UDP relay + login must never deadlock");

    let _ = flood_handle.await;
    handle.shutdown_graceful().await;
}
