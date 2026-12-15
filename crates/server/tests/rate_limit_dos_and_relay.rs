use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::encrypt_attachment_bytes;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_crypto::identity::HybridUserIdentity;
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, client_begin_handshake, client_finish_handshake,
    read_preauth_frame, write_preauth_frame,
};
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{
    ClientHello, ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN,
    MAX_UDP_PACKET_LEN, ServerHello, UdpVoiceWire, VoiceE2eePacket,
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

async fn connect_and_register(
    addr: SocketAddr,
    username: &str,
) -> (
    EncryptedTcpWriter<tokio::net::tcp::OwnedWriteHalf>,
    EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
    u64,
    u16,
    UdpVoiceCipher,
    cescord_proto::UserProfile,
) {
    let id = HybridUserIdentity::generate().unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = stream.into_split();
    let (hs_state, hello): (_, ClientHello) = client_begin_handshake().unwrap();
    write_preauth_frame(&mut w, &hello).await.unwrap();
    let server_hello: ServerHello = read_preauth_frame(&mut r).await.unwrap();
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
        duck_color: [240, 200, 40],
        public_keys: id.public_keys(),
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
            tx,
            rx,
            udp_session_id,
            udp_port,
            UdpVoiceCipher::new(keys.udp_voice_cipher),
            user,
        ),
        other => panic!("expected AuthOk, got {other:?}"),
    }
}

#[tokio::test]
async fn rate_limiter_bounds_ip_table_and_blocks_flood() {
    let limiter = HandshakeRateLimiter::new(64);
    for i in 0..300u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xFF) as u8));
        assert!(limiter.check(ip).await);
    }
    let flood_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 50));
    let mut allowed = 0usize;
    for _ in 0..40 {
        if limiter.check(flood_ip).await {
            allowed += 1;
        }
    }
    assert!(
        allowed < 20,
        "burst flood from single IP must be throttled (allowed={allowed})"
    );
}

#[tokio::test]
async fn max_connections_acl_isolation_and_udp_anti_spoofing_relay() {
    let dir = TempDir::new("srv_live");
    let mut cfg = ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        dir.0.clone(),
        "TestSrv".into(),
    );
    cfg.limits.max_connections = 3;
    let mut handle = start_server(cfg).await.unwrap();
    let tcp_addr = handle.tcp_addr;

    // 1. Connect Alice, Bob, and Carol (reaches max_connections = 3).
    let (mut tx_a, mut rx_a, udp_sess_a, udp_port, mut cipher_a, _alice) =
        connect_and_register(tcp_addr, "alice_net").await;
    let (mut tx_b, mut rx_b, udp_sess_b, _, mut cipher_b, bob) =
        connect_and_register(tcp_addr, "bob_net").await;
    let (mut tx_c, mut rx_c, _, _, _, _) = connect_and_register(tcp_addr, "carol_net").await;

    // 4th connection exceeds max_connections = 3 -> rejected & audited.
    let fourth = TcpStream::connect(tcp_addr).await.unwrap();
    let (mut f_read, mut f_write) = fourth.into_split();
    let (_st4, h4) = client_begin_handshake().unwrap();
    let _ = write_preauth_frame(&mut f_write, &h4).await;
    let res4 = tokio::time::timeout(
        Duration::from_secs(2),
        read_preauth_frame::<_, ServerHello>(&mut f_read),
    )
    .await;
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

    // Carol tries downloading the DM blob -> must fail with ActionError!
    tx_c.send(&ControlClientFrame::DownloadAttachment { hash: blob_hash })
        .await
        .unwrap();
    let carol_denied = loop {
        match rx_c.recv::<ControlServerFrame>().await.unwrap() {
            ControlServerFrame::ActionError(err) => break err,
            ControlServerFrame::AttachmentData { .. } => {
                panic!("Carol non-member must NEVER download Alice/Bob DM attachment!");
            }
            _ => continue,
        }
    };
    assert!(
        !carol_denied.is_empty(),
        "Carol must receive permission error"
    );

    // 3. UDP Voice Relay: both join channel 5, attacker sends corrupted spoof packet, Bob still gets Alice's real packet.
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

    // Register real UDP endpoints for Alice and Bob via AEAD KeepAlive.
    let ka_a = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    let sealed_ka_a = cipher_a.seal_packet(udp_sess_a, &ka_a).unwrap();
    sock_a.send_to(&sealed_ka_a, relay_addr).await.unwrap();

    let ka_b = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 5 },
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock_b
        .send_to(
            &cipher_b.seal_packet(udp_sess_b, &ka_b).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Attacker tries to hijack Alice's `udp_sess_a` with a tampered AEAD packet -> server rejects before peer_addr update.
    let mut forged_pkt = sealed_ka_a.clone();
    let last_idx = forged_pkt.len() - 1;
    forged_pkt[last_idx] ^= 0xFF;
    sock_attacker
        .send_to(&forged_pkt, relay_addr)
        .await
        .unwrap();

    // Alice sends E2eeFrame with forged `sender_id: 999` and `channel_id: 999`; relay must overwrite to Alice & ch 5.
    let voice_wire = encode_bounded(
        &UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
            channel_id: 999,
            sender_id: 999,
            epoch: 1,
            seq: 7,
            ciphertext: vec![1, 2, 3, 4],
        }),
        MAX_UDP_PACKET_LEN,
    )
    .unwrap();
    sock_a
        .send_to(
            &cipher_a.seal_packet(udp_sess_a, &voice_wire).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();

    let mut recv_buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut recv_buf))
        .await
        .expect("Bob must receive forwarded E2EE voice packet")
        .unwrap();
    let plain = cipher_b.open_packet(udp_sess_b, &recv_buf[..n]).unwrap();
    match decode_voice_wire(&plain).unwrap() {
        UdpVoiceWire::E2eeFrame(pkt) => {
            assert_eq!(pkt.channel_id, 5, "relay must stamp verified voice_channel");
            assert_eq!(
                pkt.sender_id, 1,
                "relay must stamp authenticated Alice user_id"
            );
            assert_eq!(pkt.seq, 7);
        }
        other => panic!("unexpected UDP wire: {other:?}"),
    }

    let _ = (&mut rx_b, &tx_c);
    handle.shutdown();
}
