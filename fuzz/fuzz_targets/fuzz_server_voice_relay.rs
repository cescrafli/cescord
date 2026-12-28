#![cfg_attr(not(windows), no_main)]

use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_fuzz::{fuzz_target, fuzz_transport_keys};
use cescord_proto::MAX_UDP_PACKET_LEN;
use cescord_server::rate_limit::TokenBucket;
use cescord_server::rooms::UdpPeerState;
use cescord_server::voice_relay::relay_udp_datagram_step;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, packet)) = data.split_first() else {
        return;
    };
    let keys = fuzz_transport_keys();
    let make_peer = |uid: u64, ch: u64, deafened: bool, addr: SocketAddr| {
        let peer = UdpPeerState::new(
            uid,
            UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher.clone(), UDP_DIR_C2S),
            UdpVoiceSender::new(keys.s2c_udp_voice_cipher.clone(), UDP_DIR_S2C),
        );
        peer.set_voice_channel(Some(ch));
        peer.deafened.store(deafened, Ordering::Relaxed);
        peer.touch(addr);
        peer
    };
    let addr1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let addr2: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let addr3: SocketAddr = "127.0.0.1:41003".parse().unwrap();
    let addr4: SocketAddr = "127.0.0.1:41004".parse().unwrap();
    let mut peers = HashMap::new();
    peers.insert(101, make_peer(1, 5, false, addr1));
    peers.insert(102, make_peer(2, 5, false, addr2));
    peers.insert(103, make_peer(3, 5, true, addr3));
    peers.insert(104, make_peer(4, 6, false, addr4));

    let mut rooms = HashMap::new();
    rooms.insert(5, vec![101, 102, 103]);
    rooms.insert(6, vec![104]);

    let from_addr: SocketAddr = if sel & 1 == 0 {
        addr1
    } else {
        "127.0.0.1:49999".parse().unwrap()
    };
    let mut room_limiters: HashMap<u64, TokenBucket> = HashMap::new();
    let mut targets = Vec::new();
    let mut outgoing = Vec::new();

    relay_udp_datagram_step(
        packet,
        from_addr,
        &peers,
        &rooms,
        &mut room_limiters,
        &mut targets,
        &mut outgoing,
    );
    for (dest, pkt) in &outgoing {
        assert_eq!(*dest, addr2, "relay leaked packet to wrong/deafened peer");
        assert!(pkt.len() <= MAX_UDP_PACKET_LEN);
    }
});
