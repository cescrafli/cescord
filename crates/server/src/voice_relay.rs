use crate::rooms::SharedState;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_proto::MAX_UDP_PACKET_LEN;
use cescord_proto::UdpVoiceWire;
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// Blind zero-knowledge UDP voice relay loop.
/// Verifies transport anti-spoof header (`UdpVoiceCipher`), rewrites sender/channel metadata,
/// and forwards opaque E2EE audio frames without possessing any `ChannelEpochKey`.
pub async fn run_udp_relay(socket: Arc<UdpSocket>, state: Arc<SharedState>) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((len, from_addr)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let packet = &buf[..len];
        let Some(sess_id) = UdpVoiceCipher::peek_session_id(packet) else {
            continue;
        };

        let mut outgoing: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        {
            let mut peers = state.udp_peers.lock().await;
            let Some(sender_peer) = peers.get_mut(&sess_id) else {
                continue;
            };
            let Ok(plain) = sender_peer.cipher.open_packet(sess_id, packet) else {
                continue;
            };
            if !sender_peer.limiter.allow(150.0, 90.0) {
                continue;
            }
            sender_peer.peer_addr = Some(from_addr);

            let Ok(wire) = decode_voice_wire(&plain) else {
                continue;
            };
            let sender_uid = sender_peer.user_id;
            let Some(sender_channel) = sender_peer.voice_channel else {
                continue;
            };

            let mut e2ee_pkt = match wire {
                UdpVoiceWire::KeepAlive { .. } => continue,
                UdpVoiceWire::E2eeFrame(pkt) => pkt,
            };
            // Bind routing metadata strictly to authenticated server session state.
            e2ee_pkt.sender_id = sender_uid;
            e2ee_pkt.channel_id = sender_channel;

            let Ok(verified_wire) = encode_bounded(&UdpVoiceWire::E2eeFrame(e2ee_pkt), MAX_UDP_PACKET_LEN) else {
                continue;
            };

            for (&other_sess, other_peer) in peers.iter_mut() {
                if other_sess == sess_id || other_peer.deafened {
                    continue;
                }
                if other_peer.voice_channel != Some(sender_channel) {
                    continue;
                }
                let Some(dest) = other_peer.peer_addr else {
                    continue;
                };
                if let Ok(sealed) = other_peer.cipher.seal_packet(other_sess, &verified_wire) {
                    outgoing.push((dest, sealed));
                }
            }
        }

        for (dest, pkt) in outgoing {
            let _ = socket.send_to(&pkt, dest).await;
        }
    }
}
