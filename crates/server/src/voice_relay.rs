use crate::rate_limit::TokenBucket;
use crate::rooms::SharedState;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{ChannelId, MAX_UDP_PACKET_LEN, UdpVoiceWire};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Hardened blind zero-knowledge UDP voice relay:
/// - Authenticates every UDP packet via transport AEAD before trusting `from_addr` (anti-amplification & anti-spoof).
/// - Enforces per-peer AND per-room packet rate limits.
/// - Reaps inactive peer addresses after `udp_stale_timeout_secs` (default 30s).
pub async fn run_udp_relay(socket: Arc<UdpSocket>, state: Arc<SharedState>) {
    let mut buf = [0u8; 1500];
    let mut room_limiters: HashMap<ChannelId, TokenBucket> = HashMap::new();
    let mut reaper_tick = tokio::time::interval(Duration::from_secs(10));
    let stale_dur = Duration::from_secs(state.limits.udp_stale_timeout_secs);

    loop {
        tokio::select! {
            _ = reaper_tick.tick() => {
                let now = Instant::now();
                let mut peers = state.udp_peers.lock().await;
                for peer in peers.values_mut() {
                    if peer.peer_addr.is_some() && now.duration_since(peer.last_seen) > stale_dur {
                        peer.peer_addr = None;
                    }
                }
                room_limiters.retain(|_, b| b.allow(1000.0, 500.0));
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, from_addr)) = recv else { continue };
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
                    // Authenticate AEAD BEFORE updating `peer_addr` (defeats unauthenticated reflection/spoofing).
                    let Ok(plain) = sender_peer.cipher.open_packet(sess_id, packet) else {
                        continue;
                    };
                    if !sender_peer.limiter.allow(150.0, 90.0) {
                        continue;
                    }
                    sender_peer.peer_addr = Some(from_addr);
                    sender_peer.last_seen = Instant::now();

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

                    let room_bucket = room_limiters
                        .entry(sender_channel)
                        .or_insert_with(|| TokenBucket::new(1000.0));
                    if !room_bucket.allow(1000.0, 800.0) {
                        continue;
                    }

                    // Bind sender/channel metadata strictly to authenticated server session state.
                    e2ee_pkt.sender_id = sender_uid;
                    e2ee_pkt.channel_id = sender_channel;

                    let Ok(verified_wire) =
                        encode_bounded(&UdpVoiceWire::E2eeFrame(e2ee_pkt), MAX_UDP_PACKET_LEN)
                    else {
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
    }
}
