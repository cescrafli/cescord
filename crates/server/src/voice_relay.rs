use crate::rate_limit::TokenBucket;
use crate::rooms::{SharedState, UdpPeerState};
use cescord_crypto::e2ee_voice::UdpVoiceSender;
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{ChannelId, MAX_UDP_PACKET_LEN, UdpVoiceWire};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// Hardened blind zero-knowledge UDP voice relay:
/// - Directional C2S/S2C AEAD ciphers prevent reflection and bidirectional nonce collisions.
/// - Authenticates every UDP packet via C2S transport AEAD before trusting `from_addr`.
/// - Drops global `udp_peers` lock before running AEAD crypto and wire codecs.
/// - Uses non-blocking `try_send_to` so congested peers never stall other rooms.
pub async fn run_udp_relay(
    socket: Arc<UdpSocket>,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1500];
    let mut room_limiters: HashMap<ChannelId, TokenBucket> = HashMap::new();
    let mut outgoing: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(32);
    let mut targets: Vec<(u64, SocketAddr, Arc<UdpPeerState>)> = Vec::with_capacity(32);
    let mut reaper_tick = tokio::time::interval(Duration::from_secs(10));
    let stale_dur = Duration::from_secs(state.limits.udp_stale_timeout_secs);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = reaper_tick.tick() => {
                let now = Instant::now();
                let peers_snapshot: Vec<Arc<UdpPeerState>> = {
                    let peers = state.udp_peers.read().await;
                    peers.values().cloned().collect()
                };
                for peer in peers_snapshot {
                    peer.expire_if_stale(now, stale_dur);
                }
                room_limiters.retain(|_, b| b.last_active().elapsed() < Duration::from_secs(60));
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, from_addr)) = recv else { continue };
                let packet = &buf[..len];
                let Some(sess_id) = UdpVoiceSender::peek_session_id(packet) else {
                    continue;
                };

                let sender_peer = {
                    let peers = state.udp_peers.read().await;
                    peers.get(&sess_id).cloned()
                };
                let Some(sender_peer) = sender_peer else {
                    continue;
                };

                // Authenticate C2S AEAD BEFORE updating `peer_addr` (defeats reflection & spoofing).
                let plain = {
                    let Ok(mut rx) = sender_peer.rx_cipher.lock() else {
                        continue;
                    };
                    let Ok(p) = rx.open_packet(sess_id, packet) else {
                        continue;
                    };
                    p
                };
                {
                    let Ok(mut lim) = sender_peer.limiter.lock() else {
                        continue;
                    };
                    if !lim.allow(150.0, 90.0) {
                        continue;
                    }
                }
                sender_peer.touch(from_addr);

                let Ok(wire) = decode_voice_wire(&plain) else {
                    continue;
                };
                let Some(sender_channel) = sender_peer.voice_channel() else {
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
                e2ee_pkt.sender_id = sender_peer.user_id;
                e2ee_pkt.channel_id = sender_channel;

                let Ok(verified_wire) =
                    encode_bounded(&UdpVoiceWire::E2eeFrame(e2ee_pkt), MAX_UDP_PACKET_LEN)
                else {
                    continue;
                };

                targets.clear();
                {
                    let rooms = state.udp_rooms.read().await;
                    if let Some(member_sessions) = rooms.get(&sender_channel) {
                        let peers = state.udp_peers.read().await;
                        for &other_sess in member_sessions {
                            if other_sess == sess_id {
                                continue;
                            }
                            let Some(other_peer) = peers.get(&other_sess) else {
                                continue;
                            };
                            if other_peer.deafened.load(std::sync::atomic::Ordering::Relaxed)
                                || other_peer.voice_channel() != Some(sender_channel)
                            {
                                continue;
                            }
                            let dest = other_peer.peer_addr.read().ok().and_then(|g| *g);
                            if let Some(d) = dest {
                                targets.push((other_sess, d, Arc::clone(other_peer)));
                            }
                        }
                    }
                }

                outgoing.clear();
                for (other_sess, dest, other_peer) in targets.drain(..) {
                    let sealed = other_peer
                        .tx_cipher
                        .lock()
                        .ok()
                        .and_then(|mut tx| tx.seal_packet(other_sess, &verified_wire).ok());
                    if let Some(pkt) = sealed {
                        outgoing.push((dest, pkt));
                    }
                }

                for (dest, pkt) in outgoing.drain(..) {
                    // Drop silently on WouldBlock so a slow/congested peer never blocks other voice rooms.
                    let _ = socket.try_send_to(&pkt, dest);
                }
            }
        }
    }
}
