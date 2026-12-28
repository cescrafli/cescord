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

/// Authenticates a C2S UDP datagram, checks per-peer and per-room token buckets, updates
/// `from_addr`, and re-encodes verified server-bound metadata without holding global `RwLock`s.
pub fn authenticate_and_prepare_udp_voice(
    packet: &[u8],
    from_addr: SocketAddr,
    sender_peer: &UdpPeerState,
    room_limiters: &mut HashMap<ChannelId, TokenBucket>,
) -> Option<(ChannelId, Vec<u8>)> {
    let sess_id = UdpVoiceSender::peek_session_id(packet)?;

    // Authenticate C2S AEAD BEFORE updating `peer_addr` (defeats reflection & spoofing).
    let plain = {
        let mut rx = sender_peer.rx_cipher.lock().ok()?;
        rx.open_packet(sess_id, packet).ok()?
    };
    {
        let mut lim = sender_peer.limiter.lock().ok()?;
        if !lim.allow(150.0, 90.0) {
            return None;
        }
    }
    sender_peer.touch(from_addr);

    let wire = decode_voice_wire(&plain).ok()?;
    let sender_channel = sender_peer.voice_channel()?;

    let mut e2ee_pkt = match wire {
        UdpVoiceWire::KeepAlive { .. } => return None,
        UdpVoiceWire::E2eeFrame(pkt) => pkt,
    };

    let room_bucket = room_limiters
        .entry(sender_channel)
        .or_insert_with(|| TokenBucket::new(1000.0));
    if !room_bucket.allow(1000.0, 800.0) {
        return None;
    }

    // Bind sender/channel metadata strictly to authenticated server session state.
    e2ee_pkt.sender_id = sender_peer.user_id;
    e2ee_pkt.channel_id = sender_channel;

    let verified_wire =
        encode_bounded(&UdpVoiceWire::E2eeFrame(e2ee_pkt), MAX_UDP_PACKET_LEN).ok()?;
    Some((sender_channel, verified_wire))
}

/// Encrypts fan-out S2C packets for each resolved room peer outside all global `RwLock`s.
pub fn seal_udp_fanout_packets(
    verified_wire: &[u8],
    targets: &mut Vec<(u64, SocketAddr, Arc<UdpPeerState>)>,
    outgoing: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    outgoing.clear();
    for (other_sess, dest, other_peer) in targets.drain(..) {
        let sealed = other_peer
            .tx_cipher
            .lock()
            .ok()
            .and_then(|mut tx| tx.seal_packet(other_sess, verified_wire).ok());
        if let Some(pkt) = sealed {
            outgoing.push((dest, pkt));
        }
    }
}

/// Pure per-datagram blind relay step called by `fuzz_server_voice_relay` using the exact same
/// authenticate/prepare and fan-out sealing functions as `run_udp_relay`.
pub fn relay_udp_datagram_step(
    packet: &[u8],
    from_addr: SocketAddr,
    peers: &HashMap<u64, Arc<UdpPeerState>>,
    rooms: &HashMap<ChannelId, Vec<u64>>,
    room_limiters: &mut HashMap<ChannelId, TokenBucket>,
    targets: &mut Vec<(u64, SocketAddr, Arc<UdpPeerState>)>,
    outgoing: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    outgoing.clear();
    let Some(sess_id) = UdpVoiceSender::peek_session_id(packet) else {
        return;
    };
    let Some(sender_peer) = peers.get(&sess_id) else {
        return;
    };
    let Some((sender_channel, verified_wire)) =
        authenticate_and_prepare_udp_voice(packet, from_addr, sender_peer, room_limiters)
    else {
        return;
    };

    targets.clear();
    if let Some(member_sessions) = rooms.get(&sender_channel) {
        for &other_sess in member_sessions {
            if other_sess == sess_id {
                continue;
            }
            let Some(other_peer) = peers.get(&other_sess) else {
                continue;
            };
            if other_peer
                .deafened
                .load(std::sync::atomic::Ordering::Relaxed)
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
    seal_udp_fanout_packets(&verified_wire, targets, outgoing);
}

/// Hardened blind zero-knowledge UDP voice relay:
/// - Directional C2S/S2C AEAD ciphers prevent reflection and bidirectional nonce collisions.
/// - Authenticates every UDP packet via C2S transport AEAD before trusting `from_addr`.
/// - Drops global `udp_rooms` and `udp_peers` locks before running AEAD crypto and wire codecs.
/// - Uses non-blocking `try_send_to` so congested peers never stall other rooms.
pub async fn run_udp_relay(
    socket: Arc<UdpSocket>,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1500];
    let mut room_limiters: HashMap<ChannelId, TokenBucket> = HashMap::new();
    let mut outgoing: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(32);
    let mut member_ids: Vec<u64> = Vec::with_capacity(32);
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
                // All C2S AEAD decryption and postcard decode/encode run outside global RwLocks.
                let Some((sender_channel, verified_wire)) =
                    authenticate_and_prepare_udp_voice(packet, from_addr, &sender_peer, &mut room_limiters)
                else {
                    continue;
                };

                member_ids.clear();
                {
                    let rooms = state.udp_rooms.read().await;
                    if let Some(member_sessions) = rooms.get(&sender_channel) {
                        member_ids.extend_from_slice(member_sessions);
                    }
                }
                targets.clear();
                if !member_ids.is_empty() {
                    let peers = state.udp_peers.read().await;
                    for &other_sess in &member_ids {
                        if other_sess == sess_id {
                            continue;
                        }
                        let Some(other_peer) = peers.get(&other_sess) else {
                            continue;
                        };
                        if other_peer
                            .deafened
                            .load(std::sync::atomic::Ordering::Relaxed)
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
                // Both `udp_rooms` and `udp_peers` are acquired separately and dropped before S2C encryption.
                seal_udp_fanout_packets(&verified_wire, &mut targets, &mut outgoing);

                for (dest, pkt) in outgoing.drain(..) {
                    // Drop silently on WouldBlock so a slow/congested peer never blocks other voice rooms.
                    let _ = socket.try_send_to(&pkt, dest);
                }
            }
        }
    }
}
