#![cfg_attr(not(windows), no_main)]

use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver};
use cescord_crypto::transport::{
    DirectionalStreamState, client_begin_handshake, client_finish_handshake,
    server_respond_handshake,
};
use cescord_fuzz::{fuzz_server_identity, fuzz_target, fuzz_transport_keys};
use cescord_proto::codec::{decode_client_hello, decode_server_hello};

fuzz_target!(|data: &[u8]| {
    let srv_id = fuzz_server_identity();
    let keys = fuzz_transport_keys();

    let mut udp_c2s = UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S);
    let mut udp_s2c = UdpVoiceReceiver::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C);
    let mut tcp_rx = DirectionalStreamState::new(keys.c2s_tcp_cipher, keys.rekey_chain_key, "c2s");

    // Multi-frame sequence fuzzing across TCP epoch ratchets (0 -> 1 -> 2) and UDP replay windows.
    let mut cursor = 0usize;
    let mut frames = 0usize;
    while cursor < data.len() && frames < 8 {
        let ctrl = data[cursor];
        let rem = &data[cursor + 1..];
        let seg_len = if rem.is_empty() {
            0
        } else {
            ((ctrl as usize) & 0x3F).min(rem.len()).max(1)
        };
        let seg = &rem[..seg_len];
        let _ = udp_c2s.open_packet(1, seg);
        let _ = udp_s2c.open_packet(1, seg);
        let _ = tcp_rx.open_bytes(seg);
        if ctrl & 0x80 != 0 && frames < 3 && tcp_rx.ratchet().is_err() {
            return;
        }
        cursor = cursor + 1 + seg_len;
        frames += 1;
    }

    let _ = tcp_rx.open_bytes(data);

    if let Ok(ch) = decode_client_hello(data) {
        let _ = server_respond_handshake(srv_id, &ch);
    }

    if let Ok(sh) = decode_server_hello(data)
        && let Ok((state, _)) = client_begin_handshake()
    {
        let _ = client_finish_handshake(state, &sh, None);
    }
});
