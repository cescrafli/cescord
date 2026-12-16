#![cfg_attr(not(windows), no_main)]

use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_crypto::transport::{
    DirectionalStreamState, client_begin_handshake, client_finish_handshake,
    derive_hybrid_session_keys, server_respond_handshake,
};
use cescord_fuzz::fuzz_target;
use cescord_proto::codec::{decode_client_hello, decode_server_hello};
use std::sync::OnceLock;

static SERVER_ID: OnceLock<HybridServerIdentity> = OnceLock::new();

fn server_identity() -> &'static HybridServerIdentity {
    SERVER_ID.get_or_init(|| HybridServerIdentity::generate().expect("server id"))
}

fuzz_target!(|data: &[u8]| {
    let srv_id = server_identity();
    let keys = derive_hybrid_session_keys(
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
        &[0x44u8; 32],
        &[0x55u8; 64],
        &[0x66u8; 32],
        srv_id.fingerprint(),
    );

    let mut udp_c2s = UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S);
    let _ = udp_c2s.open_packet(1, data);

    let mut udp_s2c = UdpVoiceReceiver::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C);
    let _ = udp_s2c.open_packet(1, data);

    let mut tcp_rx = DirectionalStreamState::new(keys.c2s_tcp_cipher, keys.rekey_chain_key, "c2s");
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
