#![no_main]

use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_crypto::identity::HybridServerIdentity;
use cescord_crypto::transport::{client_begin_handshake, client_finish_handshake, server_respond_handshake};
use cescord_proto::codec::{decode_client_hello, decode_server_hello};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static SERVER_ID: OnceLock<HybridServerIdentity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let srv_id = SERVER_ID.get_or_init(|| HybridServerIdentity::generate().unwrap());
    if let Ok(ch) = decode_client_hello(data) {
        let _ = server_respond_handshake(srv_id, &ch);
    }
    if let Ok(sh) = decode_server_hello(data)
        && let Ok((st, _)) = client_begin_handshake()
    {
        let _ = client_finish_handshake(st, &sh, None);
    }

    let mut udp = UdpVoiceCipher::new(ChaCha20Poly1305::new(&[0x33u8; 32].into()));
    let _ = UdpVoiceCipher::peek_session_id(data);
    let _ = udp.open_packet(1, data);
});
