#![cfg_attr(not(windows), no_main)]

use cescord_fuzz::fuzz_target;
use cescord_proto::ClientHello;
use cescord_proto::codec::{
    decode_client_frame, decode_client_hello, decode_length_prefixed_preauth, decode_server_frame,
    decode_server_hello, decode_voice_payload, decode_voice_wire,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_client_hello(data);
    let _ = decode_server_hello(data);
    let _ = decode_client_frame(data);
    let _ = decode_server_frame(data);
    let _ = decode_voice_wire(data);
    let _ = decode_voice_payload(data);
    let _ = decode_length_prefixed_preauth::<ClientHello>(data);
});
