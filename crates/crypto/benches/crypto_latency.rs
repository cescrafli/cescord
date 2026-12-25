use cescord_crypto::e2ee_text::{open_chat_payload_stateless, seal_chat_payload};
use cescord_crypto::e2ee_voice::{open_voice_e2ee_stateless, seal_voice_e2ee};
use cescord_crypto::group_keys::create_epoch_proposal;
use cescord_crypto::identity::{HybridServerIdentity, HybridUserIdentity, generate_signed_prekey};
use cescord_crypto::transport::{
    client_begin_handshake, client_finish_handshake, server_respond_handshake,
};
use cescord_proto::{PlainChatContent, SoundEffect, VoicePayloadKind};
use std::hint::black_box;
use std::time::Instant;

fn measure_us<F: FnMut()>(name: &str, iters: usize, mut f: F) {
    for _ in 0..5 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let per_op_us = elapsed.as_secs_f64() * 1_000_000.0 / iters as f64;
    println!("[bench/crypto] {name:<44} {per_op_us:9.2} us/op ({iters} iters)");
}

fn main() {
    let srv_id = HybridServerIdentity::from_seed_bytes(&[0x42u8; 64]).expect("server id");
    let user_id = HybridUserIdentity::from_seed_bytes(&[0x24u8; 160]);
    let pk = user_id.public_keys();
    let (_spk_sec, spk_pub) = generate_signed_prekey(&user_id, 1, 1_700_000_000_000).unwrap();
    let fp = srv_id.fingerprint();

    let (epoch_key, _prop) =
        create_epoch_proposal(&user_id, 1, 2, 0, [0u8; 32], 1, &[(1, pk.clone(), spk_pub)])
            .expect("epoch key");
    let voice_key = epoch_key.derive_voice_epoch_key();

    measure_us("hybrid_handshake (X25519+ML-KEM-768+DSA65)", 30, || {
        let (hs, ch) = client_begin_handshake().expect("client_begin");
        let (sh, _srv_keys) = server_respond_handshake(&srv_id, &ch).expect("server_resp");
        let cli_keys = client_finish_handshake(hs, &sh, Some(&fp)).expect("client_fin");
        black_box(cli_keys.transcript_hash);
    });

    let plain = PlainChatContent {
        body: "Latency benchmark for E2EE v9 text encryption".into(),
        reply_to: None,
        reply_preview: None,
        attachment: None,
    };
    let mut seq = 1u64;
    measure_us("chat_seal+open (ChaCha20+Ed25519+ML-DSA-65)", 100, || {
        seq += 1;
        let env = seal_chat_payload(
            &epoch_key,
            &user_id,
            1,
            seq,
            1_700_000_000_000 + seq,
            cescord_crypto::e2ee_text::ChatOpContext::New,
            &plain,
        )
        .expect("seal");
        let out = open_chat_payload_stateless(
            &epoch_key,
            &pk,
            1,
            cescord_crypto::e2ee_text::ChatOpContext::New,
            &env,
        )
        .expect("open");
        black_box(&out.body);
    });

    let voice_kind = VoicePayloadKind::Soundboard(SoundEffect::Quack);
    let mut vseq = 1u64;
    measure_us("voice_seal+open (ChaCha20+Ed25519)", 500, || {
        vseq += 1;
        let pkt = seal_voice_e2ee(&voice_key, &user_id, 1, 9, vseq, &voice_kind).expect("seal");
        let out = open_voice_e2ee_stateless(&voice_key, &pk.ed25519_vk, &pkt).expect("open voice");
        black_box(out);
    });
}
