use cescord_crypto::group_keys::{ChannelEpochKey, create_epoch_proposal};
use cescord_crypto::identity::{
    HybridServerIdentity, HybridSignedPrekeySecret, HybridUserIdentity, generate_signed_prekey,
};
use cescord_crypto::transport::{SessionKeyMaterial, derive_hybrid_session_keys};
use cescord_proto::{GroupEpochProposal, PublicIdentityKeys};
use std::sync::OnceLock;

#[cfg(not(windows))]
pub use libfuzzer_sys::fuzz_target;

/// Fixed seed server identity shared between corpus seed synthesis and verification targets.
pub fn fuzz_server_identity() -> &'static HybridServerIdentity {
    static SRV: OnceLock<HybridServerIdentity> = OnceLock::new();
    SRV.get_or_init(|| {
        HybridServerIdentity::from_seed_bytes(&[0x42u8; 64]).expect("deterministic fuzz server id")
    })
}

/// Fixed 160-byte seed user identity + signed prekey + channel 1 epoch fixture shared with `fuzz_crypto_e2ee`.
pub fn fuzz_epoch_fixture() -> &'static (
    HybridUserIdentity,
    PublicIdentityKeys,
    HybridSignedPrekeySecret,
    ChannelEpochKey,
    GroupEpochProposal,
) {
    static FIXTURE: OnceLock<(
        HybridUserIdentity,
        PublicIdentityKeys,
        HybridSignedPrekeySecret,
        ChannelEpochKey,
        GroupEpochProposal,
    )> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let id = HybridUserIdentity::from_seed_bytes(&[0x24u8; 160]);
        let pk = id.public_keys();
        let (spk_sec, spk_bundle) =
            generate_signed_prekey(&id, 1, 1_700_000_000_000).expect("deterministic prekey");
        let (ep_key, prop) =
            create_epoch_proposal(&id, 1, 1, 0, [0u8; 32], 1, &[(1, pk.clone(), spk_bundle)])
                .expect("deterministic epoch fixture");
        (id, pk, spk_sec, ep_key, prop)
    })
}

/// Fixed session key bundle shared between corpus seeds and `fuzz_crypto_transport`.
pub fn fuzz_transport_keys() -> SessionKeyMaterial {
    let srv_fp = fuzz_server_identity().fingerprint();
    derive_hybrid_session_keys(
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
        &[0x44u8; 32],
        &[0x55u8; 64],
        &[0x66u8; 32],
        srv_fp,
    )
}

#[cfg(windows)]
#[macro_export]
macro_rules! fuzz_target {
    ($cb:expr $(,)?) => {
        fn main() {
            $crate::run_standalone_fuzzer(file!(), $cb);
        }
    };
}

#[cfg(windows)]
struct Prng {
    state: u64,
}

#[cfg(windows)]
impl Prng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn default_seeds() -> Vec<Vec<u8>> {
    use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
    use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceSender, seal_voice_e2ee};
    use cescord_crypto::transport::{
        DirectionalStreamState, client_begin_handshake, server_respond_handshake,
    };
    use cescord_proto::{
        ControlClientFrame, ControlServerFrame, MAX_UDP_PACKET_LEN, PlainChatContent, SoundEffect,
        UdpVoiceWire, VoicePayloadKind, codec::encode_bounded,
    };
    use chacha20poly1305::{
        ChaCha20Poly1305, KeyInit, Nonce,
        aead::{Aead, Payload},
    };

    let mut seeds = vec![
        Vec::new(),
        vec![0x00],
        vec![0xFF],
        vec![0x00; 16],
        vec![0xFF; 32],
        0u32.to_le_bytes().to_vec(),
        1u32.to_le_bytes().to_vec(),
        16_384u32.to_le_bytes().to_vec(),
        16_385u32.to_le_bytes().to_vec(),
        (4 * 1024 * 1024u32).to_le_bytes().to_vec(),
        u32::MAX.to_le_bytes().to_vec(),
        vec![0, 0, 0, 1, 0, 0, 0, 0xC0, 0x5D, 0, 0, 0xAA, 0x55, 0x12, 0x34],
        vec![0xFF, 0x7F, 88, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0xBB, 0, 0, 0x7F, 0x80],
        b"@user@domain.com \\*escaped\\* **bold** **nested \\*\\* bold** `code` ```rust\nfn x(){}\n```"
            .to_vec(),
        "\u{1F986}\u{1F980}\u{2728} **text** @mod #general"
            .as_bytes()
            .to_vec(),
    ];

    // Seed valid postcard v9 wire frames, handshakes, and signed E2EE payloads using the same
    // deterministic keys as fuzz targets so mutators pierce directly into AEAD & deserialization.
    let srv_id = fuzz_server_identity();
    if let Ok((_hs_st, client_hello)) = client_begin_handshake() {
        if let Ok(b) = postcard::to_allocvec(&client_hello) {
            let mut framed = (b.len() as u32).to_le_bytes().to_vec();
            framed.extend_from_slice(&b);
            seeds.push(b);
            seeds.push(framed);
        }
        if let Ok((server_hello, _)) = server_respond_handshake(srv_id, &client_hello)
            && let Ok(b) = postcard::to_allocvec(&server_hello)
        {
            seeds.push(b);
        }
    }

    let keys = fuzz_transport_keys();
    let mut udp_c2s = UdpVoiceSender::new(keys.c2s_udp_voice_cipher.clone(), UDP_DIR_C2S);
    let mut udp_s2c = UdpVoiceSender::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C);
    if let Ok(ka) = encode_bounded(
        &UdpVoiceWire::KeepAlive { channel_id: 1 },
        MAX_UDP_PACKET_LEN,
    ) {
        if let Ok(pkt) = udp_c2s.seal_packet(1, &ka) {
            seeds.push(pkt);
        }
        if let Ok(pkt) = udp_s2c.seal_packet(1, &ka) {
            seeds.push(pkt);
        }
    }
    let mut tcp_tx = DirectionalStreamState::new(keys.c2s_tcp_cipher, keys.rekey_chain_key, "c2s");
    if let Ok(ping_bytes) = postcard::to_allocvec(&ControlClientFrame::Ping(123))
        && let Ok(sealed) = tcp_tx.seal_bytes(&ping_bytes)
    {
        seeds.push(sealed);
    }

    let (user_id, _pk, _spk_sec, ep_key, prop) = fuzz_epoch_fixture();
    let voice_key = ep_key.derive_voice_epoch_key();
    if let Ok(b) = postcard::to_allocvec(prop) {
        seeds.push(b);
    }
    let plain = PlainChatContent {
        body: "valid v9 seed".into(),
        reply_to: None,
        reply_preview: Some("Alice: check".into()),
        attachment: None,
    };
    if let Ok(env) = seal_chat_payload(
        ep_key,
        user_id,
        1,
        0,
        1_700_000_000_000,
        ChatOpContext::New,
        &plain,
    ) {
        if let Ok(b) = postcard::to_allocvec(&env) {
            seeds.push(b);
        }
        if let Ok(b) = postcard::to_allocvec(&ControlClientFrame::SendMessage {
            channel_id: 1,
            envelope: env,
            blob_hashes: Vec::new(),
        }) {
            seeds.push(b);
        }
    }
    if let Ok(edit_env) = seal_chat_payload(
        ep_key,
        user_id,
        1,
        1,
        1_700_000_001_000,
        ChatOpContext::Edit {
            message_id: 10,
            edit_revision: 1,
        },
        &plain,
    ) {
        if let Ok(b) = postcard::to_allocvec(&edit_env) {
            seeds.push(b);
        }
        if let Ok(b) = postcard::to_allocvec(&ControlClientFrame::EditMessage {
            channel_id: 1,
            message_id: 10,
            envelope: edit_env,
        }) {
            seeds.push(b);
        }
    }
    if let Ok(b) = postcard::to_allocvec(&ControlServerFrame::AttachmentDownloadFailed {
        hash: [0x22u8; 32],
        reason: "Download limit".into(),
    }) {
        seeds.push(b);
    }
    if let Ok(b) = postcard::to_allocvec(&ControlServerFrame::AttachmentUploadFailed {
        transfer_id: 9,
        reason: "Upload limit".into(),
    }) {
        seeds.push(b);
    }
    if let Ok(vpkt) = seal_voice_e2ee(
        &voice_key,
        user_id,
        1,
        42,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Quack),
    ) {
        if let Ok(b) = postcard::to_allocvec(&vpkt) {
            seeds.push(b);
        }
        if let Ok(b) = postcard::to_allocvec(&UdpVoiceWire::E2eeFrame(vpkt)) {
            seeds.push(b);
        }
    }
    if let Ok(eos_pkt) = seal_voice_e2ee(
        &voice_key,
        user_id,
        1,
        42,
        1,
        &VoicePayloadKind::EndOfSpeech,
    ) && let Ok(b) = postcard::to_allocvec(&UdpVoiceWire::E2eeFrame(eos_pkt))
    {
        seeds.push(b);
    }
    if let Ok(b) = postcard::to_allocvec(&ControlClientFrame::ProposeGroupEpoch(prop.clone())) {
        seeds.push(b);
    }
    // Valid attachment AEAD seed matching fuzz_crypto_e2ee key `[0x11;32]` & nonce `[0x22;12]`.
    let mut att_aad = [0u8; 25];
    att_aad[..9].copy_from_slice(b"CCORDATT4");
    att_aad[9..17].copy_from_slice(&1u64.to_le_bytes());
    att_aad[17..25].copy_from_slice(&1u64.to_le_bytes());
    if let Ok(att_ct) = ChaCha20Poly1305::new((&[0x11u8; 32]).into()).encrypt(
        &Nonce::from([0x22u8; 12]),
        Payload {
            msg: b"fuzz attachment plaintext",
            aad: &att_aad,
        },
    ) {
        seeds.push(att_ct);
    }
    if let Ok(b) = postcard::to_allocvec(&ControlServerFrame::AttachmentDownloadChunk {
        hash: [0x11u8; 32],
        data: vec![0xAAu8; 128],
    }) {
        seeds.push(b);
    }

    seeds
}

#[cfg(windows)]
fn mutate_buffer(rng: &mut Prng, buf: &mut Vec<u8>, corpus: &[Vec<u8>]) {
    const INTERESTING_U32: [u32; 10] = [
        0,
        1,
        8_000,
        24_000,
        48_000,
        96_000,
        16_384,
        262_144,
        4 * 1024 * 1024,
        u32::MAX,
    ];
    const MAX_LEN: usize = 24 * 1024;

    let steps = 1 + rng.gen_range(4);
    for _ in 0..steps {
        match rng.gen_range(8) {
            0 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                let bit = 1u8 << rng.gen_range(8);
                buf[idx] ^= bit;
            }
            1 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                buf[idx] = rng.next_u8();
            }
            2 if buf.len() >= 4 => {
                let pos = rng.gen_range(buf.len() - 3);
                let val = INTERESTING_U32[rng.gen_range(INTERESTING_U32.len())].to_le_bytes();
                buf[pos..pos + 4].copy_from_slice(&val);
            }
            3 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                let delta = (rng.gen_range(33) as i16) - 16;
                buf[idx] = buf[idx].wrapping_add(delta as i8 as u8);
            }
            4 if buf.len() > 1 => {
                let start = rng.gen_range(buf.len());
                let max_del = (buf.len() - start).min(64);
                let len = 1 + rng.gen_range(max_del);
                buf.drain(start..start + len);
            }
            5 if buf.len() < MAX_LEN => {
                let insert_len = 1 + rng.gen_range((MAX_LEN - buf.len()).min(64));
                let pos = rng.gen_range(buf.len() + 1);
                let fill = if rng.gen_range(2) == 0 {
                    rng.next_u8()
                } else {
                    b" *`~@#\\\n"[rng.gen_range(8)]
                };
                buf.splice(pos..pos, std::iter::repeat_n(fill, insert_len));
            }
            6 if !corpus.is_empty() && buf.len() < MAX_LEN => {
                let other = &corpus[rng.gen_range(corpus.len())];
                if !other.is_empty() {
                    let take_from = rng.gen_range(other.len());
                    let take_len = (other.len() - take_from).min(MAX_LEN - buf.len()).min(128);
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.splice(
                        pos..pos,
                        other[take_from..take_from + take_len].iter().copied(),
                    );
                }
            }
            _ => {
                let new_len = rng.gen_range(512);
                buf.clear();
                for _ in 0..new_len {
                    buf.push(rng.next_u8());
                }
            }
        }
    }
}

/// Pure-Rust standalone fuzz driver for Windows targets where MSVC `libfuzzer-sys` C++ pragmas fail.
#[cfg(windows)]
pub fn run_standalone_fuzzer<F>(source_file: &str, mut cb: F)
where
    F: FnMut(&[u8]),
{
    let target_name = std::path::Path::new(source_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fuzz_target");

    let mut runs: usize = std::env::var("CESCORD_FUZZ_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25_000);
    let mut seed: u64 = std::env::var("CESCORD_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0xCAFE_BABE);
            ns ^ u64::from(std::process::id())
        });

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("--runs=")
            && let Ok(parsed) = rest.parse()
        {
            runs = parsed;
        } else if arg == "--runs" && i + 1 < args.len() {
            if let Ok(parsed) = args[i + 1].parse() {
                runs = parsed;
            }
            i += 1;
        } else if let Some(rest) = arg.strip_prefix("--seed=")
            && let Ok(parsed) = rest.parse()
        {
            seed = parsed;
        }
        i += 1;
    }

    let mut corpus = default_seeds();
    let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target_name);
    if let Ok(entries) = std::fs::read_dir(&corpus_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file()
                && let Ok(bytes) = std::fs::read(entry.path())
                && bytes.len() <= 32 * 1024
            {
                corpus.push(bytes);
            }
        }
    }

    let mut rng = Prng::new(seed);
    let mut scratch = Vec::with_capacity(2048);

    // Run every initial seed deterministically first before mutating.
    let initial_count = corpus.len();
    for iter in 0..runs {
        scratch.clear();
        if iter < initial_count {
            scratch.extend_from_slice(&corpus[iter]);
        } else {
            let base = &corpus[rng.gen_range(corpus.len())];
            scratch.extend_from_slice(base);
            mutate_buffer(&mut rng, &mut scratch, &corpus);
            if corpus.len() < 256 && rng.gen_range(64) == 0 && !scratch.is_empty() {
                corpus.push(scratch.clone());
            } else if corpus.len() >= 256 && rng.gen_range(512) == 0 && !scratch.is_empty() {
                let slot = rng.gen_range(corpus.len());
                corpus[slot] = scratch.clone();
            }
        }

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&scratch)));
        if res.is_err() {
            let art_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("artifacts")
                .join(target_name);
            let _ = std::fs::create_dir_all(&art_dir);
            let art_path = art_dir.join(format!("crash-{:016x}.bin", fnv1a_64(&scratch)));
            let _ = std::fs::write(&art_path, &scratch);
            eprintln!(
                "[fuzz/{target_name}] PANIC on iter={iter} (seed={seed}, len={}), artifact={}",
                scratch.len(),
                art_path.display()
            );
            std::process::exit(1);
        }
    }

    println!("[fuzz/{target_name}] OK: {runs} runs passed without panic (seed={seed})");
}

pub fn write_seed_corpus(base_dir: &std::path::Path) -> std::io::Result<usize> {
    let seeds = default_seeds();
    let targets = [
        "fuzz_protocol",
        "fuzz_markdown",
        "fuzz_crypto_transport",
        "fuzz_crypto_e2ee",
        "fuzz_audio_codec",
    ];
    for target in targets {
        let dir = base_dir.join(target);
        std::fs::create_dir_all(&dir)?;
        for s in &seeds {
            let path = dir.join(format!("seed-{:016x}.bin", fnv1a_64(s)));
            std::fs::write(path, s)?;
        }
    }
    Ok(seeds.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cescord_crypto::e2ee_text::{
        ChatOpContext, decrypt_attachment_bytes, open_chat_payload_stateless,
    };
    use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UdpVoiceReceiver, open_voice_e2ee_stateless};
    use cescord_crypto::transport::DirectionalStreamState;
    use cescord_proto::codec::decode_bounded;
    use cescord_proto::{
        EncryptedChatPayload, MAX_SERVER_FRAME_LEN, MAX_UDP_PACKET_LEN, VoiceE2eePacket,
    };

    #[test]
    fn deterministic_fuzz_seeds_pierce_signatures_and_aead_layers() {
        let seeds = default_seeds();
        let (id, pk, spk_sec, ep_key, prop) = fuzz_epoch_fixture();
        let keys = fuzz_transport_keys();

        let verified_prop = cescord_crypto::group_keys::verify_epoch_proposal_signature(prop, pk)
            .expect("fuzz epoch proposal sig must verify");
        let unwrapped_ep = cescord_crypto::group_keys::unwrap_verified_epoch_proposal(
            verified_prop,
            1,
            &id.fingerprint(),
            &[spk_sec],
        )
        .expect("fuzz prekey epoch unwrap must succeed");
        assert_eq!(unwrapped_ep.digest(), ep_key.digest());
        let voice_key = ep_key.derive_voice_epoch_key();

        let chat_ok = seeds.iter().any(|s| {
            decode_bounded::<EncryptedChatPayload>(s, MAX_SERVER_FRAME_LEN)
                .ok()
                .and_then(|p| {
                    open_chat_payload_stateless(ep_key, pk, 1, ChatOpContext::New, &p).ok()
                })
                .is_some()
        });
        assert!(
            chat_ok,
            "fuzz_crypto_e2ee New seed corpus must pierce ML-DSA-65 + AEAD into Ok(PlainChatContent)"
        );
        let edit_ok = seeds.iter().any(|s| {
            decode_bounded::<EncryptedChatPayload>(s, MAX_SERVER_FRAME_LEN)
                .ok()
                .and_then(|p| {
                    open_chat_payload_stateless(
                        ep_key,
                        pk,
                        1,
                        ChatOpContext::Edit {
                            message_id: 10,
                            edit_revision: 1,
                        },
                        &p,
                    )
                    .ok()
                })
                .is_some()
        });
        assert!(
            edit_ok,
            "fuzz_crypto_e2ee Edit seed corpus must pierce ML-DSA-65 + AEAD into Ok(PlainChatContent)"
        );

        let voice_ok = seeds.iter().any(|s| {
            decode_bounded::<VoiceE2eePacket>(s, MAX_UDP_PACKET_LEN)
                .ok()
                .and_then(|v| open_voice_e2ee_stateless(&voice_key, &pk.ed25519_vk, &v).ok())
                .is_some()
        });
        assert!(
            voice_ok,
            "fuzz_crypto_e2ee seed corpus must pierce Ed25519 + AEAD into Ok(VoicePayloadKind)"
        );

        let att_ok = seeds
            .iter()
            .any(|s| decrypt_attachment_bytes(s, &[0x11u8; 32], &[0x22u8; 12], 1, 1).is_ok());
        assert!(att_ok, "attachment AEAD seed must decrypt cleanly");

        let udp_ok = seeds.iter().any(|s| {
            let mut rx = UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher.clone(), UDP_DIR_C2S);
            rx.open_packet(1, s).is_ok()
        });
        assert!(
            udp_ok,
            "fuzz_crypto_transport UDP C2S seed must open cleanly"
        );

        let tcp_ok = seeds.iter().any(|s| {
            let mut rx = DirectionalStreamState::new(
                keys.c2s_tcp_cipher.clone(),
                keys.rekey_chain_key.clone(),
                "c2s",
            );
            rx.open_bytes(s).is_ok()
        });
        assert!(
            tcp_ok,
            "fuzz_crypto_transport TCP seed must decrypt cleanly"
        );
    }

    #[test]
    fn export_seed_corpus_writes_valid_files_when_requested() {
        let target_dir = match std::env::var_os("CESCORD_EXPORT_CORPUS_DIR") {
            Some(p) => std::path::PathBuf::from(p),
            None => {
                std::env::temp_dir().join(format!("cescord_fuzz_corpus_{}", std::process::id()))
            }
        };
        let written = write_seed_corpus(&target_dir).expect("write fuzz seed corpus");
        assert!(written > 10);
        for target in [
            "fuzz_protocol",
            "fuzz_markdown",
            "fuzz_crypto_transport",
            "fuzz_crypto_e2ee",
            "fuzz_audio_codec",
        ] {
            let count = std::fs::read_dir(target_dir.join(target))
                .expect("read target corpus dir")
                .count();
            assert_eq!(count, written);
        }
        if std::env::var_os("CESCORD_EXPORT_CORPUS_DIR").is_none() {
            let _ = std::fs::remove_dir_all(&target_dir);
        }
    }
}
