use cescord_crypto::auth::{
    hash_password, open_identity_vault, seal_identity_vault, sign_auth_proof, verify_auth_proof,
    verify_password,
};
use cescord_crypto::e2ee_text::{
    decrypt_attachment_bytes, encrypt_attachment_bytes, open_chat_payload_live,
    open_chat_payload_stateless, seal_chat_payload,
};
use cescord_crypto::e2ee_voice::{UdpVoiceCipher, open_voice_e2ee, seal_voice_e2ee};
use cescord_crypto::group_keys::{
    ChannelEpochKey, ChannelKeyring, ReplayWindow, create_epoch_proposal, group_proposal_hash,
    open_epoch_proposal,
};
use cescord_crypto::identity::{
    HybridServerIdentity, HybridUserIdentity, compute_safety_number, user_bundle_fingerprint,
};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_crypto::transport::{
    DirectionalStreamState, client_begin_handshake, client_finish_handshake,
    server_respond_handshake,
};
use cescord_proto::{
    AttachmentMeta, EncryptedAttachmentRef, PlainChatContent, SoundEffect, UserPublicBundle,
    VoicePayloadKind,
};

#[test]
fn hybrid_handshake_rejects_partial_signature_tamper_and_server_tofu_change() {
    let srv = HybridServerIdentity::generate().unwrap();
    let fp = srv.fingerprint();

    // Happy path
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, s_keys) = server_respond_handshake(&srv, &c_hello).unwrap();
    let c_keys = client_finish_handshake(c_st, &s_hello, Some(&fp)).unwrap();
    assert_eq!(c_keys.transcript_hash, s_keys.transcript_hash);

    // Tamper ML-DSA-65 only
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.mldsa65_sig[15] ^= 0xFF;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(err.contains("ML-DSA-65"));

    // Tamper Ed25519 only
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.ed25519_sig[3] ^= 0x01;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(err.contains("Ed25519"));

    // Server TOFU mismatch
    let rogue = HybridServerIdentity::generate().unwrap();
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, _) = server_respond_handshake(&rogue, &c_hello).unwrap();
    assert!(client_finish_handshake(c_st, &s_hello, Some(&fp)).is_err());
}

#[test]
fn transcript_bound_auth_proof_prevents_replay_across_sessions_and_tamper() {
    let user = HybridUserIdentity::generate().unwrap();
    let pub_keys = user.public_keys();

    let srv = HybridServerIdentity::generate().unwrap();
    let (c1, h1) = client_begin_handshake().unwrap();
    let (sh1, sk1) = server_respond_handshake(&srv, &h1).unwrap();
    let ck1 = client_finish_handshake(c1, &sh1, None).unwrap();

    let proof1 = sign_auth_proof(&user, &ck1.transcript_hash, "login:cescr");
    assert!(verify_auth_proof(&pub_keys, &sk1.transcript_hash, "login:cescr", &proof1).is_ok());

    // Wrong username context rejected
    assert!(verify_auth_proof(&pub_keys, &sk1.transcript_hash, "login:attacker", &proof1).is_err());

    // Replay on a fresh session transcript MUST fail
    let (_c2, h2) = client_begin_handshake().unwrap();
    let (_sh2, sk2) = server_respond_handshake(&srv, &h2).unwrap();
    assert!(verify_auth_proof(&pub_keys, &sk2.transcript_hash, "login:cescr", &proof1).is_err());

    // Tampered ML-DSA-65 proof rejected
    let mut bad_pq = proof1.clone();
    bad_pq.mldsa65_sig[50] ^= 0x80;
    assert!(verify_auth_proof(&pub_keys, &sk1.transcript_hash, "login:cescr", &bad_pq).is_err());

    // Vault encryption & password check
    let vault = seal_identity_vault(&user, b"super-rahasia-123").unwrap();
    let restored = open_identity_vault(&vault, b"super-rahasia-123").unwrap();
    assert_eq!(restored.fingerprint(), user.fingerprint());
    assert!(open_identity_vault(&vault, b"salah").is_err());

    let phc = hash_password("super-rahasia-123").unwrap();
    assert!(verify_password("super-rahasia-123", &phc));
    assert!(!verify_password("salah", &phc));
}

#[test]
fn bit_flip_across_all_e2ee_text_voice_group_envelopes_fails() {
    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let bob_pk = bob.public_keys();

    let (_epoch_key, mut prop) = create_epoch_proposal(
        &alice,
        1,
        10,
        0,
        [0u8; 32],
        1,
        &[(1, alice_pk.clone()), (2, bob_pk.clone())],
    )
    .unwrap();

    // 1. Tamper every section of GroupEpochProposal
    let mut prop_bad_sig = prop.clone();
    prop_bad_sig.ed25519_sig[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_sig, &alice_pk).is_err());

    let mut prop_bad_pq = prop.clone();
    prop_bad_pq.mldsa65_sig[100] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_pq, &alice_pk).is_err());

    let mut prop_bad_roster = prop.clone();
    prop_bad_roster.roster_hash[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_roster, &alice_pk).is_err());

    // Tamper prev_epoch_hash (non-zero for epoch 1 must fail invariant)
    let mut prop_bad_chain = prop.clone();
    prop_bad_chain.prev_epoch_hash[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_chain, &alice_pk).is_err());

    // Tamper ML-KEM-768 ciphertext inside Bob's wrapped envelope
    prop.envelopes[1].mlkem768_ct[33] ^= 0x55;
    assert!(open_epoch_proposal(&bob, 2, &prop, &alice_pk).is_err());

    // Clean unwrap + hash-chained epoch 2 verification
    let (clean_key, clean_prop) = create_epoch_proposal(
        &alice,
        1,
        10,
        0,
        [0u8; 32],
        1,
        &[(1, alice_pk.clone()), (2, bob_pk.clone())],
    )
    .unwrap();
    let bob_key = open_epoch_proposal(&bob, 2, &clean_prop, &alice_pk).unwrap();
    assert_eq!(bob_key.digest(), clean_key.digest());

    let chain_hash = group_proposal_hash(&clean_prop);
    let (_ep2, prop2) = create_epoch_proposal(
        &alice,
        1,
        10,
        1,
        chain_hash,
        2,
        &[(1, alice_pk.clone()), (2, bob_pk)],
    )
    .unwrap();
    assert_eq!(prop2.prev_epoch_hash, chain_hash);
    assert!(open_epoch_proposal(&bob, 2, &prop2, &alice_pk).is_ok());

    // 2. Attachment E2EE bit-flip & cross-channel blob swap MUST fail!
    let (mut att_ct, fkey, fnonce) = encrypt_attachment_bytes(b"rahasia gambar", 10, 1).unwrap();
    assert!(
        decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 99, 1).is_err(),
        "cross-channel swap must fail"
    );
    assert!(
        decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 2).is_err(),
        "wrong sender swap must fail"
    );
    att_ct[0] ^= 0x01;
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 1).is_err());

    // 3. Text E2EE every byte bit-flip & AAD forgery
    let plain = PlainChatContent {
        body: "pesan E2EE sangat rahasia".into(),
        reply_to: Some(1),
        attachment: Some(EncryptedAttachmentRef {
            meta: AttachmentMeta {
                hash: [9u8; 32],
                filename: "a.bin".into(),
                mime: "application/octet-stream".into(),
                size_bytes: 14,
            },
            channel_id: 10,
            sender_id: 1,
            file_key: fkey,
            file_nonce: fnonce,
        }),
    };
    let payload = seal_chat_payload(&clean_key, 1, 0, &plain).unwrap();
    for i in 0..payload.ciphertext.len() {
        let mut flipped = payload.clone();
        flipped.ciphertext[i] ^= 0x01;
        assert!(
            open_chat_payload_stateless(&bob_key, 1, &flipped).is_err(),
            "byte {i} flip must fail AEAD"
        );
    }
    // Wrong sender_id AAD fails
    assert!(open_chat_payload_stateless(&bob_key, 2, &payload).is_err());

    // 4. Voice E2EE every byte bit-flip
    let vpkt = seal_voice_e2ee(
        &clean_key,
        1,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum),
    )
    .unwrap();
    for i in 0..vpkt.ciphertext.len() {
        let mut flipped = vpkt.clone();
        flipped.ciphertext[i] ^= 0x02;
        let mut guard = ReplayWindow::default();
        assert!(
            open_voice_e2ee(&bob_key, &flipped, &mut guard).is_err(),
            "voice byte {i} flip must fail AEAD"
        );
    }
}

#[test]
fn replay_attacks_and_forged_high_seq_cannot_poison_window() {
    let key = ChannelEpochKey::from_raw(5, 1, [0x42u8; 32]);
    let mut text_guard = ReplayWindow::default();
    let msg0 = seal_chat_payload(
        &key,
        1,
        0,
        &PlainChatContent {
            body: "msg0".into(),
            reply_to: None,
            attachment: None,
        },
    )
    .unwrap();
    assert!(open_chat_payload_live(&key, 1, &msg0, &mut text_guard).is_ok());
    // Live replay rejected!
    assert!(open_chat_payload_live(&key, 1, &msg0, &mut text_guard).is_err());

    // Forged high-seq voice packet MUST NOT poison the replay window for legitimate seq 0..2
    let mut voice_guard = ReplayWindow::default();
    let mut forged = seal_voice_e2ee(
        &key,
        1,
        9999,
        &VoicePayloadKind::Soundboard(SoundEffect::Kwek),
    )
    .unwrap();
    forged.ciphertext[0] ^= 0xAA;
    assert!(open_voice_e2ee(&key, &forged, &mut voice_guard).is_err());

    let legit0 = seal_voice_e2ee(
        &key,
        1,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Boing),
    )
    .unwrap();
    assert!(open_voice_e2ee(&key, &legit0, &mut voice_guard).is_ok());
    assert!(open_voice_e2ee(&key, &legit0, &mut voice_guard).is_err());

    // Transport UDP replay + forged high seq check
    let srv = HybridServerIdentity::generate().unwrap();
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, sk) = server_respond_handshake(&srv, &c_hello).unwrap();
    let ck = client_finish_handshake(c_st, &s_hello, None).unwrap();

    let mut udp_tx = UdpVoiceCipher::new(ck.udp_voice_cipher);
    let mut udp_rx = UdpVoiceCipher::new(sk.udp_voice_cipher);
    let p0 = udp_tx.seal_packet(77, b"audio-frame-0").unwrap();
    assert_eq!(udp_rx.open_packet(77, &p0).unwrap(), b"audio-frame-0");
    assert!(udp_rx.open_packet(77, &p0).is_err());

    // Transport TCP stream ratchet sync check
    let mut stx = DirectionalStreamState::new(ck.c2s_tcp_cipher, ck.rekey_chain_key, "c2s");
    let mut srx = DirectionalStreamState::new(sk.c2s_tcp_cipher, sk.rekey_chain_key, "c2s");
    let ct = stx.seal_bytes(b"ping").unwrap();
    assert_eq!(srx.open_bytes(&ct).unwrap(), b"ping");
}

#[test]
fn kicked_member_loses_all_future_text_and_voice_access() {
    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let eve = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let bob_pk = bob.public_keys();
    let eve_pk = eve.public_keys();

    // Epoch 1 includes Alice, Bob, and Eve
    let (k1_alice, p1) = create_epoch_proposal(
        &alice,
        1,
        2,
        0,
        [0u8; 32],
        1,
        &[(1, alice_pk.clone()), (2, bob_pk.clone()), (3, eve_pk)],
    )
    .unwrap();
    let k1_eve = open_epoch_proposal(&eve, 3, &p1, &alice_pk).unwrap();

    let msg_ep1 = seal_chat_payload(
        &k1_alice,
        1,
        0,
        &PlainChatContent {
            body: "sebelum eve di-kick".into(),
            reply_to: None,
            attachment: None,
        },
    )
    .unwrap();
    assert_eq!(
        open_chat_payload_stateless(&k1_eve, 1, &msg_ep1)
            .unwrap()
            .body,
        "sebelum eve di-kick"
    );

    // Kick Eve -> Epoch 2 ONLY includes Alice and Bob, chained cleanly to hash(p1)
    let (k2_alice, p2) = create_epoch_proposal(
        &alice,
        1,
        2,
        1,
        group_proposal_hash(&p1),
        2,
        &[(1, alice_pk.clone()), (2, bob_pk)],
    )
    .unwrap();
    let k2_bob = open_epoch_proposal(&bob, 2, &p2, &alice_pk).unwrap();
    assert!(open_epoch_proposal(&eve, 3, &p2, &alice_pk).is_err());

    // Live post-kick epoch floor enforcement on ChannelKeyring
    let mut ring = ChannelKeyring::default();
    ring.insert_epoch(k2_alice.clone());
    ring.raise_min_live_epoch(2, 2);
    assert!(!ring.is_epoch_allowed_live(2, 1));
    assert!(ring.is_epoch_allowed_live(2, 2));

    let msg_ep2 = seal_chat_payload(
        &k2_alice,
        1,
        0,
        &PlainChatContent {
            body: "rahasia pasca kick eve".into(),
            reply_to: None,
            attachment: None,
        },
    )
    .unwrap();
    assert_eq!(
        open_chat_payload_stateless(&k2_bob, 1, &msg_ep2)
            .unwrap()
            .body,
        "rahasia pasca kick eve"
    );
    // Eve cannot decrypt using k1_eve
    assert!(open_chat_payload_stateless(&k1_eve, 1, &msg_ep2).is_err());

    let voice_ep2 = seal_voice_e2ee(
        &k2_alice,
        1,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Kwek),
    )
    .unwrap();
    let mut wg = ReplayWindow::default();
    assert!(open_voice_e2ee(&k1_eve, &voice_ep2, &mut wg).is_err());
    assert!(open_voice_e2ee(&k2_bob, &voice_ep2, &mut wg).is_ok());
}

#[test]
fn peer_tofu_directory_blocks_key_substitution_until_confirmed() {
    let bob1 = HybridUserIdentity::generate().unwrap();
    let bob2 = HybridUserIdentity::generate().unwrap();

    let mut dir = PeerTrustDirectory::default();
    let d1 = dir.ingest_bundle(UserPublicBundle {
        user_id: 2,
        key_version: 1,
        keys: bob1.public_keys(),
    });
    assert_eq!(d1, TofuDecision::FirstUsePin);
    assert!(dir.get_verified_keys(2).is_ok());

    // Attacker swaps Bob's public keys!
    let d2 = dir.ingest_bundle(UserPublicBundle {
        user_id: 2,
        key_version: 2,
        keys: bob2.public_keys(),
    });
    assert!(matches!(d2, TofuDecision::KeyMismatch { .. }));
    assert!(dir.has_conflict(2));
    assert!(dir.get_verified_keys(2).is_err());

    // After manual user trust confirmation, new key becomes active
    let new_fp = dir.accept_conflict(2).unwrap();
    assert_eq!(new_fp, user_bundle_fingerprint(&bob2.public_keys()));
    assert!(dir.get_verified_keys(2).is_ok());

    // Symmetric Safety Number check
    let fp_a = bob1.fingerprint();
    let sn_ab = compute_safety_number(&fp_a, &new_fp);
    let sn_ba = compute_safety_number(&new_fp, &fp_a);
    assert_eq!(sn_ab, sn_ba);
    assert_eq!(sn_ab.split_whitespace().count(), 12);
}

#[test]
fn deterministic_crypto_transport_and_e2ee_fuzz_never_panics() {
    use cescord_crypto::auth::{EncryptedIdentityVault, open_vault_with_raw_key};
    use cescord_crypto::e2ee_text::decrypt_attachment_bytes;
    use cescord_crypto::e2ee_voice::{UdpVoiceCipher, open_voice_e2ee};
    use cescord_crypto::group_keys::{
        create_epoch_proposal, open_epoch_proposal, verify_epoch_proposal_signature,
    };
    use cescord_proto::codec::{decode_client_hello, decode_server_hello};
    use cescord_proto::{EncryptedChatPayload, GroupEpochProposal, VoiceE2eePacket};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};

    let srv_id = HybridServerIdentity::generate().unwrap();
    let user_id = HybridUserIdentity::generate().unwrap();
    let pub_keys = user_id.public_keys();
    let (epoch_key, _) =
        create_epoch_proposal(&user_id, 1, 2, 0, [0u8; 32], 1, &[(1, pub_keys.clone())]).unwrap();

    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed
    };

    for _ in 0..1000 {
        let len = (next() as usize) % 256;
        let data: Vec<u8> = (0..len).map(|_| (next() >> 56) as u8).collect();

        if let Ok(ch) = decode_client_hello(&data) {
            let _ = server_respond_handshake(&srv_id, &ch);
        }
        if let Ok(sh) = decode_server_hello(&data)
            && let Ok((st, _)) = client_begin_handshake()
        {
            let _ = client_finish_handshake(st, &sh, None);
        }

        let mut udp = UdpVoiceCipher::new(ChaCha20Poly1305::new(&[0x33u8; 32].into()));
        let _ = UdpVoiceCipher::peek_session_id(&data);
        let _ = udp.open_packet(1, &data);

        if let Ok(prop) = postcard::from_bytes::<GroupEpochProposal>(&data) {
            let _ = verify_epoch_proposal_signature(&prop, &pub_keys);
            let _ = open_epoch_proposal(&user_id, 1, &prop, &pub_keys);
        }
        if let Ok(chat_env) = postcard::from_bytes::<EncryptedChatPayload>(&data) {
            let _ = open_chat_payload_stateless(&epoch_key, 1, &chat_env);
        }
        if let Ok(voice_pkt) = postcard::from_bytes::<VoiceE2eePacket>(&data) {
            let mut rw = ReplayWindow::default();
            let _ = open_voice_e2ee(&epoch_key, &voice_pkt, &mut rw);
        }
        if let Ok(vault) = postcard::from_bytes::<EncryptedIdentityVault>(&data) {
            let _ = open_vault_with_raw_key(&vault, &[0x22u8; 32]);
        }
        let _ = decrypt_attachment_bytes(&data, &[0x11u8; 32], &[0x02u8; 12], 2, 1);
    }
}
