use cescord_crypto::auth::{
    hash_password, open_identity_vault, seal_identity_vault, sign_auth_proof, verify_auth_proof,
    verify_password,
};
use cescord_crypto::e2ee_text::{
    ChatOpContext, decrypt_attachment_bytes, encrypt_attachment_bytes, open_chat_payload_live,
    open_chat_payload_stateless, seal_chat_payload,
};
use cescord_crypto::e2ee_voice::{
    UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender, open_voice_e2ee, seal_voice_e2ee,
};
use cescord_crypto::group_keys::{
    ChannelEpochKey, ChannelKeyring, ReplayMap, ReplayWindow, check_replay_map, commit_replay_map,
    create_epoch_proposal, group_proposal_hash, open_epoch_proposal,
    verify_epoch_proposal_signature,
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

    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, s_keys) = server_respond_handshake(&srv, &c_hello).unwrap();
    let c_keys = client_finish_handshake(c_st, &s_hello, Some(&fp)).unwrap();
    assert_eq!(c_keys.transcript_hash, s_keys.transcript_hash);

    // Tamper ServerHello version after server response must break transcript signature
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.mldsa65_sig[15] ^= 0xFF;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(err.contains("ML-DSA-65"));

    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.ed25519_sig[3] ^= 0x01;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(err.contains("Ed25519"));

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

    assert!(verify_auth_proof(&pub_keys, &sk1.transcript_hash, "login:attacker", &proof1).is_err());

    let (_c2, h2) = client_begin_handshake().unwrap();
    let (_sh2, sk2) = server_respond_handshake(&srv, &h2).unwrap();
    assert!(verify_auth_proof(&pub_keys, &sk2.transcript_hash, "login:cescr", &proof1).is_err());

    let mut bad_pq = proof1.clone();
    bad_pq.mldsa65_sig[50] ^= 0x80;
    assert!(verify_auth_proof(&pub_keys, &sk1.transcript_hash, "login:cescr", &bad_pq).is_err());

    let vault = seal_identity_vault(&user, b"super-rahasia-123").unwrap();
    let restored = open_identity_vault(&vault, b"super-rahasia-123").unwrap();
    assert_eq!(restored.fingerprint(), user.fingerprint());
    assert!(open_identity_vault(&vault, b"salah").is_err());

    let phc = hash_password("super-rahasia-123").unwrap();
    assert!(verify_password("super-rahasia-123", &phc));
    assert!(!verify_password("salah", &phc));
}

#[test]
fn bit_flip_overflow_and_duplicate_recipient_in_e2ee_envelopes_fail() {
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

    // Overflow bypass (`u64::MAX -> u64::MAX`) MUST be rejected
    let mut overflow_prop = prop.clone();
    overflow_prop.expected_prev_epoch = u64::MAX;
    overflow_prop.new_epoch = u64::MAX;
    assert!(verify_epoch_proposal_signature(&overflow_prop, &alice_pk).is_err());

    // Duplicate recipient_id MUST be rejected even before crypto verification
    let mut dup_prop = prop.clone();
    dup_prop.envelopes.push(prop.envelopes[0].clone());
    assert!(verify_epoch_proposal_signature(&dup_prop, &alice_pk).is_err());

    let mut prop_bad_sig = prop.clone();
    prop_bad_sig.ed25519_sig[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_sig, &alice_pk).is_err());

    let mut prop_bad_pq = prop.clone();
    prop_bad_pq.mldsa65_sig[100] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_pq, &alice_pk).is_err());

    let mut prop_bad_roster = prop.clone();
    prop_bad_roster.roster_hash[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_roster, &alice_pk).is_err());

    let mut prop_bad_chain = prop.clone();
    prop_bad_chain.prev_epoch_hash[0] ^= 1;
    assert!(open_epoch_proposal(&bob, 2, &prop_bad_chain, &alice_pk).is_err());

    prop.envelopes[1].mlkem768_ct[33] ^= 0x55;
    assert!(open_epoch_proposal(&bob, 2, &prop, &alice_pk).is_err());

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

    let (mut att_ct, fkey, fnonce) = encrypt_attachment_bytes(b"rahasia gambar", 10, 1).unwrap();
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 99, 1).is_err());
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 2).is_err());
    att_ct[0] ^= 0x01;
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 1).is_err());

    let plain = PlainChatContent {
        body: "pesan E2EE sangat rahasia".into(),
        reply_to: Some(1),
        reply_preview: Some("Alice: sebelumnya".into()),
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
    let payload =
        seal_chat_payload(&clean_key, &alice, 1, 1001, 0, ChatOpContext::New, &plain).unwrap();
    // 128-byte bucket padding invariant: wire ciphertext len = 128 * k + 16 AEAD tag
    assert_eq!((payload.ciphertext.len() - 16) % 128, 0);

    for i in 0..payload.ciphertext.len() {
        let mut flipped = payload.clone();
        flipped.ciphertext[i] ^= 0x01;
        assert!(
            open_chat_payload_stateless(&bob_key, &alice_pk, 1, ChatOpContext::New, &flipped)
                .is_err()
        );
    }
    assert!(
        open_chat_payload_stateless(&bob_key, &alice_pk, 2, ChatOpContext::New, &payload).is_err()
    );

    // Malicious group member Bob holds valid `bob_key`, tries to impersonate Alice (`sender_id = 1`)!
    let forged_by_bob =
        seal_chat_payload(&bob_key, &bob, 1, 5555, 0, ChatOpContext::New, &plain).unwrap();
    assert!(
        open_chat_payload_stateless(&clean_key, &alice_pk, 1, ChatOpContext::New, &forged_by_bob)
            .is_err(),
        "group member Bob MUST NOT be able to impersonate Alice"
    );

    let vpkt = seal_voice_e2ee(
        &clean_key,
        &alice,
        1,
        2002,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum),
    )
    .unwrap();
    for i in 0..vpkt.ciphertext.len() {
        let mut flipped = vpkt.clone();
        flipped.ciphertext[i] ^= 0x02;
        let mut guard = ReplayWindow::default();
        assert!(open_voice_e2ee(&bob_key, &alice_pk.ed25519_vk, &flipped, &mut guard).is_err());
    }
    let forged_voice = seal_voice_e2ee(
        &bob_key,
        &bob,
        1,
        9999,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum),
    )
    .unwrap();
    let mut guard = ReplayWindow::default();
    assert!(open_voice_e2ee(&clean_key, &alice_pk.ed25519_vk, &forged_voice, &mut guard).is_err());
}

#[test]
fn reconnect_session_instance_prevents_nonce_reuse_and_udp_direction_blocks_reflection() {
    let alice = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let key = ChannelEpochKey::from_raw(5, 1, [0x42u8; 32]);
    let mut bob_ring = ChannelKeyring::default();

    // Two consecutive client instances in the SAME epoch both start seq = 0, but different sender_instance_id!
    let inst1: u64 = 0x1111_2222_3333_4444;
    let inst2: u64 = 0xAAAA_BBBB_CCCC_DDDD;

    let m1 = seal_chat_payload(
        &key,
        &alice,
        1,
        inst1,
        0,
        ChatOpContext::New,
        &PlainChatContent {
            body: "sesi pertama".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    let m2 = seal_chat_payload(
        &key,
        &alice,
        1,
        inst2,
        0,
        ChatOpContext::New,
        &PlainChatContent {
            body: "sesi pertama".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    // Same plaintext & same seq=0, MUST produce distinct ciphertexts (zero nonce+key reuse)!
    assert_ne!(m1.ciphertext, m2.ciphertext);

    assert!(bob_ring.check_text_replay(5, 1, 1, m1.sender_instance_id, m1.sender_seq));
    assert_eq!(
        open_chat_payload_stateless(&key, &alice_pk, 1, ChatOpContext::New, &m1)
            .unwrap()
            .body,
        "sesi pertama"
    );
    bob_ring.commit_text_replay(5, 1, 1, m1.sender_instance_id, m1.sender_seq);
    assert!(!bob_ring.check_text_replay(5, 1, 1, m1.sender_instance_id, m1.sender_seq));

    assert!(bob_ring.check_text_replay(5, 1, 1, m2.sender_instance_id, m2.sender_seq));
    assert_eq!(
        open_chat_payload_stateless(&key, &alice_pk, 1, ChatOpContext::New, &m2)
            .unwrap()
            .body,
        "sesi pertama"
    );
    bob_ring.commit_text_replay(5, 1, 1, m2.sender_instance_id, m2.sender_seq);

    // Bounded instance map check: commit 6 instances -> capped at MAX_INSTANCES_PER_SENDER_EPOCH (4)
    let mut rmap = ReplayMap::default();
    for inst in 1..=6u64 {
        assert!(check_replay_map(&rmap, 5, 1, 1, inst, inst));
        commit_replay_map(&mut rmap, 5, 1, 1, inst, inst);
    }
    assert_eq!(rmap.len(), 4);

    // Bidirectional UDP separation & reflection defense
    let srv = HybridServerIdentity::generate().unwrap();
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, sk) = server_respond_handshake(&srv, &c_hello).unwrap();
    let ck = client_finish_handshake(c_st, &s_hello, None).unwrap();

    let mut client_tx = UdpVoiceSender::new(ck.c2s_udp_voice_cipher, UDP_DIR_C2S);
    let mut client_rx = UdpVoiceReceiver::new(ck.s2c_udp_voice_cipher, UDP_DIR_S2C);
    let mut server_rx = UdpVoiceReceiver::new(sk.c2s_udp_voice_cipher, UDP_DIR_C2S);
    let mut server_tx = UdpVoiceSender::new(sk.s2c_udp_voice_cipher, UDP_DIR_S2C);

    let c2s_pkt0 = client_tx.seal_packet(77, b"c2s-0").unwrap();
    let s2c_pkt0 = server_tx.seal_packet(77, b"s2c-0").unwrap();

    // Reflecting client's own C2S packet back to client RX MUST fail even though both use seq=0!
    assert!(client_rx.open_packet(77, &c2s_pkt0).is_err());
    // Cross-direction S2C into Server RX MUST fail!
    assert!(server_rx.open_packet(77, &s2c_pkt0).is_err());

    assert_eq!(server_rx.open_packet(77, &c2s_pkt0).unwrap(), b"c2s-0");
    assert!(server_rx.open_packet(77, &c2s_pkt0).is_err());
    assert_eq!(client_rx.open_packet(77, &s2c_pkt0).unwrap(), b"s2c-0");

    // Out-of-order 128-packet ReplayWindow check
    let mut rw = ReplayWindow::default();
    assert!(rw.check_candidate(150));
    rw.commit(150);
    assert!(rw.check_candidate(50)); // diff = 100 < 128 -> allowed once
    rw.commit(50);
    assert!(!rw.check_candidate(50)); // duplicate rejected
    assert!(!rw.check_candidate(20)); // diff = 130 >= 128 -> too old, rejected

    let mut stx = DirectionalStreamState::new(ck.c2s_tcp_cipher, ck.rekey_chain_key, "c2s");
    let mut srx = DirectionalStreamState::new(sk.c2s_tcp_cipher, sk.rekey_chain_key, "c2s");
    let ct = stx.seal_bytes(b"ping").unwrap();
    assert_eq!(&*srx.open_bytes(&ct).unwrap(), b"ping");
}

#[test]
fn replay_attacks_and_forged_high_seq_cannot_poison_window() {
    let alice = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let key = ChannelEpochKey::from_raw(5, 1, [0x42u8; 32]);
    let mut text_guard = ReplayWindow::default();
    let msg0 = seal_chat_payload(
        &key,
        &alice,
        1,
        10,
        0,
        ChatOpContext::New,
        &PlainChatContent {
            body: "msg0".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    assert!(
        open_chat_payload_live(
            &key,
            &alice_pk,
            1,
            ChatOpContext::New,
            &msg0,
            &mut text_guard
        )
        .is_ok()
    );
    assert!(
        open_chat_payload_live(
            &key,
            &alice_pk,
            1,
            ChatOpContext::New,
            &msg0,
            &mut text_guard
        )
        .is_err()
    );

    let mut voice_guard = ReplayWindow::default();
    let mut forged = seal_voice_e2ee(
        &key,
        &alice,
        1,
        20,
        9999,
        &VoicePayloadKind::Soundboard(SoundEffect::Kwek),
    )
    .unwrap();
    forged.ciphertext[0] ^= 0xAA;
    assert!(open_voice_e2ee(&key, &alice_pk.ed25519_vk, &forged, &mut voice_guard).is_err());

    let legit0 = seal_voice_e2ee(
        &key,
        &alice,
        1,
        20,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Boing),
    )
    .unwrap();
    assert!(open_voice_e2ee(&key, &alice_pk.ed25519_vk, &legit0, &mut voice_guard).is_ok());
    assert!(open_voice_e2ee(&key, &alice_pk.ed25519_vk, &legit0, &mut voice_guard).is_err());
}

#[test]
fn kicked_member_loses_all_future_text_and_voice_access() {
    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let eve = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let bob_pk = bob.public_keys();
    let eve_pk = eve.public_keys();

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
        &alice,
        1,
        101,
        0,
        ChatOpContext::New,
        &PlainChatContent {
            body: "sebelum eve di-kick".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    assert_eq!(
        open_chat_payload_stateless(&k1_eve, &alice_pk, 1, ChatOpContext::New, &msg_ep1)
            .unwrap()
            .body,
        "sebelum eve di-kick"
    );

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

    let mut ring = ChannelKeyring::default();
    ring.insert_epoch(k2_alice.clone());
    ring.raise_min_live_epoch(2, 2);
    assert!(!ring.is_epoch_allowed_live(2, 1));
    assert!(ring.is_epoch_allowed_live(2, 2));

    let msg_ep2 = seal_chat_payload(
        &k2_alice,
        &alice,
        1,
        101,
        0,
        ChatOpContext::New,
        &PlainChatContent {
            body: "rahasia pasca kick eve".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    assert_eq!(
        open_chat_payload_stateless(&k2_bob, &alice_pk, 1, ChatOpContext::New, &msg_ep2)
            .unwrap()
            .body,
        "rahasia pasca kick eve"
    );
    assert!(
        open_chat_payload_stateless(&k1_eve, &alice_pk, 1, ChatOpContext::New, &msg_ep2).is_err()
    );

    let voice_ep2 = seal_voice_e2ee(
        &k2_alice,
        &alice,
        1,
        101,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Kwek),
    )
    .unwrap();
    let mut wg = ReplayWindow::default();
    assert!(open_voice_e2ee(&k1_eve, &alice_pk.ed25519_vk, &voice_ep2, &mut wg).is_err());
    assert!(open_voice_e2ee(&k2_bob, &alice_pk.ed25519_vk, &voice_ep2, &mut wg).is_ok());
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

    let d2 = dir.ingest_bundle(UserPublicBundle {
        user_id: 2,
        key_version: 2,
        keys: bob2.public_keys(),
    });
    assert!(matches!(d2, TofuDecision::KeyMismatch { .. }));
    assert!(dir.has_conflict(2));
    assert!(dir.get_verified_keys(2).is_err());

    let new_fp = dir.accept_conflict(2).unwrap();
    assert_eq!(new_fp, user_bundle_fingerprint(&bob2.public_keys()));
    assert!(dir.get_verified_keys(2).is_ok());

    let fp_a = bob1.fingerprint();
    let sn_ab = compute_safety_number(&fp_a, &new_fp);
    let sn_ba = compute_safety_number(&new_fp, &fp_a);
    assert_eq!(sn_ab, sn_ba);
    assert_eq!(sn_ab.split_whitespace().count(), 12);
}

#[test]
fn deterministic_crypto_transport_and_e2ee_fuzz_never_panics() {
    use cescord_crypto::auth::{EncryptedIdentityVault, open_vault_with_raw_key};
    use cescord_crypto::group_keys::verify_epoch_proposal_signature;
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

        let mut udp =
            UdpVoiceReceiver::new(ChaCha20Poly1305::new(&[0x33u8; 32].into()), UDP_DIR_C2S);
        let _ = UdpVoiceSender::peek_session_id(&data);
        let _ = udp.open_packet(1, &data);

        if let Ok(prop) = postcard::from_bytes::<GroupEpochProposal>(&data) {
            let _ = verify_epoch_proposal_signature(&prop, &pub_keys);
            let _ = open_epoch_proposal(&user_id, 1, &prop, &pub_keys);
        }
        if let Ok(chat_env) = postcard::from_bytes::<EncryptedChatPayload>(&data) {
            let _ = open_chat_payload_stateless(
                &epoch_key,
                &pub_keys,
                1,
                ChatOpContext::New,
                &chat_env,
            );
            let _ = open_chat_payload_stateless(
                &epoch_key,
                &pub_keys,
                1,
                ChatOpContext::Edit { message_id: 1 },
                &chat_env,
            );
        }
        if let Ok(voice_pkt) = postcard::from_bytes::<VoiceE2eePacket>(&data) {
            let mut rw = ReplayWindow::default();
            let _ = open_voice_e2ee(&epoch_key, &pub_keys.ed25519_vk, &voice_pkt, &mut rw);
        }
        if let Ok(vault) = postcard::from_bytes::<EncryptedIdentityVault>(&data) {
            let _ = open_vault_with_raw_key(&vault, &[0x22u8; 32]);
        }
        let _ = decrypt_attachment_bytes(&data, &[0x11u8; 32], &[0x02u8; 12], 2, 1);
    }
}

#[test]
fn chat_context_blocks_new_to_edit_and_cross_message_id_substitution() {
    let alice = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let key = ChannelEpochKey::from_raw(7, 1, [0x77u8; 32]);

    // 1. Replaying a valid `New` message (#11) onto `Edit { message_id: 10 }` MUST fail.
    let msg_11 = seal_chat_payload(
        &key,
        &alice,
        1,
        555,
        1,
        ChatOpContext::New,
        &PlainChatContent {
            body: "Gas, setuju banget!".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    assert!(open_chat_payload_stateless(&key, &alice_pk, 1, ChatOpContext::New, &msg_11).is_ok());
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit { message_id: 10 },
            &msg_11,
        )
        .is_err(),
        "server MUST NOT replay a valid New payload as Edit for another message_id"
    );

    // 2. Replaying a valid `Edit { message_id: 10 }` onto `Edit { message_id: 9 }` or `New` MUST fail.
    let edit_10 = seal_chat_payload(
        &key,
        &alice,
        1,
        555,
        2,
        ChatOpContext::Edit { message_id: 10 },
        &PlainChatContent {
            body: "Edit sah pesan 10".into(),
            reply_to: None,
            reply_preview: Some("Bob: cek".into()),
            attachment: None,
        },
    )
    .unwrap();
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit { message_id: 10 },
            &edit_10,
        )
        .is_ok()
    );
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit { message_id: 9 },
            &edit_10,
        )
        .is_err()
    );
    assert!(open_chat_payload_stateless(&key, &alice_pk, 1, ChatOpContext::New, &edit_10).is_err());
    assert!(
        seal_chat_payload(
            &key,
            &alice,
            1,
            555,
            3,
            ChatOpContext::Edit { message_id: 0 },
            &PlainChatContent {
                body: "nol invalid".into(),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            },
        )
        .is_err()
    );
}
