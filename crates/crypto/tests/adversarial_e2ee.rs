use cescord_crypto::CryptoError;
use cescord_crypto::auth::{
    export_encrypted_identity_backup, hash_password, import_encrypted_identity_backup,
    open_identity_vault, seal_identity_vault, sign_auth_proof, verify_auth_proof, verify_password,
};
use cescord_crypto::e2ee_text::{
    ChatOpContext, decrypt_attachment_bytes, encrypt_attachment_bytes,
    open_chat_payload_ratcheted_live, open_chat_payload_stateless, seal_chat_payload,
    seal_chat_payload_with_key,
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
    HybridServerIdentity, HybridUserIdentity, compute_safety_number, generate_signed_prekey,
    user_bundle_fingerprint, verify_signed_prekey,
};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_crypto::transport::{
    DirectionalStreamState, client_begin_handshake, client_finish_handshake,
    server_respond_handshake,
};
use cescord_proto::{
    AttachmentMeta, EncryptedAttachmentRef, MAX_RATCHET_STEPS_PER_EPOCH, PlainChatContent,
    SOFT_ROTATE_RATCHET_THRESHOLD, SoundEffect, UserPublicBundle, VoicePayloadKind,
};

const NOW_MS: u64 = 1_700_000_000_000;

#[test]
fn hybrid_handshake_rejects_partial_signature_tamper_and_server_tofu_change() {
    let srv = HybridServerIdentity::generate().unwrap();
    let fp = srv.fingerprint();

    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, s_keys) = server_respond_handshake(&srv, &c_hello).unwrap();
    let c_keys = client_finish_handshake(c_st, &s_hello, Some(&fp)).unwrap();
    assert_eq!(c_keys.transcript_hash, s_keys.transcript_hash);

    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.mldsa65_sig[15] ^= 0xFF;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("ML-DSA-65"),
        "unexpected error: {err}"
    );

    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (mut s_hello, _) = server_respond_handshake(&srv, &c_hello).unwrap();
    s_hello.ed25519_sig[3] ^= 0x01;
    let err = client_finish_handshake(c_st, &s_hello, Some(&fp))
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("Ed25519"),
        "unexpected error: {err}"
    );

    let rogue = HybridServerIdentity::generate().unwrap();
    let (c_st, c_hello) = client_begin_handshake().unwrap();
    let (s_hello, _) = server_respond_handshake(&rogue, &c_hello).unwrap();
    assert!(matches!(
        client_finish_handshake(c_st, &s_hello, Some(&fp)),
        Err(CryptoError::TofuMismatch { .. })
    ));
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

    let vault = seal_identity_vault(&user, b"super-secret-123").unwrap();
    let restored = open_identity_vault(&vault, b"super-secret-123").unwrap();
    assert_eq!(restored.fingerprint(), user.fingerprint());
    assert!(open_identity_vault(&vault, b"wrong").is_err());

    let phc = hash_password("super-secret-123").unwrap();
    assert!(verify_password("super-secret-123", &phc));
    assert!(!verify_password("wrong", &phc));
}

#[test]
fn encrypted_identity_backup_roundtrip_preserves_prekey_and_rejects_tamper() {
    let user = HybridUserIdentity::generate().unwrap();
    let (spk_sec, spk_pub) = generate_signed_prekey(&user, 42, NOW_MS).unwrap();

    let blob = export_encrypted_identity_backup(&user, &spk_sec, b"migration-pw-99").unwrap();
    let (restored_id, restored_pk) =
        import_encrypted_identity_backup(&blob, b"migration-pw-99").unwrap();
    assert_eq!(restored_id.fingerprint(), user.fingerprint());
    assert_eq!(restored_pk.prekey_id, 42);
    assert_eq!(restored_pk.created_at_ms, NOW_MS);
    assert_eq!(
        restored_pk.sign_bundle(&restored_id).x25519_pk,
        spk_pub.x25519_pk
    );

    // Wrong password must fail
    assert!(import_encrypted_identity_backup(&blob, b"wrong-pw").is_err());

    // Tampered ciphertext byte must fail
    let mut tampered = blob.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(import_encrypted_identity_backup(&tampered, b"migration-pw-99").is_err());

    // Trailing byte must fail
    let mut trailing = blob.to_vec();
    trailing.push(0xAA);
    assert!(import_encrypted_identity_backup(&trailing, b"migration-pw-99").is_err());

    // Wrong magic must fail
    let mut bad_magic = blob.to_vec();
    bad_magic[0] ^= 0xFF;
    assert!(import_encrypted_identity_backup(&bad_magic, b"migration-pw-99").is_err());
}

#[test]
fn bit_flip_overflow_duplicate_and_signed_prekey_fs_envelopes() {
    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let bob_pk = bob.public_keys();
    let (a_spk_sec, a_spk_pub) = generate_signed_prekey(&alice, 1, NOW_MS).unwrap();
    let (b_spk_sec1, b_spk_pub1) = generate_signed_prekey(&bob, 1, NOW_MS).unwrap();

    assert!(verify_signed_prekey(&alice_pk, &a_spk_pub).is_ok());
    assert!(
        verify_signed_prekey(&bob_pk, &a_spk_pub).is_err(),
        "forged owner prekey binding must fail"
    );

    let (_epoch_key, mut prop) = create_epoch_proposal(
        &alice,
        1,
        10,
        0,
        [0u8; 32],
        1,
        &[
            (1, alice_pk.clone(), a_spk_pub.clone()),
            (2, bob_pk.clone(), b_spk_pub1.clone()),
        ],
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

    // Stripping recipient_prekey_id to 0 on live v9 MUST fail
    let mut zero_prekey_prop = prop.clone();
    zero_prekey_prop.envelopes[0].recipient_prekey_id = 0;
    assert!(verify_epoch_proposal_signature(&zero_prekey_prop, &alice_pk).is_err());

    let b_fp = bob.fingerprint();
    let b_pks = [&b_spk_sec1];

    let mut prop_bad_sig = prop.clone();
    prop_bad_sig.ed25519_sig[0] ^= 1;
    assert!(open_epoch_proposal(2, &b_fp, &prop_bad_sig, &alice_pk, &b_pks).is_err());

    let mut prop_bad_pq = prop.clone();
    prop_bad_pq.mldsa65_sig[100] ^= 1;
    assert!(open_epoch_proposal(2, &b_fp, &prop_bad_pq, &alice_pk, &b_pks).is_err());

    let mut prop_bad_roster = prop.clone();
    prop_bad_roster.roster_hash[0] ^= 1;
    assert!(open_epoch_proposal(2, &b_fp, &prop_bad_roster, &alice_pk, &b_pks).is_err());

    let mut prop_bad_chain = prop.clone();
    prop_bad_chain.prev_epoch_hash[0] ^= 1;
    assert!(open_epoch_proposal(2, &b_fp, &prop_bad_chain, &alice_pk, &b_pks).is_err());

    prop.envelopes[1].mlkem768_ct[33] ^= 0x55;
    assert!(open_epoch_proposal(2, &b_fp, &prop, &alice_pk, &b_pks).is_err());

    let (clean_key, clean_prop) = create_epoch_proposal(
        &alice,
        1,
        10,
        0,
        [0u8; 32],
        1,
        &[
            (1, alice_pk.clone(), a_spk_pub.clone()),
            (2, bob_pk.clone(), b_spk_pub1.clone()),
        ],
    )
    .unwrap();
    let bob_key = open_epoch_proposal(2, &b_fp, &clean_prop, &alice_pk, &b_pks).unwrap();
    assert_eq!(bob_key.digest(), clean_key.digest());

    // Prekey FS test: Bob rotates to prekey #2 and drops prekey #1.
    let (b_spk_sec2, b_spk_pub2) = generate_signed_prekey(&bob, 2, NOW_MS + 10_000).unwrap();
    assert!(
        open_epoch_proposal(2, &b_fp, &clean_prop, &alice_pk, &[&b_spk_sec2]).is_err(),
        "Epoch wrapped under purged prekey #1 must stay unreadable after prekey rotation!"
    );

    let chain_hash = group_proposal_hash(&clean_prop);
    let (_ep2, prop2) = create_epoch_proposal(
        &alice,
        1,
        10,
        1,
        chain_hash,
        2,
        &[
            (1, alice_pk.clone(), a_spk_pub),
            (2, bob_pk.clone(), b_spk_pub2),
        ],
    )
    .unwrap();
    assert_eq!(prop2.prev_epoch_hash, chain_hash);
    assert!(open_epoch_proposal(2, &b_fp, &prop2, &alice_pk, &[&b_spk_sec2]).is_ok());

    let (mut att_ct, fkey, fnonce) = encrypt_attachment_bytes(b"secret image", 10, 1).unwrap();
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 99, 1).is_err());
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 2).is_err());
    att_ct[0] ^= 0x01;
    assert!(decrypt_attachment_bytes(&att_ct, &fkey, &fnonce, 10, 1).is_err());

    let plain = PlainChatContent {
        body: "top secret E2EE message".into(),
        reply_to: Some(1),
        reply_preview: Some("Alice: previous".into()),
        attachment: Some(EncryptedAttachmentRef {
            meta: AttachmentMeta {
                hash: [9u8; 32],
                filename: "a.bin".into(),
                mime: "application/octet-stream".into(),
                size_bytes: 12,
            },
            channel_id: 10,
            sender_id: 1,
            file_key: fkey,
            file_nonce: fnonce,
        }),
    };
    let payload =
        seal_chat_payload(&clean_key, &alice, 1, 0, NOW_MS, ChatOpContext::New, &plain).unwrap();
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

    let forged_by_bob =
        seal_chat_payload(&bob_key, &bob, 1, 0, NOW_MS, ChatOpContext::New, &plain).unwrap();
    assert!(
        open_chat_payload_stateless(&clean_key, &alice_pk, 1, ChatOpContext::New, &forged_by_bob)
            .is_err(),
        "group member Bob MUST NOT be able to impersonate Alice"
    );

    let clean_voice = clean_key.derive_voice_epoch_key();
    let bob_voice = bob_key.derive_voice_epoch_key();
    let vpkt = seal_voice_e2ee(
        &clean_voice,
        &alice,
        1,
        2002,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::QuantumZap),
    )
    .unwrap();
    for i in 0..vpkt.ciphertext.len() {
        let mut flipped = vpkt.clone();
        flipped.ciphertext[i] ^= 0x02;
        let mut guard = ReplayWindow::default();
        assert!(open_voice_e2ee(&bob_voice, &alice_pk.ed25519_vk, &flipped, &mut guard).is_err());
    }
    let forged_voice = seal_voice_e2ee(
        &bob_voice,
        &bob,
        1,
        9999,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::QuantumZap),
    )
    .unwrap();
    let mut guard = ReplayWindow::default();
    assert!(
        open_voice_e2ee(
            &clean_voice,
            &alice_pk.ed25519_vk,
            &forged_voice,
            &mut guard
        )
        .is_err()
    );
    drop(a_spk_sec);
}

#[test]
fn bounded_symmetric_ratchet_destroys_raw_epoch_key_and_enforces_4096_cap() {
    let alice = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let key = ChannelEpochKey::from_raw(5, 1, [0x42u8; 32]);
    let mut alice_ring = ChannelKeyring::default();
    let mut bob_ring = ChannelKeyring::default();
    let mut cold_ring = ChannelKeyring::default();

    // Alice has live send authority; Bob only receives; cold_ring mimics restart (my_live_uid = None).
    alice_ring.install_epoch(key.clone(), &[1, 2], Some(1));
    bob_ring.install_epoch(key.clone(), &[1, 2], Some(2));
    cold_ring.install_epoch(key, &[1, 2], None);
    assert!(alice_ring.has_live_sender_chain(5, 1));
    assert!(!cold_ring.has_live_sender_chain(5, 1));
    assert!(
        cold_ring.next_text_message_key(5, 1).is_err(),
        "cold-hydrated epoch without live sender chain must force rotation before sending"
    );

    let mut sent = Vec::new();
    for idx in 0..3u64 {
        let (seq, mkey) = alice_ring.next_text_message_key(5, 1).unwrap();
        assert_eq!(seq, idx);
        let env = seal_chat_payload_with_key(
            5,
            1,
            &mkey,
            &alice,
            1,
            seq,
            NOW_MS + idx,
            ChatOpContext::New,
            &PlainChatContent {
                body: format!("ratchet-{idx}"),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            },
        )
        .unwrap();
        sent.push(env);
    }

    // Receive out-of-order: #2 first, #0 second, #1 third
    {
        let chain = bob_ring.live_text_chain_mut(5, 1, 1).unwrap();
        assert_eq!(
            open_chat_payload_ratcheted_live(
                5,
                1,
                &alice_pk,
                1,
                ChatOpContext::New,
                &sent[2],
                chain
            )
            .unwrap()
            .body,
            "ratchet-2"
        );
        // Tampered packet targeting future seq=99 must NOT mutate chain
        let mut forged = sent[0].clone();
        forged.sender_seq = 99;
        forged.ciphertext[0] ^= 0x55;
        assert!(
            open_chat_payload_ratcheted_live(
                5,
                1,
                &alice_pk,
                1,
                ChatOpContext::New,
                &forged,
                chain
            )
            .is_err()
        );
        // Replaying #2 must fail (key wiped right after AEAD open)
        assert!(matches!(
            open_chat_payload_ratcheted_live(
                5,
                1,
                &alice_pk,
                1,
                ChatOpContext::New,
                &sent[2],
                chain
            ),
            Err(CryptoError::Replay(_))
        ));
        // Delayed #0 still unwraps cleanly using skipped key, then #0 key is deleted permanently!
        assert_eq!(
            open_chat_payload_ratcheted_live(
                5,
                1,
                &alice_pk,
                1,
                ChatOpContext::New,
                &sent[0],
                chain
            )
            .unwrap()
            .body,
            "ratchet-0"
        );
        assert!(matches!(
            open_chat_payload_ratcheted_live(
                5,
                1,
                &alice_pk,
                1,
                ChatOpContext::New,
                &sent[0],
                chain
            ),
            Err(CryptoError::Replay(_))
        ));
        // Remaining chain state cannot derive consumed seq=0 even if previewed directly.
        assert!(matches!(chain.preview_key(0), Err(CryptoError::Replay(_))));
    }

    // Advance alice_ring up to MAX_RATCHET_STEPS_PER_EPOCH (4096) and verify soft/hard bounds
    for idx in 3..MAX_RATCHET_STEPS_PER_EPOCH {
        if idx >= SOFT_ROTATE_RATCHET_THRESHOLD {
            assert!(alice_ring.needs_proactive_text_rotation(5, 1));
        }
        alice_ring.next_text_message_key(5, 1).unwrap();
    }
    assert!(alice_ring.is_text_ratchet_exhausted(5, 1));
    assert!(matches!(
        alice_ring.next_text_message_key(5, 1),
        Err(CryptoError::RatchetExhausted(_))
    ));
}

#[test]
fn udp_direction_blocks_reflection_and_replay_map_caps_voice_instances() {
    let mut rmap = ReplayMap::default();
    for inst in 1..=6u64 {
        assert!(check_replay_map(&rmap, 5, 1, 1, inst, inst));
        commit_replay_map(&mut rmap, 5, 1, 1, inst, inst);
    }
    assert_eq!(rmap.len(), 4);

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

    assert!(client_rx.open_packet(77, &c2s_pkt0).is_err());
    assert!(server_rx.open_packet(77, &s2c_pkt0).is_err());

    assert_eq!(server_rx.open_packet(77, &c2s_pkt0).unwrap(), b"c2s-0");
    assert!(server_rx.open_packet(77, &c2s_pkt0).is_err());
    assert_eq!(client_rx.open_packet(77, &s2c_pkt0).unwrap(), b"s2c-0");

    let mut rw = ReplayWindow::default();
    assert!(rw.check_candidate(150));
    rw.commit(150);
    assert!(rw.check_candidate(50));
    rw.commit(50);
    assert!(!rw.check_candidate(50));
    assert!(!rw.check_candidate(20));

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
    let voice_key = key.derive_voice_epoch_key();
    let mut ring = ChannelKeyring::default();
    ring.install_epoch(key.clone(), &[1], Some(1));

    let msg0 = seal_chat_payload(
        &key,
        &alice,
        1,
        0,
        NOW_MS,
        ChatOpContext::New,
        &PlainChatContent {
            body: "msg0".into(),
            reply_to: None,
            reply_preview: None,
            attachment: None,
        },
    )
    .unwrap();
    {
        let ch = ring.live_text_chain_mut(5, 1, 1).unwrap();
        assert!(
            open_chat_payload_ratcheted_live(5, 1, &alice_pk, 1, ChatOpContext::New, &msg0, ch)
                .is_ok()
        );
        assert!(
            open_chat_payload_ratcheted_live(5, 1, &alice_pk, 1, ChatOpContext::New, &msg0, ch)
                .is_err()
        );
    }

    let mut voice_guard = ReplayWindow::default();
    let mut forged = seal_voice_e2ee(
        &voice_key,
        &alice,
        1,
        20,
        9999,
        &VoicePayloadKind::Soundboard(SoundEffect::Quack),
    )
    .unwrap();
    forged.ciphertext[0] ^= 0xAA;
    assert!(open_voice_e2ee(&voice_key, &alice_pk.ed25519_vk, &forged, &mut voice_guard).is_err());

    let legit0 = seal_voice_e2ee(
        &voice_key,
        &alice,
        1,
        20,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Boing),
    )
    .unwrap();
    assert!(open_voice_e2ee(&voice_key, &alice_pk.ed25519_vk, &legit0, &mut voice_guard).is_ok());
    assert!(open_voice_e2ee(&voice_key, &alice_pk.ed25519_vk, &legit0, &mut voice_guard).is_err());
}

#[test]
fn kicked_member_loses_all_future_text_and_voice_access() {
    let alice = HybridUserIdentity::generate().unwrap();
    let bob = HybridUserIdentity::generate().unwrap();
    let eve = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let bob_pk = bob.public_keys();
    let eve_pk = eve.public_keys();
    let (_, a_spk) = generate_signed_prekey(&alice, 1, NOW_MS).unwrap();
    let (b_sec, b_spk) = generate_signed_prekey(&bob, 1, NOW_MS).unwrap();
    let (e_sec, e_spk) = generate_signed_prekey(&eve, 1, NOW_MS).unwrap();

    let (k1_alice, p1) = create_epoch_proposal(
        &alice,
        1,
        2,
        0,
        [0u8; 32],
        1,
        &[
            (1, alice_pk.clone(), a_spk.clone()),
            (2, bob_pk.clone(), b_spk.clone()),
            (3, eve_pk, e_spk),
        ],
    )
    .unwrap();
    let k1_eve = open_epoch_proposal(3, &eve.fingerprint(), &p1, &alice_pk, &[&e_sec]).unwrap();
    let k1_eve_voice = k1_eve.derive_voice_epoch_key();

    let msg_ep1 = seal_chat_payload(
        &k1_alice,
        &alice,
        1,
        0,
        NOW_MS,
        ChatOpContext::New,
        &PlainChatContent {
            body: "before eve kicked".into(),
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
        "before eve kicked"
    );

    let (k2_alice, p2) = create_epoch_proposal(
        &alice,
        1,
        2,
        1,
        group_proposal_hash(&p1),
        2,
        &[(1, alice_pk.clone(), a_spk), (2, bob_pk, b_spk)],
    )
    .unwrap();
    let k2_bob = open_epoch_proposal(2, &bob.fingerprint(), &p2, &alice_pk, &[&b_sec]).unwrap();
    let k2_alice_voice = k2_alice.derive_voice_epoch_key();
    let k2_bob_voice = k2_bob.derive_voice_epoch_key();
    assert!(open_epoch_proposal(3, &eve.fingerprint(), &p2, &alice_pk, &[&e_sec]).is_err());

    let mut ring = ChannelKeyring::default();
    ring.install_epoch(k2_alice.clone(), &[1, 2], Some(1));
    ring.raise_min_live_epoch(2, 2);
    assert!(!ring.is_epoch_allowed_live(2, 1));
    assert!(ring.is_epoch_allowed_live(2, 2));

    let msg_ep2 = seal_chat_payload(
        &k2_alice,
        &alice,
        1,
        0,
        NOW_MS + 5,
        ChatOpContext::New,
        &PlainChatContent {
            body: "secret after kicking eve".into(),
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
        "secret after kicking eve"
    );
    assert!(
        open_chat_payload_stateless(&k1_eve, &alice_pk, 1, ChatOpContext::New, &msg_ep2).is_err()
    );

    let voice_ep2 = seal_voice_e2ee(
        &k2_alice_voice,
        &alice,
        1,
        101,
        0,
        &VoicePayloadKind::Soundboard(SoundEffect::Quack),
    )
    .unwrap();
    let mut wg = ReplayWindow::default();
    assert!(open_voice_e2ee(&k1_eve_voice, &alice_pk.ed25519_vk, &voice_ep2, &mut wg).is_err());
    assert!(open_voice_e2ee(&k2_bob_voice, &alice_pk.ed25519_vk, &voice_ep2, &mut wg).is_ok());
}

#[test]
fn peer_tofu_directory_blocks_key_substitution_and_prekey_rollback() {
    let bob1 = HybridUserIdentity::generate().unwrap();
    let bob2 = HybridUserIdentity::generate().unwrap();
    let (_, spk1) = generate_signed_prekey(&bob1, 1, NOW_MS).unwrap();
    let (_, spk2) = generate_signed_prekey(&bob1, 2, NOW_MS + 1000).unwrap();

    let mut dir = PeerTrustDirectory::default();
    let d1 = dir
        .ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 1,
            keys: bob1.public_keys(),
            signed_prekey: Some(spk2),
        })
        .unwrap();
    assert_eq!(d1, TofuDecision::FirstUsePin);
    assert_eq!(dir.get_verified_prekey(2).unwrap().prekey_id, 2);

    // Server replay of older prekey #1 MUST NOT overwrite #2
    assert_eq!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 1,
            keys: bob1.public_keys(),
            signed_prekey: Some(spk1),
        })
        .unwrap(),
        TofuDecision::VerifiedMatch
    );
    assert_eq!(
        dir.get_verified_prekey(2).unwrap().prekey_id,
        2,
        "stale prekey downgrade must be ignored"
    );

    let d2 = dir
        .ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 2,
            keys: bob2.public_keys(),
            signed_prekey: None,
        })
        .unwrap();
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
    use cescord_proto::codec::{decode_client_hello, decode_server_hello};
    use cescord_proto::{EncryptedChatPayload, GroupEpochProposal, VoiceE2eePacket};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};

    let srv_id = HybridServerIdentity::generate().unwrap();
    let user_id = HybridUserIdentity::generate().unwrap();
    let pub_keys = user_id.public_keys();
    let (spk_sec, spk_pub) = generate_signed_prekey(&user_id, 1, NOW_MS).unwrap();
    let (epoch_key, _) = create_epoch_proposal(
        &user_id,
        1,
        2,
        0,
        [0u8; 32],
        1,
        &[(1, pub_keys.clone(), spk_pub)],
    )
    .unwrap();
    let voice_key = epoch_key.derive_voice_epoch_key();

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
            let _ = open_epoch_proposal(1, &user_id.fingerprint(), &prop, &pub_keys, &[&spk_sec]);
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
                ChatOpContext::Edit {
                    message_id: 1,
                    edit_revision: 1,
                },
                &chat_env,
            );
        }
        if let Ok(voice_pkt) = postcard::from_bytes::<VoiceE2eePacket>(&data) {
            let mut rw = ReplayWindow::default();
            let _ = open_voice_e2ee(&voice_key, &pub_keys.ed25519_vk, &voice_pkt, &mut rw);
        }
        if let Ok(vault) = postcard::from_bytes::<EncryptedIdentityVault>(&data) {
            let _ = open_vault_with_raw_key(&vault, &[0x22u8; 32]);
        }
        let _ = import_encrypted_identity_backup(&data, b"pw");
        let _ = decrypt_attachment_bytes(&data, &[0x11u8; 32], &[0x02u8; 12], 2, 1);
    }
}

#[test]
fn chat_context_blocks_new_to_edit_and_cross_message_id_and_edit_revision_substitution() {
    let alice = HybridUserIdentity::generate().unwrap();
    let alice_pk = alice.public_keys();
    let key = ChannelEpochKey::from_raw(7, 1, [0x77u8; 32]);

    // 1. Replaying a valid `New` message (#11) onto `Edit { message_id: 10, .. }` MUST fail.
    let msg_11 = seal_chat_payload(
        &key,
        &alice,
        1,
        1,
        NOW_MS,
        ChatOpContext::New,
        &PlainChatContent {
            body: "Agreed!".into(),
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
            ChatOpContext::Edit {
                message_id: 10,
                edit_revision: 1,
            },
            &msg_11,
        )
        .is_err(),
        "server MUST NOT replay a valid New payload as Edit for another message_id"
    );

    // 2. Replaying a valid `Edit { message_id: 10, edit_revision: 1 }` onto wrong message_id, wrong revision, or `New` MUST fail.
    let edit_10 = seal_chat_payload(
        &key,
        &alice,
        1,
        2,
        NOW_MS + 1000,
        ChatOpContext::Edit {
            message_id: 10,
            edit_revision: 1,
        },
        &PlainChatContent {
            body: "Legitimate edit for message 10".into(),
            reply_to: None,
            reply_preview: Some("Bob: check".into()),
            attachment: None,
        },
    )
    .unwrap();
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit {
                message_id: 10,
                edit_revision: 1,
            },
            &edit_10,
        )
        .is_ok()
    );
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit {
                message_id: 10,
                edit_revision: 2,
            },
            &edit_10,
        )
        .is_err(),
        "edit_revision is authenticated in AAD + sig"
    );
    assert!(
        open_chat_payload_stateless(
            &key,
            &alice_pk,
            1,
            ChatOpContext::Edit {
                message_id: 9,
                edit_revision: 1,
            },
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
            3,
            NOW_MS,
            ChatOpContext::Edit {
                message_id: 0,
                edit_revision: 1,
            },
            &PlainChatContent {
                body: "zero invalid".into(),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            },
        )
        .is_err()
    );
    assert!(
        seal_chat_payload(
            &key,
            &alice,
            1,
            3,
            0,
            ChatOpContext::New,
            &PlainChatContent {
                body: "zero ts invalid".into(),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            },
        )
        .is_err()
    );
}

#[test]
fn v9_1_pruned_install_lru_eviction_zero_argon_check_and_tofu_prekey_preserve() {
    use cescord_crypto::auth::{open_vault_with_raw_key, seal_vault_with_raw_key};
    use cescord_crypto::identity::generate_signed_prekey;

    let alice = HybridUserIdentity::generate().unwrap();
    let cloned = alice.clone();
    assert_eq!(alice.fingerprint(), cloned.fingerprint());
    assert!(generate_signed_prekey(&alice, 1, 0).is_err());

    // open_vault_with_raw_key rejects tampered non-zero Argon2 parameters.
    let raw_key = [0x33u8; 32];
    let mut raw_vault = seal_vault_with_raw_key(&alice, &raw_key).unwrap();
    assert!(open_vault_with_raw_key(&raw_vault, &raw_key).is_ok());
    raw_vault.m_cost_kib = 1024;
    assert!(open_vault_with_raw_key(&raw_vault, &raw_key).is_err());

    // ChannelKeyring drops sender chains on active-1 and returns None for pruned epochs.
    let mut ring = ChannelKeyring::default();
    assert!(
        ring.install_epoch(ChannelEpochKey::from_raw(7, 3, [0x03; 32]), &[1], Some(1))
            .is_some()
    );
    assert!(
        ring.install_epoch(ChannelEpochKey::from_raw(7, 4, [0x04; 32]), &[1], Some(1))
            .is_some()
    );
    assert!(
        !ring.has_live_sender_chain(7, 3),
        "active-1 epoch must never retain live sender chain"
    );
    assert!(ring.has_live_sender_chain(7, 4));
    assert!(
        ring.install_epoch(ChannelEpochKey::from_raw(7, 2, [0x02; 32]), &[1], Some(1))
            .is_none(),
        "installing already-pruned epoch < active-1 must return None"
    );

    // LRU eviction preserves brand-new seq=0 session when 4 older high-seq sessions exist.
    let mut rmap = ReplayMap::default();
    commit_replay_map(&mut rmap, 1, 1, 10, 100, 500);
    commit_replay_map(&mut rmap, 1, 1, 10, 101, 600);
    commit_replay_map(&mut rmap, 1, 1, 10, 102, 700);
    commit_replay_map(&mut rmap, 1, 1, 10, 103, 800);
    // Touch 100 so 101 becomes least-recently-active.
    commit_replay_map(&mut rmap, 1, 1, 10, 100, 501);
    // Brand-new session 200 at seq=0 evicts 101, and fresh 201 keeps 200 intact!
    commit_replay_map(&mut rmap, 1, 1, 10, 200, 0);
    assert!(!rmap.contains_key(&(1, 1, 10, 101)));
    assert!(rmap.contains_key(&(1, 1, 10, 200)));
    assert!(!check_replay_map(&rmap, 1, 1, 10, 200, 0));

    // PeerTrustDirectory preserves verified prekey when server sends matching bundle with None.
    let bob = HybridUserIdentity::generate().unwrap();
    let (_, bob_spk) = generate_signed_prekey(&bob, 3, NOW_MS).unwrap();
    let mut dir = PeerTrustDirectory::default();
    assert_eq!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 1,
            keys: bob.public_keys(),
            signed_prekey: Some(bob_spk.clone()),
        })
        .unwrap(),
        TofuDecision::FirstUsePin
    );
    assert_eq!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 2,
            keys: bob.public_keys(),
            signed_prekey: None,
        })
        .unwrap(),
        TofuDecision::VerifiedMatch
    );
    assert_eq!(dir.get_verified_prekey(2).unwrap().prekey_id, 3);

    // Exact re-broadcast of the same prekey_id is idempotent.
    assert_eq!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 2,
            keys: bob.public_keys(),
            signed_prekey: Some(bob_spk.clone()),
        })
        .unwrap(),
        TofuDecision::VerifiedMatch
    );

    // Conflicting prekey keys under the same prekey_id must be rejected without overwriting.
    let (_, bob_spk_equiv) = generate_signed_prekey(&bob, 3, NOW_MS + 500).unwrap();
    assert!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 2,
            key_version: 3,
            keys: bob.public_keys(),
            signed_prekey: Some(bob_spk_equiv),
        })
        .is_err()
    );
    assert_eq!(dir.get_verified_prekey(2).unwrap(), &bob_spk);

    // Invalid Curve25519 / ML-KEM-768 keys must be rejected without pinning.
    let mallory = HybridUserIdentity::generate().unwrap();
    let mut bad_keys = mallory.public_keys();
    bad_keys.x25519_pk = [0u8; 32];
    assert!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 99,
            key_version: 1,
            keys: bad_keys,
            signed_prekey: None,
        })
        .is_err()
    );
    assert!(dir.get_verified_fp(99).is_none());
    assert!(dir.get_verified_keys(99).is_err());

    let mut bad_kem = mallory.public_keys();
    bad_kem.mlkem768_ek = vec![0xFF; bad_kem.mlkem768_ek.len()];
    assert!(
        dir.ingest_bundle(UserPublicBundle {
            user_id: 100,
            key_version: 1,
            keys: bad_kem,
            signed_prekey: None,
        })
        .is_err()
    );
    assert!(dir.get_verified_fp(100).is_none());
}
