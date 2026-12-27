use cescord_proto::codec::{
    decode_client_frame, decode_client_hello, decode_length_prefixed_preauth, decode_server_frame,
    decode_server_hello, decode_voice_payload, decode_voice_wire, encode_bounded,
};
use cescord_proto::{
    ActionErrorScope, AuthProof, ClientHello, ControlClientFrame, ControlServerFrame,
    EncryptedChatPayload, GroupEpochProposal, MAX_AUTH_FRAME_LEN, MAX_PREAUTH_FRAME_LEN,
    MAX_RATCHET_STEPS_PER_EPOCH, MAX_SERVER_FRAME_LEN, MAX_UDP_PACKET_LEN, PROTOCOL_VERSION,
    PlainChatContent, PresenceStatus, ProtoError, PublicIdentityKeys, Role, SecretString,
    SecretToken, ServerHello, ServerSnapshot, SignedPrekeyBundle, UdpVoiceWire, UserProfile,
    VoiceE2eePacket, VoicePayloadKind, WrappedMemberKey,
};

#[test]
fn golden_wire_roundtrip_v9_frames_vectors_and_bounds() {
    assert_eq!(PROTOCOL_VERSION, 9);

    // 1. Real binary golden byte-vector check for ClientHello (version=9, compact keys)
    let min_hello = ClientHello {
        version: 9,
        client_random: [1u8; 32],
        x25519_pk: [2u8; 32],
        mlkem768_ek: vec![3u8; 4],
    };
    let enc_min = encode_bounded(&min_hello, MAX_PREAUTH_FRAME_LEN).unwrap();
    let mut expected_bytes = vec![9u8]; // postcard varint u16=9
    expected_bytes.extend_from_slice(&[1u8; 32]);
    expected_bytes.extend_from_slice(&[2u8; 32]);
    expected_bytes.push(4u8); // vec len varint
    expected_bytes.extend_from_slice(&[3u8; 4]);
    assert_eq!(
        enc_min, expected_bytes,
        "ClientHello binary layout drifted!"
    );

    let hello = ClientHello {
        version: 9,
        client_random: [1u8; 32],
        x25519_pk: [2u8; 32],
        mlkem768_ek: vec![3u8; 1184],
    };
    let enc_hello = encode_bounded(&hello, MAX_PREAUTH_FRAME_LEN).unwrap();
    let dec_hello = decode_client_hello(&enc_hello).unwrap();
    assert_eq!(dec_hello.version, 9);
    assert_eq!(dec_hello.mlkem768_ek.len(), 1184);

    // Trailing garbage rejection
    let mut with_tail = enc_hello.clone();
    with_tail.push(0x00);
    assert!(matches!(
        decode_client_hello(&with_tail),
        Err(ProtoError::TrailingBytes { .. })
    ));

    // Length-prefixed preauth header must reject forged lengths without OOM
    let mut framed = (enc_hello.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&enc_hello);
    assert_eq!(
        decode_length_prefixed_preauth::<ClientHello>(&framed)
            .unwrap()
            .client_random,
        [1u8; 32]
    );

    // Huge postcard Vec length varint inside payload is rejected before allocation runs wild
    let mut malicious_vec_len = vec![9]; // postcard u16 varint for version = 9
    malicious_vec_len.extend_from_slice(&[1u8; 64]); // client_random + x25519_pk
    malicious_vec_len.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x07]); // varint u32::MAX
    assert!(decode_client_hello(&malicious_vec_len).is_err());

    // 2. GroupEpochProposal: roundtrip + prekey_id enforcement + duplicate rejection + u64::MAX overflow rejection
    let prop = GroupEpochProposal {
        channel_id: 2,
        expected_prev_epoch: 1,
        prev_epoch_hash: [0xAB; 32],
        new_epoch: 2,
        proposer_id: 1,
        proposer_fp: [0xCD; 32],
        roster_hash: [0xEF; 32],
        envelopes: vec![WrappedMemberKey {
            recipient_id: 2,
            recipient_fp: [0x11; 32],
            recipient_prekey_id: 7,
            sender_x25519_epk: [0x22; 32],
            mlkem768_ct: vec![0x33; 1088],
            wrapped_epoch_secret: vec![0x44; 48],
        }],
        ed25519_sig: vec![0x55; 64],
        mldsa65_sig: vec![0x66; 3309],
    };
    let cf = ControlClientFrame::ProposeGroupEpoch(prop.clone());
    let enc_cf = encode_bounded(&cf, MAX_AUTH_FRAME_LEN).unwrap();
    let dec_cf = decode_client_frame(&enc_cf).unwrap();
    assert!(matches!(
        dec_cf,
        ControlClientFrame::ProposeGroupEpoch(p) if p.prev_epoch_hash == [0xAB; 32]
    ));

    let mut zero_pk_prop = prop.clone();
    zero_pk_prop.envelopes[0].recipient_prekey_id = 0;
    assert!(matches!(
        decode_client_frame(
            &encode_bounded(
                &ControlClientFrame::ProposeGroupEpoch(zero_pk_prop),
                MAX_AUTH_FRAME_LEN
            )
            .unwrap()
        ),
        Err(ProtoError::InvalidEpochProposal(_))
    ));

    let mut dup_prop = prop.clone();
    dup_prop.envelopes.push(prop.envelopes[0].clone());
    let enc_dup = encode_bounded(
        &ControlClientFrame::ProposeGroupEpoch(dup_prop),
        MAX_AUTH_FRAME_LEN,
    )
    .unwrap();
    assert!(decode_client_frame(&enc_dup).is_err());

    let mut overflow_prop = prop;
    overflow_prop.expected_prev_epoch = u64::MAX;
    overflow_prop.new_epoch = u64::MAX;
    let enc_ov = encode_bounded(
        &ControlClientFrame::ProposeGroupEpoch(overflow_prop),
        MAX_AUTH_FRAME_LEN,
    )
    .unwrap();
    assert!(decode_client_frame(&enc_ov).is_err());

    // 3. Reject oversized password / blob_hashes / excessive ratchet seq / invalid edit_revision on ControlClientFrame
    let bad_pw = ControlClientFrame::Login {
        username: "cescr".into(),
        password: "A".repeat(200).into(),
        auth_proof: AuthProof {
            ed25519_sig: vec![1; 64],
            mldsa65_sig: vec![2; 64],
        },
    };
    let enc_bad_pw = encode_bounded(&bad_pw, MAX_AUTH_FRAME_LEN).unwrap();
    assert!(decode_client_frame(&enc_bad_pw).is_err());

    let bad_send = ControlClientFrame::SendMessage {
        channel_id: 2,
        envelope: EncryptedChatPayload {
            epoch: 1,
            sender_seq: 0,
            edit_revision: 0,
            signed_at_unix_ms: 1_700_000_000_000,
            ciphertext: vec![9u8; 32],
            ed25519_sig: vec![1u8; 64],
            mldsa65_sig: vec![2u8; 64],
        },
        blob_hashes: vec![[1u8; 32]; 10],
    };
    let enc_bad = encode_bounded(&bad_send, MAX_AUTH_FRAME_LEN).unwrap();
    assert!(decode_client_frame(&enc_bad).is_err());

    let bad_seq_send = ControlClientFrame::SendMessage {
        channel_id: 2,
        envelope: EncryptedChatPayload {
            epoch: 1,
            sender_seq: MAX_RATCHET_STEPS_PER_EPOCH,
            edit_revision: 0,
            signed_at_unix_ms: 1_700_000_000_000,
            ciphertext: vec![9u8; 32],
            ed25519_sig: vec![1u8; 64],
            mldsa65_sig: vec![2u8; 64],
        },
        blob_hashes: vec![],
    };
    assert!(
        decode_client_frame(&encode_bounded(&bad_seq_send, MAX_AUTH_FRAME_LEN).unwrap()).is_err(),
        "sender_seq >= MAX_RATCHET_STEPS_PER_EPOCH must be rejected at codec boundary"
    );

    let bad_rev_edit = ControlClientFrame::EditMessage {
        channel_id: 2,
        message_id: 5,
        envelope: EncryptedChatPayload {
            epoch: 1,
            sender_seq: 1,
            edit_revision: 0,
            signed_at_unix_ms: 1_700_000_000_000,
            ciphertext: vec![9u8; 32],
            ed25519_sig: vec![1u8; 64],
            mldsa65_sig: vec![2u8; 64],
        },
    };
    assert!(matches!(
        decode_client_frame(&encode_bounded(&bad_rev_edit, MAX_AUTH_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidChatPayload(_))
    ));

    // Raw whitespace padding before .trim() must also be rejected cleanly
    let bad_space_login = ControlClientFrame::Login {
        username: format!("{}ab", " ".repeat(64)),
        password: "valid_password".into(),
        auth_proof: AuthProof {
            ed25519_sig: vec![1; 64],
            mldsa65_sig: vec![2; 64],
        },
    };
    let dbg_login = format!("{bad_space_login:?}");
    assert!(dbg_login.contains("[REDACTED]"));
    assert!(!dbg_login.contains("valid_password"));
    assert!(
        decode_client_frame(&encode_bounded(&bad_space_login, MAX_AUTH_FRAME_LEN).unwrap())
            .is_err()
    );

    // 4. Roundtrip ServerHello, AuthOk slim snapshot with SecretToken, SignedPrekeyBundle, ScopedActionError, & UdpVoiceWire
    let spk = SignedPrekeyBundle {
        prekey_id: 1,
        created_at_ms: 1_700_000_000_000,
        x25519_pk: [9u8; 32],
        mlkem768_ek: vec![8u8; 1184],
        ed25519_sig: vec![7u8; 64],
        mldsa65_sig: vec![6u8; 3309],
    };
    assert!(
        decode_client_frame(
            &encode_bounded(
                &ControlClientFrame::PublishSignedPrekey(spk),
                MAX_AUTH_FRAME_LEN
            )
            .unwrap()
        )
        .is_ok()
    );

    let sh = ServerHello {
        version: 9,
        server_random: [1; 32],
        x25519_pk: [2; 32],
        mlkem768_ct: vec![3; 1088],
        ed25519_vk: [4; 32],
        mldsa65_vk: vec![5; 1952],
        ed25519_sig: vec![6; 64],
        mldsa65_sig: vec![7; 3309],
    };
    let enc_sh = encode_bounded(&sh, MAX_PREAUTH_FRAME_LEN).unwrap();
    assert_eq!(decode_server_hello(&enc_sh).unwrap().version, 9);

    let mut bad_sh = sh;
    bad_sh.ed25519_sig = vec![6; 65];
    assert!(matches!(
        decode_server_hello(&encode_bounded(&bad_sh, MAX_PREAUTH_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidCryptoField(_))
    ));

    let tok = SecretToken::new([7u8; 32]);
    assert!(format!("{tok:?}").contains("REDACTED_TOKEN"));
    let sf = ControlServerFrame::AuthOk {
        user: UserProfile {
            id: 1,
            username: "cescr".into(),
            display_name: "Cescr".into(),
            role: Role::Owner,
            duck_color: [245, 195, 65],
            status_line: "ok".into(),
            presence: PresenceStatus::Online,
            online: true,
            voice_channel: None,
            muted: false,
            deafened: false,
        },
        token: tok,
        snapshot: ServerSnapshot {
            server_name: "Lab".into(),
            guilds: vec![],
            channels: vec![],
            users: vec![],
            peer_bundles: vec![],
            active_channel_epochs: vec![(2, 1)],
            banned_users: vec![],
        },
        udp_session_id: 42,
        udp_port: 5555,
    };
    let enc_sf = encode_bounded(&sf, MAX_SERVER_FRAME_LEN).unwrap();
    assert!(matches!(
        decode_server_frame(&enc_sf).unwrap(),
        ControlServerFrame::AuthOk { udp_port: 5555, .. }
    ));

    let scoped_err = ControlServerFrame::ScopedActionError {
        scope: ActionErrorScope::EpochProposal(3),
        message: "Rejected.".into(),
    };
    assert!(matches!(
        decode_server_frame(&encode_bounded(&scoped_err, MAX_SERVER_FRAME_LEN).unwrap()).unwrap(),
        ControlServerFrame::ScopedActionError {
            scope: ActionErrorScope::EpochProposal(3),
            ..
        }
    ));

    let ka = UdpVoiceWire::KeepAlive { channel_id: 5 };
    let enc_ka = encode_bounded(&ka, MAX_UDP_PACKET_LEN).unwrap();
    assert_eq!(enc_ka, vec![0u8, 5u8], "KeepAlive binary golden drifted!");

    let eos_enc = encode_bounded(&VoicePayloadKind::EndOfSpeech, MAX_UDP_PACKET_LEN).unwrap();
    assert!(matches!(
        decode_voice_payload(&eos_enc).unwrap(),
        VoicePayloadKind::EndOfSpeech
    ));

    let vw = UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
        channel_id: 5,
        sender_id: 1,
        epoch: 1,
        sender_instance_id: 77,
        seq: 9,
        ciphertext: vec![0xAA; 48],
        ed25519_sig: vec![0x11; 64],
    });
    let enc_vw = encode_bounded(&vw, MAX_UDP_PACKET_LEN).unwrap();
    assert!(matches!(
        decode_voice_wire(&enc_vw).unwrap(),
        UdpVoiceWire::E2eeFrame(p) if p.seq == 9 && p.sender_instance_id == 77
    ));

    // 5. VoicePayloadKind sample_rate bounds enforcement (prevents remote OOM)
    let good_adpcm = VoicePayloadKind::AdpcmFrame {
        sample_rate: 24_000,
        pred_sample: 12,
        step_index: 10,
        data: vec![0x12; 240],
    };
    let enc_good_voice = encode_bounded(&good_adpcm, MAX_UDP_PACKET_LEN).unwrap();
    assert!(decode_voice_payload(&enc_good_voice).is_ok());

    let malicious_rate = VoicePayloadKind::AdpcmFrame {
        sample_rate: 1,
        pred_sample: 0,
        step_index: 0,
        data: vec![0x12; 240],
    };
    let enc_bad_rate = encode_bounded(&malicious_rate, MAX_UDP_PACKET_LEN).unwrap();
    assert!(matches!(
        decode_voice_payload(&enc_bad_rate),
        Err(ProtoError::InvalidVoiceFrame(_))
    ));

    let pk = PublicIdentityKeys {
        ed25519_vk: [0; 32],
        mldsa65_vk: vec![1; 1952],
        x25519_pk: [0; 32],
        mlkem768_ek: vec![1; 1184],
    };
    assert_eq!(
        encode_bounded(&pk, MAX_AUTH_FRAME_LEN).unwrap().len(),
        32 + 2 + 1952 + 32 + 2 + 1184
    );
    assert!(decode_server_hello(&[1, 2, 3]).is_err());

    let zero_edit = ControlClientFrame::EditMessage {
        channel_id: 2,
        message_id: 0,
        envelope: EncryptedChatPayload {
            epoch: 1,
            sender_seq: 0,
            edit_revision: 1,
            signed_at_unix_ms: 1_700_000_000_000,
            ciphertext: vec![9u8; 32],
            ed25519_sig: vec![1u8; 64],
            mldsa65_sig: vec![2u8; 64],
        },
    };
    assert!(matches!(
        decode_client_frame(&encode_bounded(&zero_edit, MAX_AUTH_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidChatPayload(_))
    ));

    let dl_fail = ControlServerFrame::AttachmentDownloadFailed {
        hash: [0x5A; 32],
        reason: "Download cancelled.".into(),
    };
    let enc_dl_fail = encode_bounded(&dl_fail, MAX_SERVER_FRAME_LEN).unwrap();
    assert!(matches!(
        decode_server_frame(&enc_dl_fail).unwrap(),
        ControlServerFrame::AttachmentDownloadFailed { hash, .. } if hash == [0x5A; 32]
    ));

    let bad_dl_fail = ControlServerFrame::AttachmentDownloadFailed {
        hash: [0x5A; 32],
        reason: "X".repeat(300),
    };
    assert!(
        decode_server_frame(&encode_bounded(&bad_dl_fail, MAX_SERVER_FRAME_LEN).unwrap()).is_err()
    );

    let ul_fail = ControlServerFrame::AttachmentUploadFailed {
        transfer_id: 77,
        reason: "Upload rejected.".into(),
    };
    let enc_ul_fail = encode_bounded(&ul_fail, MAX_SERVER_FRAME_LEN).unwrap();
    assert!(matches!(
        decode_server_frame(&enc_ul_fail).unwrap(),
        ControlServerFrame::AttachmentUploadFailed {
            transfer_id: 77,
            ..
        }
    ));
    let bad_ul_fail = ControlServerFrame::AttachmentUploadFailed {
        transfer_id: 77,
        reason: "Y".repeat(300),
    };
    assert!(
        decode_server_frame(&encode_bounded(&bad_ul_fail, MAX_SERVER_FRAME_LEN).unwrap()).is_err()
    );

    let plain = PlainChatContent {
        body: "Ready!".into(),
        reply_to: Some(9),
        reply_preview: Some("Alice: Check first".into()),
        attachment: None,
    };
    let enc_plain = encode_bounded(&plain, MAX_AUTH_FRAME_LEN).unwrap();
    let dec_plain: PlainChatContent =
        cescord_proto::codec::decode_bounded(&enc_plain, MAX_AUTH_FRAME_LEN).unwrap();
    assert_eq!(dec_plain, plain);

    // 6. SecretString preserves exact transparent postcard bytes while redacting Debug output.
    let s1 = SecretString::from("super-secret");
    let raw_bytes = encode_bounded(&"super-secret".to_string(), MAX_AUTH_FRAME_LEN).unwrap();
    let sec_bytes = encode_bounded(&s1, MAX_AUTH_FRAME_LEN).unwrap();
    assert_eq!(raw_bytes, sec_bytes);
    assert!(!format!("{s1:?}").contains("super-secret"));

    // 7. v9.1 server-frame hardening: 4 MiB cap, prekey_id >= 1 on all epoch frames, & string/count bounds.
    assert_eq!(MAX_SERVER_FRAME_LEN, 4 * 1024 * 1024);
    let zero_pk_ep = cescord_proto::SignedGroupEpoch {
        confirmed_at_ms: 1_700_000_000_000,
        proposal: GroupEpochProposal {
            channel_id: 2,
            expected_prev_epoch: 0,
            prev_epoch_hash: [0u8; 32],
            new_epoch: 1,
            proposer_id: 1,
            proposer_fp: [1u8; 32],
            roster_hash: [2u8; 32],
            envelopes: vec![WrappedMemberKey {
                recipient_id: 1,
                recipient_fp: [1u8; 32],
                recipient_prekey_id: 0,
                sender_x25519_epk: [3u8; 32],
                mlkem768_ct: vec![4u8; 1088],
                wrapped_epoch_secret: vec![5u8; 48],
            }],
            ed25519_sig: vec![6u8; 64],
            mldsa65_sig: vec![7u8; 3309],
        },
    };
    let bad_ce = ControlServerFrame::ChannelEpochs {
        channel_id: 2,
        epochs: vec![zero_pk_ep.clone()],
    };
    assert!(matches!(
        decode_server_frame(&encode_bounded(&bad_ce, MAX_SERVER_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidEpochProposal(_))
    ));
    let bad_col = ControlServerFrame::EpochCollision {
        channel_id: 2,
        active_epoch: zero_pk_ep,
    };
    assert!(matches!(
        decode_server_frame(&encode_bounded(&bad_col, MAX_SERVER_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidEpochProposal(_))
    ));

    let bad_sender_msg = ControlServerFrame::MessageAdded(cescord_proto::EncryptedChatMessage {
        id: 1,
        channel_id: 2,
        sender_id: 1,
        sender_name: "A".repeat(100),
        sender_color: [0; 3],
        timestamp_unix_ms: 1_700_000_000_000,
        edited_at_ms: None,
        pinned: false,
        payload: cescord_proto::MessageBody::SystemNotice("ok".into()),
        reactions: vec![],
    });
    assert!(matches!(
        decode_server_frame(&encode_bounded(&bad_sender_msg, MAX_SERVER_FRAME_LEN).unwrap()),
        Err(ProtoError::FieldTooLong {
            field: "sender_name",
            ..
        })
    ));

    let huge_auth_ok = ControlServerFrame::AuthOk {
        user: UserProfile {
            id: 1,
            username: "cescr".into(),
            display_name: "Cescr".into(),
            role: Role::Owner,
            duck_color: [245, 195, 65],
            status_line: "ok".into(),
            presence: PresenceStatus::Online,
            online: true,
            voice_channel: None,
            muted: false,
            deafened: false,
        },
        token: SecretToken::new([7u8; 32]),
        snapshot: ServerSnapshot {
            server_name: "Lab".into(),
            guilds: (0..65)
                .map(|id| cescord_proto::GuildInfo {
                    id,
                    name: "g".into(),
                    motto: "m".into(),
                    badge_text: "G".into(),
                })
                .collect(),
            channels: vec![],
            users: vec![],
            peer_bundles: vec![],
            active_channel_epochs: vec![],
            banned_users: vec![],
        },
        udp_session_id: 42,
        udp_port: 5555,
    };
    assert!(matches!(
        decode_server_frame(&encode_bounded(&huge_auth_ok, MAX_SERVER_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidControlFrame(_))
    ));

    let zero_ts_spk = ControlClientFrame::PublishSignedPrekey(cescord_proto::SignedPrekeyBundle {
        prekey_id: 1,
        created_at_ms: 0,
        x25519_pk: [1u8; 32],
        mlkem768_ek: vec![2u8; 1184],
        ed25519_sig: vec![3u8; 64],
        mldsa65_sig: vec![4u8; 64],
    });
    assert!(matches!(
        decode_client_frame(&encode_bounded(&zero_ts_spk, MAX_AUTH_FRAME_LEN).unwrap()),
        Err(ProtoError::InvalidCryptoField(_))
    ));
}
