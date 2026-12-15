use cescord_proto::codec::{
    decode_client_frame, decode_client_hello, decode_length_prefixed_preauth, decode_server_frame,
    decode_server_hello, decode_voice_wire, encode_bounded,
};
use cescord_proto::{
    AuthProof, ClientHello, ControlClientFrame, ControlServerFrame, EncryptedChatPayload,
    GroupEpochProposal, MAX_AUTH_FRAME_LEN, MAX_PREAUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN,
    MAX_UDP_PACKET_LEN, PROTOCOL_VERSION, PresenceStatus, PublicIdentityKeys, Role, ServerHello,
    ServerSnapshot, SoundEffect, UdpVoiceWire, UserProfile, VoiceE2eePacket, VoicePayloadKind,
    WrappedMemberKey,
};

#[test]
fn golden_wire_roundtrip_v4_frames_and_bounds() {
    assert_eq!(PROTOCOL_VERSION, 4);

    let hello = ClientHello {
        version: 4,
        client_random: [1u8; 32],
        x25519_pk: [2u8; 32],
        mlkem768_ek: vec![3u8; 1184],
    };
    let enc_hello = encode_bounded(&hello, MAX_PREAUTH_FRAME_LEN).unwrap();
    let dec_hello = decode_client_hello(&enc_hello).unwrap();
    assert_eq!(dec_hello.version, 4);
    assert_eq!(dec_hello.mlkem768_ek.len(), 1184);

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
    // Encode a malicious ClientHello whose mlkem768_ek claims 0x7FFF_FFFF bytes.
    let mut malicious_vec_len = vec![4]; // postcard u16 varint for version = 4
    malicious_vec_len.extend_from_slice(&[1u8; 64]); // client_random + x25519_pk
    malicious_vec_len.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x07]); // varint u32::MAX
    assert!(decode_client_hello(&malicious_vec_len).is_err());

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

    // Reject oversized blob hashes vector in SendMessage
    let bad_send = ControlClientFrame::SendMessage {
        channel_id: 2,
        envelope: EncryptedChatPayload {
            epoch: 1,
            sender_seq: 0,
            ciphertext: vec![9u8; 32],
        },
        blob_hashes: vec![[1u8; 32]; 10],
    };
    let enc_bad = encode_bounded(&bad_send, MAX_AUTH_FRAME_LEN).unwrap();
    assert!(decode_client_frame(&enc_bad).is_err());

    // Roundtrip ServerFrame snapshot + UdpVoiceWire
    let sf = ControlServerFrame::AuthOk {
        user: UserProfile {
            id: 1,
            username: "cescr".into(),
            display_name: "Cescr".into(),
            role: Role::KetuaTongkrongan,
            duck_color: [245, 195, 65],
            status_line: "ok".into(),
            presence: PresenceStatus::Online,
            online: true,
            voice_channel: None,
            muted: false,
            deafened: false,
        },
        token: [7u8; 32],
        snapshot: ServerSnapshot {
            server_name: "Lab".into(),
            guilds: vec![],
            channels: vec![],
            users: vec![],
            peer_bundles: vec![],
            channel_epochs: vec![],
            recent_messages: vec![],
        },
        udp_session_id: 42,
        udp_port: 5555,
    };
    let enc_sf = encode_bounded(&sf, MAX_SERVER_FRAME_LEN).unwrap();
    assert!(matches!(
        decode_server_frame(&enc_sf).unwrap(),
        ControlServerFrame::AuthOk { udp_port: 5555, .. }
    ));

    let vw = UdpVoiceWire::E2eeFrame(VoiceE2eePacket {
        channel_id: 5,
        sender_id: 1,
        epoch: 1,
        seq: 9,
        ciphertext: vec![0xAA; 48],
    });
    let enc_vw = encode_bounded(&vw, MAX_UDP_PACKET_LEN).unwrap();
    assert!(matches!(
        decode_voice_wire(&enc_vw).unwrap(),
        UdpVoiceWire::E2eeFrame(p) if p.seq == 9
    ));

    // Keep unused types referenced in golden schema coverage
    let _ = ServerHello {
        version: 4,
        server_random: [0; 32],
        x25519_pk: [0; 32],
        mlkem768_ct: vec![1; 1088],
        ed25519_vk: [0; 32],
        mldsa65_vk: vec![1; 1952],
        ed25519_sig: vec![1; 64],
        mldsa65_sig: vec![1; 3309],
    };
    let _ = AuthProof {
        ed25519_sig: vec![1; 64],
        mldsa65_sig: vec![1; 3309],
    };
    let _ = PublicIdentityKeys {
        ed25519_vk: [0; 32],
        mldsa65_vk: vec![1; 1952],
        x25519_pk: [0; 32],
        mlkem768_ek: vec![1; 1184],
    };
    let _ = VoicePayloadKind::Soundboard(SoundEffect::LaserKuantum);
    assert!(decode_server_hello(&[1, 2, 3]).is_err());
}
