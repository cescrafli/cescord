#![cfg_attr(not(windows), no_main)]

use cescord_crypto::e2ee_text::{
    ChatOpContext, decrypt_attachment_bytes, open_chat_payload_live, open_chat_payload_stateless,
};
use cescord_crypto::e2ee_voice::open_voice_e2ee;
use cescord_crypto::group_keys::{
    ReplayWindow, open_epoch_proposal, verify_epoch_proposal_signature,
};
use cescord_fuzz::{fuzz_epoch_fixture, fuzz_target};
use cescord_proto::codec::decode_bounded;
use cescord_proto::{
    EncryptedChatPayload, GroupEpochProposal, MAX_SERVER_FRAME_LEN, MAX_UDP_PACKET_LEN,
    VoiceE2eePacket,
};

fuzz_target!(|data: &[u8]| {
    let (id, pk, epoch_key, _) = fuzz_epoch_fixture();

    if let Ok(proposal) = decode_bounded::<GroupEpochProposal>(data, MAX_SERVER_FRAME_LEN) {
        let _ = verify_epoch_proposal_signature(&proposal, pk);
        let _ = open_epoch_proposal(id, 1, &proposal, pk);
    }

    if let Ok(payload) = decode_bounded::<EncryptedChatPayload>(data, MAX_SERVER_FRAME_LEN) {
        let _ = open_chat_payload_stateless(epoch_key, pk, 1, ChatOpContext::New, &payload);
        let _ = open_chat_payload_stateless(
            epoch_key,
            pk,
            1,
            ChatOpContext::Edit { message_id: 10 },
            &payload,
        );
        let mut replay = ReplayWindow::default();
        let _ = open_chat_payload_live(epoch_key, pk, 1, ChatOpContext::New, &payload, &mut replay);
    }

    if let Ok(voice_pkt) = decode_bounded::<VoiceE2eePacket>(data, MAX_UDP_PACKET_LEN) {
        let mut replay = ReplayWindow::default();
        let _ = open_voice_e2ee(epoch_key, &pk.ed25519_vk, &voice_pkt, &mut replay);
    }

    let _ = decrypt_attachment_bytes(data, &[0x11u8; 32], &[0x22u8; 12], 1, 1);
});
