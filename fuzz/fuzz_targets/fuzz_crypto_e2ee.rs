#![cfg_attr(not(windows), no_main)]

use cescord_crypto::e2ee_text::{
    ChatOpContext, decrypt_attachment_bytes, open_chat_payload_ratcheted_live,
    open_chat_payload_stateless,
};
use cescord_crypto::e2ee_voice::open_voice_e2ee;
use cescord_crypto::group_keys::{
    ReceiverChainState, ReplayWindow, unwrap_verified_epoch_proposal,
    verify_epoch_proposal_signature,
};
use cescord_fuzz::{fuzz_epoch_fixture, fuzz_target};
use cescord_proto::codec::decode_bounded;
use cescord_proto::{
    EncryptedChatPayload, GroupEpochProposal, MAX_SERVER_FRAME_LEN, MAX_UDP_PACKET_LEN,
    VoiceE2eePacket,
};

fuzz_target!(|data: &[u8]| {
    let (id, pk, spk_sec, epoch_key, _) = fuzz_epoch_fixture();
    let voice_key = epoch_key.derive_voice_epoch_key();
    let fp = id.fingerprint();

    if let Ok(proposal) = decode_bounded::<GroupEpochProposal>(data, MAX_SERVER_FRAME_LEN)
        && let Ok(verified) = verify_epoch_proposal_signature(&proposal, pk)
    {
        let _ = unwrap_verified_epoch_proposal(verified, 1, &fp, &[spk_sec]);
    }

    // Persistent ReceiverChainState exercising out-of-order skipped-key preview, commit, and eviction (0..96).
    let init_ck = epoch_key.init_text_chain_key(1);
    let mut chain = ReceiverChainState::new(init_ck);
    if let Ok(payload) = decode_bounded::<EncryptedChatPayload>(data, MAX_SERVER_FRAME_LEN) {
        let _ = open_chat_payload_stateless(epoch_key, pk, 1, ChatOpContext::New, &payload);
        let _ = open_chat_payload_stateless(
            epoch_key,
            pk,
            1,
            ChatOpContext::Edit {
                message_id: 10,
                edit_revision: payload.edit_revision.max(1),
            },
            &payload,
        );
        let _ = open_chat_payload_ratcheted_live(
            epoch_key.channel_id,
            epoch_key.epoch,
            pk,
            1,
            ChatOpContext::New,
            &payload,
            &mut chain,
        );
        // Probe synthetic out-of-order skip steps up to 96 across MAX_SKIPPED_RATCHET_KEYS.
        for step in (0u64..96).step_by(24) {
            let mut ooo = payload.clone();
            ooo.sender_seq = step;
            let _ = chain.preview_key(step);
            let _ = open_chat_payload_ratcheted_live(
                epoch_key.channel_id,
                epoch_key.epoch,
                pk,
                1,
                ChatOpContext::New,
                &ooo,
                &mut chain,
            );
        }
    }

    if let Ok(voice_pkt) = decode_bounded::<VoiceE2eePacket>(data, MAX_UDP_PACKET_LEN) {
        let mut replay = ReplayWindow::default();
        let _ = open_voice_e2ee(&voice_key, &pk.ed25519_vk, &voice_pkt, &mut replay);
    }

    let _ = decrypt_attachment_bytes(data, &[0x11u8; 32], &[0x22u8; 12], 1, 1);
});
