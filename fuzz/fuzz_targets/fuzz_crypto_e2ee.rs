#![no_main]

use cescord_crypto::auth::{EncryptedIdentityVault, open_vault_with_raw_key};
use cescord_crypto::e2ee_text::{decrypt_attachment_bytes, open_chat_payload_stateless};
use cescord_crypto::e2ee_voice::open_voice_e2ee;
use cescord_crypto::group_keys::{
    ReplayWindow, create_epoch_proposal, open_epoch_proposal, verify_epoch_proposal_signature,
};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{EncryptedChatPayload, GroupEpochProposal, VoiceE2eePacket};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static USER_ID: OnceLock<HybridUserIdentity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let id = USER_ID.get_or_init(|| HybridUserIdentity::generate().unwrap());
    let pub_keys = id.public_keys();
    let (epoch_key, _) =
        create_epoch_proposal(id, 1, 2, 0, [0u8; 32], 1, &[(1, pub_keys.clone())]).unwrap();

    if let Ok(prop) = postcard::from_bytes::<GroupEpochProposal>(data) {
        let _ = verify_epoch_proposal_signature(&prop, &pub_keys);
        let _ = open_epoch_proposal(id, 1, &prop, &pub_keys);
    }
    if let Ok(chat_env) = postcard::from_bytes::<EncryptedChatPayload>(data) {
        let _ = open_chat_payload_stateless(&epoch_key, 1, &chat_env);
    }
    if let Ok(voice_pkt) = postcard::from_bytes::<VoiceE2eePacket>(data) {
        let mut rw = ReplayWindow::default();
        let _ = open_voice_e2ee(&epoch_key, &voice_pkt, &mut rw);
    }
    if let Ok(vault) = postcard::from_bytes::<EncryptedIdentityVault>(data) {
        let _ = open_vault_with_raw_key(&vault, &[0x22u8; 32]);
    }
    let _ = decrypt_attachment_bytes(data, &[0x11u8; 32], &[0x02u8; 12], 2, 1);
});
