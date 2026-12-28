#![cfg_attr(not(windows), no_main)]

use cescord_fuzz::fuzz_target;
use cescord_proto::codec::decode_bounded;
use cescord_proto::{
    EncryptedChatPayload, GroupEpochProposal, MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN,
    PresenceStatus, ReactionKind, Role, SignedPrekeyBundle, UserProfile,
};
use cescord_server::storage::fuzz_mem::{open_fuzz_snapshot_clone, run_fuzz_corrupt_migration};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let storage = open_fuzz_snapshot_clone();
            if let Ok(prop) = decode_bounded::<GroupEpochProposal>(rest, MAX_AUTH_FRAME_LEN) {
                let _ = storage.epochs().propose_epoch_cas(prop);
            }
            if let Ok(spk) = decode_bounded::<SignedPrekeyBundle>(rest, MAX_AUTH_FRAME_LEN) {
                let _ = storage.users().update_signed_prekey(1, spk);
            }
        }
        1 => {
            let storage = open_fuzz_snapshot_clone();
            let (id, username, role) = match rest.first().copied().unwrap_or(0) % 3 {
                0 => (1, "owner", Role::Owner),
                1 => (2, "member", Role::Member),
                _ => (3, "banned", Role::Member),
            };
            let actor = UserProfile {
                id,
                username: username.into(),
                display_name: username.into(),
                role,
                duck_color: [245, 195, 65],
                status_line: String::new(),
                presence: PresenceStatus::Online,
                online: true,
                voice_channel: None,
                muted: false,
                deafened: false,
            };
            let ch_id = u64::from(rest.get(1).copied().unwrap_or(2) % 5);
            let msg_id = u64::from(rest.get(2).copied().unwrap_or(1) % 5);
            let slice = rest.get(3..).unwrap_or(&[]);
            if let Ok(env) = decode_bounded::<EncryptedChatPayload>(slice, MAX_SERVER_FRAME_LEN) {
                let _ = storage.messages().add_encrypted_message(
                    ch_id,
                    &actor,
                    env.clone(),
                    Vec::new(),
                );
                let _ = storage
                    .messages()
                    .edit_encrypted_message(ch_id, msg_id, &actor, env);
            }
            let _ = storage.messages().toggle_pin_message(ch_id, msg_id, &actor);
            let _ = storage.messages().delete_message(ch_id, msg_id, &actor);
            let _ =
                storage
                    .messages()
                    .toggle_reaction(ch_id, msg_id, actor.id, ReactionKind::Quack);
            let _ = storage.topology().open_or_create_dm(1, 2);
        }
        _ => {
            let sel = rest.first().copied().unwrap_or(0);
            let payload = rest.get(1..).unwrap_or(&[]);
            let _ = run_fuzz_corrupt_migration(sel, payload);
        }
    }
});
