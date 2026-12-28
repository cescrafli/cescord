use crate::auth::random_bytes;
use crate::error::CryptoError;
use crate::group_keys::{ChannelEpochKey, ReceiverChainState, derive_text_message_key_at};
use crate::identity::{HybridUserIdentity, verify_user_hybrid_signature};
use blake3::Hasher;
use cescord_proto::codec::{decode_bounded, encode_bounded};
use cescord_proto::{
    CHAT_PADDING_BLOCK_BYTES, ChannelId, EncryptedChatPayload, EpochId, MAX_CIPHERTEXT_MSG_LEN,
    MAX_PLAINTEXT_BODY_LEN, MAX_RATCHET_STEPS_PER_EPOCH, MAX_REPLY_PREVIEW_LEN, MessageId,
    PlainChatContent, PublicIdentityKeys, UserId,
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const DOMAIN_CHAT_SENDER_SIG: &str = "CesCord-v9-ChatSenderSig";

/// Explicit cryptographic context separating newly created messages (`edit_revision == 0`)
/// from in-place edits (`edit_revision >= 1`), preventing cross-context replay & edit rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatOpContext {
    New,
    Edit {
        message_id: MessageId,
        edit_revision: u32,
    },
}

impl ChatOpContext {
    fn op_parts(self) -> Result<(u8, MessageId, u32), CryptoError> {
        match self {
            Self::New => Ok((0u8, 0u64, 0u32)),
            Self::Edit {
                message_id,
                edit_revision,
            } => {
                if message_id == 0 {
                    return Err(CryptoError::InvalidInput(
                        "E2EE edit requires message_id >= 1".into(),
                    ));
                }
                if edit_revision == 0 {
                    return Err(CryptoError::InvalidInput(
                        "E2EE edit requires edit_revision >= 1".into(),
                    ));
                }
                Ok((1u8, message_id, edit_revision))
            }
        }
    }
}

fn validate_plain_chat_content(content: &PlainChatContent) -> Result<(), CryptoError> {
    if content.body.chars().count() > MAX_PLAINTEXT_BODY_LEN {
        return Err(CryptoError::InvalidInput(format!(
            "message text exceeds {MAX_PLAINTEXT_BODY_LEN} characters"
        )));
    }
    if let Some(ref preview) = content.reply_preview
        && preview.chars().count() > MAX_REPLY_PREVIEW_LEN
    {
        return Err(CryptoError::InvalidInput(format!(
            "reply preview exceeds {MAX_REPLY_PREVIEW_LEN} characters"
        )));
    }
    Ok(())
}

// SAFETY INVARIANT: The 256-bit ChaCha20 key paired with this nonce is uniquely derived per
// `(channel_id, full_u64_epoch, sender_id, seq)` via the symmetric text ratchet; `epoch as u32`
// is domain-separated by key and `text_aad` binds the full 64-bit epoch. Never reuse a raw AEAD
// key across epochs.
fn text_nonce(epoch: EpochId, seq: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&(epoch as u32).to_le_bytes());
    b[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(b)
}

#[allow(clippy::too_many_arguments)]
fn text_aad(
    op_tag: u8,
    target_message_id: MessageId,
    edit_revision: u32,
    signed_at_unix_ms: u64,
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    seq: u64,
) -> [u8; 61] {
    let mut aad = [0u8; 61];
    aad[..8].copy_from_slice(b"CCORDT9!");
    aad[8] = op_tag;
    aad[9..17].copy_from_slice(&target_message_id.to_le_bytes());
    aad[17..21].copy_from_slice(&edit_revision.to_le_bytes());
    aad[21..29].copy_from_slice(&signed_at_unix_ms.to_le_bytes());
    aad[29..37].copy_from_slice(&channel_id.to_le_bytes());
    aad[37..45].copy_from_slice(&epoch.to_le_bytes());
    aad[45..53].copy_from_slice(&sender_id.to_le_bytes());
    aad[53..61].copy_from_slice(&seq.to_le_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn chat_sig_digest(
    op_tag: u8,
    target_message_id: MessageId,
    edit_revision: u32,
    signed_at_unix_ms: u64,
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    seq: u64,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_CHAT_SENDER_SIG);
    h.update(&[op_tag]);
    h.update(&target_message_id.to_le_bytes());
    h.update(&edit_revision.to_le_bytes());
    h.update(&signed_at_unix_ms.to_le_bytes());
    h.update(&channel_id.to_le_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&sender_id.to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&(ciphertext.len() as u32).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

fn pad_to_bucket(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let min_len = raw
        .len()
        .checked_add(4)
        .ok_or_else(|| CryptoError::InvalidInput("message length overflow".into()))?;
    let padded_len = min_len.next_multiple_of(CHAT_PADDING_BLOCK_BYTES);
    if padded_len + 16 > MAX_CIPHERTEXT_MSG_LEN {
        return Err(CryptoError::InvalidInput(
            "padded message exceeds ciphertext limit".into(),
        ));
    }
    let mut buf = Zeroizing::new(vec![0u8; padded_len]);
    buf[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    buf[4..4 + raw.len()].copy_from_slice(raw);
    Ok(buf)
}

fn unpad_bucket(padded: &[u8]) -> Result<&[u8], CryptoError> {
    if padded.len() < 4 || !padded.len().is_multiple_of(CHAT_PADDING_BLOCK_BYTES) {
        return Err(CryptoError::InvalidInput(
            "invalid E2EE message padding layout".into(),
        ));
    }
    let raw_len = u32::from_le_bytes(padded[..4].try_into().unwrap()) as usize;
    if raw_len == 0 || 4 + raw_len > padded.len() {
        return Err(CryptoError::InvalidInput(
            "corrupted payload length inside E2EE padding".into(),
        ));
    }
    let pad_nonzero = padded[4 + raw_len..].iter().fold(0u8, |acc, &b| acc | b);
    if pad_nonzero != 0 {
        return Err(CryptoError::InvalidInput(
            "non-zero trailing bytes inside E2EE padding".into(),
        ));
    }
    Ok(&padded[4..4 + raw_len])
}

/// Encrypts plaintext chat content using an already-ratcheted `msg_key` with 128-byte padding,
/// 61-byte operation/revision/timestamp-bound AEAD (`CCORDT9!`), and hybrid sender signature.
#[allow(clippy::too_many_arguments)]
pub fn seal_chat_payload_with_key(
    channel_id: ChannelId,
    epoch: EpochId,
    msg_key: &[u8; 32],
    sender_identity: &HybridUserIdentity,
    sender_id: UserId,
    sender_seq: u64,
    signed_at_unix_ms: u64,
    ctx: ChatOpContext,
    content: &PlainChatContent,
) -> Result<EncryptedChatPayload, CryptoError> {
    if sender_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
        return Err(CryptoError::RatchetExhausted(
            "message ratchet counter reached 4096 limit",
        ));
    }
    if signed_at_unix_ms == 0 {
        return Err(CryptoError::InvalidInput(
            "signed_at_unix_ms must be > 0".into(),
        ));
    }
    let (op_tag, target_message_id, edit_revision) = ctx.op_parts()?;
    validate_plain_chat_content(content)?;
    let cipher = ChaCha20Poly1305::new(msg_key.into());
    let raw = Zeroizing::new(encode_bounded(content, MAX_CIPHERTEXT_MSG_LEN - 144)?);
    let padded = pad_to_bucket(&raw)?;
    let nonce = text_nonce(epoch, sender_seq);
    let aad = text_aad(
        op_tag,
        target_message_id,
        edit_revision,
        signed_at_unix_ms,
        channel_id,
        epoch,
        sender_id,
        sender_seq,
    );
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Aead("E2EE chat encryption failed"))?;
    let sig_digest = chat_sig_digest(
        op_tag,
        target_message_id,
        edit_revision,
        signed_at_unix_ms,
        channel_id,
        epoch,
        sender_id,
        sender_seq,
        &ciphertext,
    );
    let (ed25519_sig, mldsa65_sig) = sender_identity.sign_hybrid(&sig_digest);
    Ok(EncryptedChatPayload {
        epoch,
        sender_seq,
        edit_revision,
        signed_at_unix_ms,
        ciphertext,
        ed25519_sig,
        mldsa65_sig,
    })
}

/// Convenience sealing helper computing ratcheted key from `(epoch_key, sender_seq)` for tests & benches.
#[allow(clippy::too_many_arguments)]
pub fn seal_chat_payload(
    epoch_key: &ChannelEpochKey,
    sender_identity: &HybridUserIdentity,
    sender_id: UserId,
    sender_seq: u64,
    signed_at_unix_ms: u64,
    ctx: ChatOpContext,
    content: &PlainChatContent,
) -> Result<EncryptedChatPayload, CryptoError> {
    let msg_key = derive_text_message_key_at(epoch_key, sender_id, sender_seq)?;
    seal_chat_payload_with_key(
        epoch_key.channel_id,
        epoch_key.epoch,
        &msg_key,
        sender_identity,
        sender_id,
        sender_seq,
        signed_at_unix_ms,
        ctx,
        content,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_and_open_with_key(
    channel_id: ChannelId,
    epoch: EpochId,
    msg_key: &[u8; 32],
    op_tag: u8,
    target_message_id: MessageId,
    edit_revision: u32,
    sender_id: UserId,
    payload: &EncryptedChatPayload,
) -> Result<PlainChatContent, CryptoError> {
    let cipher = ChaCha20Poly1305::new(msg_key.into());
    let nonce = text_nonce(payload.epoch, payload.sender_seq);
    let aad = text_aad(
        op_tag,
        target_message_id,
        edit_revision,
        payload.signed_at_unix_ms,
        channel_id,
        epoch,
        sender_id,
        payload.sender_seq,
    );
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &payload.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CryptoError::Aead("E2EE chat decryption failed (tampered or wrong key)")
            })?,
    );
    let raw = unpad_bucket(&padded)?;
    let content: PlainChatContent = decode_bounded(raw, MAX_CIPHERTEXT_MSG_LEN)?;
    validate_plain_chat_content(&content)?;
    Ok(content)
}

fn verify_sender_sig_and_meta(
    channel_id: ChannelId,
    expected_epoch: EpochId,
    sender_keys: &PublicIdentityKeys,
    sender_id: UserId,
    ctx: ChatOpContext,
    payload: &EncryptedChatPayload,
) -> Result<(u8, MessageId, u32), CryptoError> {
    if payload.epoch != expected_epoch {
        return Err(CryptoError::InvalidInput(
            "message epoch does not match expected key epoch".into(),
        ));
    }
    if payload.sender_seq >= MAX_RATCHET_STEPS_PER_EPOCH {
        return Err(CryptoError::RatchetExhausted(
            "message ratchet counter exceeds MAX_RATCHET_STEPS_PER_EPOCH",
        ));
    }
    if payload.signed_at_unix_ms == 0 {
        return Err(CryptoError::InvalidInput(
            "message signed_at_unix_ms cannot be zero".into(),
        ));
    }
    let (op_tag, target_message_id, expected_rev) = ctx.op_parts()?;
    if payload.edit_revision != expected_rev {
        return Err(CryptoError::InvalidInput(
            "message edit_revision does not match operation context".into(),
        ));
    }
    let sig_digest = chat_sig_digest(
        op_tag,
        target_message_id,
        expected_rev,
        payload.signed_at_unix_ms,
        channel_id,
        payload.epoch,
        sender_id,
        payload.sender_seq,
        &payload.ciphertext,
    );
    verify_user_hybrid_signature(
        sender_keys,
        &sig_digest,
        &payload.ed25519_sig,
        &payload.mldsa65_sig,
    )?;
    Ok((op_tag, target_message_id, expected_rev))
}

/// Verifies the sender's hybrid signature, derives bounded ratcheted message key (`< 4096`),
/// decrypts operation/revision-bound AEAD (`CCORDT9!`), and unpads stored/historical messages.
pub fn open_chat_payload_stateless(
    epoch_key: &ChannelEpochKey,
    sender_keys: &PublicIdentityKeys,
    sender_id: UserId,
    ctx: ChatOpContext,
    payload: &EncryptedChatPayload,
) -> Result<PlainChatContent, CryptoError> {
    let (op_tag, target_message_id, edit_revision) = verify_sender_sig_and_meta(
        epoch_key.channel_id,
        epoch_key.epoch,
        sender_keys,
        sender_id,
        ctx,
        payload,
    )?;
    let msg_key = derive_text_message_key_at(epoch_key, sender_id, payload.sender_seq)?;
    verify_and_open_with_key(
        epoch_key.channel_id,
        payload.epoch,
        &msg_key,
        op_tag,
        target_message_id,
        edit_revision,
        sender_id,
        payload,
    )
}

/// Verifies sender hybrid signature FIRST, previews ratcheted message key without advancing state,
/// authenticates AEAD (`CCORDT9!`), and commits the forward ratchet without holding raw `ChannelEpochKey`.
pub fn open_chat_payload_ratcheted_live(
    channel_id: ChannelId,
    epoch: EpochId,
    sender_keys: &PublicIdentityKeys,
    sender_id: UserId,
    ctx: ChatOpContext,
    payload: &EncryptedChatPayload,
    chain: &mut ReceiverChainState,
) -> Result<PlainChatContent, CryptoError> {
    let (op_tag, target_message_id, edit_revision) =
        verify_sender_sig_and_meta(channel_id, epoch, sender_keys, sender_id, ctx, payload)?;
    let (msg_key, progress) = chain.preview_key(payload.sender_seq)?;
    let plain = verify_and_open_with_key(
        channel_id,
        epoch,
        &msg_key,
        op_tag,
        target_message_id,
        edit_revision,
        sender_id,
        payload,
    )?;
    chain.commit_progress(progress);
    Ok(plain)
}

fn attachment_aad(channel_id: ChannelId, sender_id: UserId) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..9].copy_from_slice(b"CCORDATT4");
    aad[9..17].copy_from_slice(&channel_id.to_le_bytes());
    aad[17..25].copy_from_slice(&sender_id.to_le_bytes());
    aad
}

pub type SealedAttachment = (Vec<u8>, [u8; 32], [u8; 12]);

/// Client-side per-file E2EE encryption bound strictly to `(channel_id, sender_id)`.
pub fn encrypt_attachment_bytes(
    plaintext: &[u8],
    channel_id: ChannelId,
    sender_id: UserId,
) -> Result<SealedAttachment, CryptoError> {
    let key = Zeroizing::new(random_bytes::<32>()?);
    let nonce = Zeroizing::new(random_bytes::<12>()?);
    let aad = attachment_aad(channel_id, sender_id);
    let ct = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Aead("E2EE attachment encryption failed"))?;
    Ok((ct, *key, *nonce))
}

/// Client-side attachment decryption verifying `(channel_id, sender_id)` binding in AEAD AAD.
pub fn decrypt_attachment_bytes(
    ciphertext: &[u8],
    file_key: &[u8; 32],
    file_nonce: &[u8; 12],
    channel_id: ChannelId,
    sender_id: UserId,
) -> Result<Vec<u8>, CryptoError> {
    let aad = attachment_aad(channel_id, sender_id);
    ChaCha20Poly1305::new(file_key.into())
        .decrypt(
            &Nonce::from(*file_nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            CryptoError::Aead("E2EE attachment decryption failed (tampered or cross-channel swap)")
        })
}
