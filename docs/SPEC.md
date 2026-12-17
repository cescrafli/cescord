# CesCord Protocol, Crypto, and Audio Specification (`PROTOCOL_VERSION = 8`)

## Framing and wire limits

All length prefixed control frames serialize via `postcard` using bounded zero trailing byte decoding (`postcard::take_from_bytes`) in `crates/proto/src/limits.rs` and `crates/proto/src/codec.rs`:

```text
PROTOCOL_VERSION               = 8
MAX_PREAUTH_FRAME_LEN          = 16 KiB
MAX_AUTH_FRAME_LEN             = 256 KiB
MAX_SERVER_FRAME_LEN           = 9 MiB
MAX_ATTACHMENT_BYTES           = 8 MiB
ATTACHMENT_CHUNK_SIZE          = 32 KiB
ATTACHMENT_DOWNLOAD_CHUNK_SIZE = 64 KiB
MAX_UDP_PACKET_LEN             = 1200 B
MAX_CIPHERTEXT_MSG_LEN         = 9 KiB
CHAT_PADDING_BLOCK_BYTES       = 128 B
MAX_PLAINTEXT_BODY_LEN         = 2000 chars
MAX_REPLY_PREVIEW_LEN          = 120 chars
MAX_USERNAME_LEN               = 24 B
MAX_DISPLAY_NAME_LEN           = 32 B
MAX_PASSWORD_LEN               = 128 B
MAX_INVITE_CODE_LEN            = 64 B
MAX_MEMBERS_PER_EPOCH          = 128
MAX_RATCHET_STEPS_PER_EPOCH    = 4096
SOFT_ROTATE_RATCHET_THRESHOLD  = 3840
MAX_BLOBS_PER_MESSAGE          = 4
MIN_AUDIO_SAMPLE_RATE          = 8000 Hz
MAX_AUDIO_SAMPLE_RATE          = 96000 Hz
MAX_ADPCM_FRAME_BYTES          = 512 B
```

Validators check un trimmed string lengths prior to trimming, verify exact `64` byte Ed25519 and bounded `ML-DSA-65` signature sizes, disallow zero `message_id` or `edit_revision` on edits, verify `SignedPrekeyBundle` bounds (`prekey_id >= 1`), reject `MAX_MEMBERS_PER_EPOCH` roster overflows, and sanitize `VoicePayloadKind` parameters including `AdpcmFrame` and `EndOfSpeech`.

## Transport handshake and rekeying

1. Client sends `ClientHello { version: 8, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates `ML-KEM-768` encapsulation key structure, executes `X25519` requiring `.was_contributory()`, and runs `ML-KEM-768::Encapsulate` under `handshake_semaphore`.
3. Both peers hash `T = BLAKE3::derive_key("CesCord-v5-HybridPQC-Transcript", ...)` binding versions, nonces, ephemeral public keys, ciphertext, and server public keys.
4. Server signs `T` with cached `Ed25519` and `ML-DSA-65` keys into `ServerHello`.
5. Client checks `composite_identity_fingerprint` (`"CesCord-v5-ServerCompositeIdentity"`) under Server TOFU (`TRUSTED_SERVERS_TABLE`), validates strict dual signatures, and derives `MS` (`"CesCord-v5-X25519-MLKEM768-MasterSecret"`).
6. Key derivation yields directional AEAD subkeys (`c2s_tcp_aead_256`, `s2c_tcp_aead_256`, `c2s_udp_voice_aead_256`, `s2c_udp_voice_aead_256`, and `ratchet_rekey_256`).

`RekeyNotice` frames pass through a dedicated `rekey_bucket` throttle separated from regular chat action buckets and honor a client cooldown timer (`2 s`) so cipher ratchets never fall out of sync under load.

## Rotating signed prekeys and epoch distribution

Each identity generates rotating `HybridSignedPrekeySecret` pairs (`X25519` plus `ML-KEM-768`) dual signed (`"CesCord-v8-SignedPrekey"`) by its long term `Ed25519 + ML-DSA-65` key (`SignedPrekeyBundle`, `prekey_id >= 1`). `TofuTrustStore::ensure_or_rotate_prekeys` rotates bundles every `7` days (`PREKEY_AUTO_ROTATE_MS`), retains up to one retired generation across a `24` hour overlap window (`PREKEY_GRACE_MS`) sealed inside `PREKEY_RING_DPAPI_TABLE`, and permanently zeroizes expired secrets thereafter. Users publish updates via `PublishSignedPrekey`, broadcast to peers via `UserPublicKeysUpdated`.

`create_epoch_proposal` verifies every recipient's active `SignedPrekeyBundle`, encapsulates a fresh `256` bit `ChannelEpochKey` using hybrid `X25519 + ML-KEM-768` bound to `(channel_id, new_epoch, recipient_prekey_id)`, commits to `prev_epoch_hash` and `roster_hash`, and attaches dual proposer signatures (`"CesCord-v8-GroupEpochProposal"`). Incoming proposals validate dual signatures once (`verify_epoch_proposal_signature` returning `VerifiedEpochProposal`) before unwrapping against `prekey_secrets` (`unwrap_verified_epoch_proposal`), falling back to static keys only when explicitly permitted on migrated `v7` epochs (`recipient_prekey_id == 0`).

`apply_signed_epoch_with_mode` enforces bidirectional hash chains stored in `EPOCH_CHAIN_V6_TABLE` under `fp:<hex>`, hydrates cached `EPOCH_SECRETS_DPAPI_TABLE` secrets asynchronously on startup, and bridges deep gaps top down cleanly using checked epoch math (`checked_sub`).

## Ratcheted chat, edits, attachments, and voice transport

### Chat encryption and monotonic edits (`e2ee_text.rs`, `chat_ctrl.rs`, `history_ctrl.rs`)
For each sender instance and epoch, `ChannelKeyring` initializes a forward moving symmetric chain via `BLAKE3::derive_key("CesCord-v8-TextChainInit", ...)` and advances step keys (`"CesCord-v8-TextChainStep"`, `"CesCord-v8-TextMsgStep"`). Outgoing writes proactively trigger background epoch rotation at `SOFT_ROTATE_RATCHET_THRESHOLD = 3840` and stop at `MAX_RATCHET_STEPS_PER_EPOCH = 4096`. Receiver chains buffer bounded forward skips (`MAX_LIVE_RATCHET_SKIP = 128`) without exposing prior chain keys.

`PlainChatContent` pads as `u32_le(len) || postcard(PlainChatContent) || zero_pad` to `128` byte multiples and encrypts with `ChaCha20-Poly1305` under `73` byte AAD (`"CCORDT8!"`) binding operation type (`New` vs `Edit { message_id, edit_revision }`), `edit_revision`, `signed_at_unix_ms`, `channel_id`, `epoch`, `sender_id`, `sender_instance_id`, and `seq`. Both `Ed25519` and `ML-DSA-65` sign `"CesCord-v8-ChatSenderSig"`. Clients persist observed `(max_edit_rev, max_signed_at_ms)` tuples in `MESSAGE_EDIT_LEDGER_TABLE` to prevent edit downgrade or timestamp tampering in live edits and `OlderMessages` pages. Live edits derive `edited_at_ms` solely from authenticated `signed_at_unix_ms`.

### Attachments (`e2ee_text.rs`, `text_plane.rs`, `transfer_ctrl.rs`)
File uploads check a shared server global byte semaphore (`UploadMemoryLease`, default `128 MiB`) prior to buffering, seal plaintext under `CCORDATT4` bound to `(channel_id, sender_id)`, and stream via `AttachmentUploadReady` or `AttachmentUploadFailed`. Downloads enforce `2` concurrent streams per connection holding semaphore permits until after `AttachmentDownloadEnd` is queued, reporting stalls (`30` second slow timeout) or denials via `AttachmentDownloadFailed`.

### Voice E2EE and Pure Rust audio DSP (`e2ee_voice.rs`, `codec.rs`, `vad.rs`, `capture.rs`, `jitter.rs`)
Voice datagrams seal `VoicePayloadKind` inside `CCORDV6!` AEAD (`"CesCord-v6-GroupVoiceSenderKey"`) plus strict `Ed25519` (`"CesCord-v6-VoiceSenderSig"`) under outer `CCUDPC2S` / `CCUDPS2C` UDP transport AEAD.

Audio capture and playback use zero C dependencies on Windows (`WASAPI` via `cpal` plus `WinMM` `1` ms timer resolution):
1. `StreamingResampler` applies a `31` tap Blackman Harris windowed sinc FIR decimator (with half band fast path for `48 kHz -> 24 kHz`, achieving `>45 dB` stopband attenuation at `15 kHz`) paired with a `4` point cubic Hermite interpolator supporting `±0.1%` adaptive clock drift skew (`process_into_with_skew`) and a `15` tap anti imaging post filter.
2. `BiquadHpf` removes sub `85 Hz` rumble with a second order Butterworth filter prior to RMS evaluation, paired with smooth `soft_limit_sample` saturation.
3. Capture (`capture.rs`, `vad.rs`) implements Schmitt trigger hysteresis VAD when voice activated, or bypasses VAD gating in Push to Talk mode while appending a `200 ms` hold tail, `10 ms` raised cosine fade in/fade out (`apply_raised_cosine_fade`), and a terminal `VoicePayloadKind::EndOfSpeech` packet at talk spurts end.
4. `JitterBuffer` (`jitter.rs`) implements `70..400 Hz` zero mean autocorrelation Pitch Overlap Add concealment (`>0.4` normalized peak threshold falling back cleanly to fading synthesis), `3 ms` Hann crossfade stitching, gradual gain attenuation after `100 ms` silence or missing packets, smooth recovery fade in, and fill target drift skew telemetry feeding the playback resampler.

## Windows storage and server governance

Servers persist state in `cescord_server_v8.redb` (`SCHEMA_VERSION_CURRENT = 8`) migrating `v2..=v7` databases cleanly, store `server_identity.key` sealed under Windows DPAPI user (`CCSRVDP8U`) or machine (`CCSRVDP8M` via `--dpapi-local-machine`) entropy using atomic `MoveFileExW` replacement, generate `128` bit random invite codes (`GetInviteCode`, `RotateInviteCode`, `--invite-code`, `--allow-open-registration`), enforce `MAX_MEMBERS_PER_EPOCH = 128` atomically during registration and unbans, and route moderation actions through `Role::can_moderate_target`. Clients persist trust, vaults, prekey rings, DPAPI cached epochs, and edit ledgers inside `client_trust_v7.redb` (`CLIENT_SCHEMA_VERSION = 7`, migrating `v2..=v6 -> v7`).
