# CesCord Protocol, Crypto, and Audio Specification (`PROTOCOL_VERSION = 9`)

## Framing and wire limits

All length prefixed control frames serialize via `postcard` using bounded zero trailing byte decoding (`postcard::take_from_bytes`) in `crates/proto/src/limits.rs` and `crates/proto/src/codec.rs`:

```text
PROTOCOL_VERSION               = 9
MAX_PREAUTH_FRAME_LEN          = 16 KiB
MAX_AUTH_FRAME_LEN             = 256 KiB
MAX_SERVER_FRAME_LEN           = 4 MiB
MAX_ATTACHMENT_BYTES           = 8 MiB
ATTACHMENT_CHUNK_SIZE          = 32 KiB
ATTACHMENT_DOWNLOAD_CHUNK_SIZE = 64 KiB
MAX_UDP_PACKET_LEN             = 1200 B
MAX_CIPHERTEXT_MSG_LEN         = 9 KiB
CHAT_PADDING_BLOCK_BYTES       = 128 B
MAX_PLAINTEXT_BODY_LEN         = 2000 chars
MAX_REPLY_PREVIEW_LEN          = 120 chars
MAX_USERNAME_LEN               = 24 chars
MAX_DISPLAY_NAME_LEN           = 32 chars
MAX_PASSWORD_LEN               = 128 B
MAX_INVITE_CODE_LEN            = 64 B
MAX_MEMBERS_PER_EPOCH          = 128
MAX_RATCHET_STEPS_PER_EPOCH    = 4096
SOFT_ROTATE_RATCHET_THRESHOLD  = 3840
MAX_SKIPPED_RATCHET_KEYS       = 64
MAX_BLOBS_PER_MESSAGE          = 4
MIN_AUDIO_SAMPLE_RATE          = 8000 Hz
MAX_AUDIO_SAMPLE_RATE          = 96000 Hz
MAX_ADPCM_FRAME_BYTES          = 512 B
```

Validators enforce collection limits (`MAX_SNAPSHOT_USERS = 256`, `MAX_SNAPSHOT_CHANNELS = 512`, `MAX_SNAPSHOT_GUILDS = 64`, `MAX_EPOCH_BATCH_LEN = 64`, `MAX_HISTORY_BATCH_LEN = 200`, `MAX_REACTIONS_PER_MSG = 16`, `MAX_ERROR_MSG_LEN = 512`), check untrimmed `UTF-8` scalar counts (`MAX_USERNAME_LEN = 24` chars, `MAX_DISPLAY_NAME_LEN = 32` chars), verify exact `64` byte Ed25519 and bounded `ML-DSA-65` signature sizes, disallow zero `message_id` or `edit_revision` on edits, verify `SignedPrekeyBundle` bounds (`prekey_id >= 1`, `created_at_ms > 0`), enforce strict `validate_v9_epoch_proposal` (`recipient_prekey_id >= 1`) across all server epoch frames, reject `MAX_MEMBERS_PER_EPOCH` roster overflows, and sanitize `VoicePayloadKind` parameters including `AdpcmFrame` and `EndOfSpeech`.

Domain enums use English identifiers with unchanged `postcard` discriminants: `Role::{Owner, Moderator, Member}`, `ChannelKind::{Text, Voice, DirectMessage}`, `ReactionKind::{Quack, Laugh, Sleep, Fire}`, and `SoundEffect::{Quack, SadHorn, Boing, QuantumZap}`. Error types implement `thiserror::Error` as `ProtoError`, `CryptoError`, and active `StorageError` wired across every server repository.

## Transport handshake and rekeying

1. Client sends `ClientHello { version: 9, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates `ML-KEM-768` encapsulation key structure, executes `X25519` requiring `.was_contributory()`, and runs `ML-KEM-768::Encapsulate` under `handshake_semaphore`.
3. Both peers hash `T = BLAKE3::derive_key("CesCord-v5-HybridPQC-Transcript", ...)` binding versions, nonces, ephemeral public keys, ciphertext, and server public keys.
4. Server signs `T` with cached `Ed25519` and `ML-DSA-65` keys into `ServerHello`.
5. Client checks `composite_identity_fingerprint` (`"CesCord-v5-ServerCompositeIdentity"`) under Server TOFU (`TRUSTED_SERVERS_TABLE`), validates strict dual signatures, and derives `MS` (`"CesCord-v5-X25519-MLKEM768-MasterSecret"`).
6. Key derivation yields directional AEAD subkeys (`c2s_tcp_aead_256`, `s2c_tcp_aead_256`, `c2s_udp_voice_aead_256`, `s2c_udp_voice_aead_256`, and `ratchet_rekey_256`).

`RekeyNotice` frames pass through a dedicated `rekey_bucket` throttle separated from regular chat action buckets and honor a client cooldown timer (`2 s`) so cipher ratchets never fall out of sync under load. Transport ratchet epoch increments use checked arithmetic and terminate cleanly with `RatchetExhausted` instead of wrapping at `u32::MAX`. Client `event_rx` and `bg_rx` queues enforce bounded slot counts and `16 MiB` byte budgets with lone item allowance, dedicated priority FIFO lanes for lifecycle and terminal frames (`is_priority_server_frame` matches `Kicked` post auth while post auth `AuthOk` or `AuthError` triggers immediate fatal disconnect), non blocking UI thread error sends, and `10 s` TCP backpressure termination. `ml-kem` and `ml-dsa` compile with `default-features = false` (excluding `pkcs8`, `der`, `spki`, and `const-oid` from the active build graph; Cargo lockfiles retain inert optional dependency metadata), and `eframe` omits `persistence` (`ron`) while retaining `accesskit`.

## Rotating signed prekeys, identity backups, and epoch distribution

Each identity generates rotating `HybridSignedPrekeySecret` pairs (`X25519` plus `ML-KEM-768`, `Arc` wrapped for O(1) cloning) dual signed (`"CesCord-v8-SignedPrekey"`) by its long term `Ed25519 + ML-DSA-65` key (`SignedPrekeyBundle`, `prekey_id >= 1`, `created_at_ms > 0`). `TofuTrustStore::ensure_or_rotate_prekeys` rotates bundles every `7` days (`PREKEY_AUTO_ROTATE_MS`), retains up to one retired generation across a `24` hour overlap window (`PREKEY_GRACE_MS`) sealed inside `PREKEY_RING_DPAPI_TABLE` using `CCPKR2` prefixed records (`owner_fp` and per entry `is_imported` flags, with fallback decoding for legacy `v1` blobs), and permanently zeroizes expired secrets thereafter. Updates verify outside the server global write lock, record server side receipt and retirement timestamps inside additive `user_prekey_timestamps`, publish via `PublishSignedPrekey`, and broadcast to peers via `PeerBundleUpdated`. On every `AuthOk`, clients check whether the server bundle advertises their active local `prekey_id`, rotate backup imported active prekeys once even when identifiers match, and retry publishing every `5` seconds until `PeerBundleUpdated` confirms receipt or fast forward failure halts retries.

Portable account migration uses Argon2id encrypted `.cescord-id` backups (`CCIDBKP9`) containing `identity_seed[160] || prekey_secret[112]` (`272` plaintext bytes) sealed with `ChaCha20-Poly1305` and authenticated magic header.

`create_epoch_proposal` verifies every recipient's active `SignedPrekeyBundle`, encapsulates a fresh `256` bit `ChannelEpochKey` using hybrid `X25519 + ML-KEM-768` bound to `wrap_aad_v9` (`CCORDGK9`, `channel_id`, `new_epoch`, `proposer_id`, `recipient_id`, `recipient_fp`, `recipient_prekey_id`) under `"CesCord-v9-GroupKeyWrap-X25519-MLKEM768"`, commits to `prev_epoch_hash` and `roster_hash`, and attaches dual proposer signatures over `"CesCord-v9-GroupEpochProposal-Sig"`. Incoming proposals validate strictly with `verify_epoch_proposal_signature` returning `VerifiedEpochProposal` before unwrapping strictly against `prekey_secrets` via `unwrap_verified_epoch_proposal`.

`ChannelKeyring::install_epoch` returns `Option<VoiceEpochKey>` (installed into `SharedVoiceCrypto` solely for `ChannelKind::Voice`, with per channel pruning keeping only the two highest epochs), skips already pruned epochs below `active - 1`, keeps `tx_text_chains` pruned strictly to `ep == active`, seeds `SenderChainState` only when `is_own_proposal` or when a live confirmation arrives for a fresh post boot unpinned epoch without prior sent history and not unwrapped via an imported backup prekey, and immediately zeroizes the raw `ChannelEpochKey`. Passive channel switching never triggers rotation; the first outgoing message or edit lazily rotates to `ep + 1`.

`apply_signed_epoch_with_mode` checks channel existence and verifies the proposer signature once before buffering into `pending_epochs`, enforces bidirectional hash chains stored in `EPOCH_CHAIN_V6_TABLE` under `fp:<hex>` (keeping `epoch_hashes` and `epoch_prev_hashes` permanently pinned in session RAM while evicting only `epoch_rosters`, and refusing conflicting overwrites inside `save_epoch_records_batch`), and bridges deep gaps top down cleanly using checked epoch math. All local `redb` persistence and purge workers serialize via a panic safe `persist_lock: Arc<Mutex<()>>`. Default Archive Mode persists wrapped epoch secrets to `EPOCH_SECRETS_DPAPI_TABLE` and passes transient freshly unwrapped keys straight into `spawn_blocking` history workers. Strict Ephemeral FS Mode skips all disk writes, purges stored epoch secrets on enable, and locks unavailable historical rows.

## Ratcheted chat, edits, attachments, and voice transport

### Chat encryption and monotonic edits (`e2ee_text.rs`, `chat_ctrl.rs`, `history_ctrl.rs`)
For each member and epoch, `ChannelKeyring` initializes a forward moving symmetric chain via `BLAKE3::derive_key("CesCord-v9-TextChainInit", ...)` and advances steps using keyed BLAKE3 (`Hasher::new_keyed(chain_key)`) with domain bytes `b"msg"` for message keys and `b"next"` for next chain keys. Outgoing writes proactively trigger background epoch rotation at `SOFT_ROTATE_RATCHET_THRESHOLD = 3840` and stop at `MAX_RATCHET_STEPS_PER_EPOCH = 4096`. Receiver chains buffer bounded out of order skips up to `MAX_SKIPPED_RATCHET_KEYS = 64` without retaining prior chain keys.

`EncryptedChatPayload` omits `sender_instance_id`. `PlainChatContent` pads as `u32_le(len) || postcard(PlainChatContent) || zero_pad` to `128` byte multiples and encrypts with `ChaCha20-Poly1305` under `61` byte AAD (`"CCORDT9!"`) binding operation tag (`New` vs `Edit { message_id, edit_revision }`), `target_message_id`, `edit_revision`, `signed_at_unix_ms`, `channel_id`, `epoch`, `sender_id`, and `sender_seq`. Both `Ed25519` and `ML-DSA-65` sign `"CesCord-v9-ChatSenderSig"`. Clients persist observed `(max_edit_rev, max_signed_at_ms)` tuples in bounded `edit_revisions` (`4096` max entries) and `MESSAGE_EDIT_LEDGER_TABLE`. Failed, missing epoch, or tampered `MessageEdited` frames leave existing decrypted messages unmodified; invalid frames emit deduplicated alerts into `equivocation_alerts` (`64` max entries). Live edits derive `edited_at_ms` solely from authenticated `signed_at_unix_ms`.

### Attachments (`e2ee_text.rs`, `text_plane/transfers.rs`, `transfer_ctrl.rs`)
File uploads check a shared server global byte semaphore (`UploadMemoryLease`, default `128 MiB`) prior to buffering, enforce `60` second idle and `15` minute hard upload ceilings (`PendingUpload::is_expired`), cap chunks proportionally (`clamp(4, 512)` based on `ATTACHMENT_CHUNK_SIZE / 2`), charge invalid or unknown chunk errors `2.0` tokens (suppressing reply amplification when exhausted), recheck `CHANNELS_TABLE` inside `store_blob`, seal plaintext under `CCORDATT4` bound to `(channel_id, sender_id)`, and stream via `AttachmentUploadReady` or `AttachmentUploadFailed`. Downloads enforce `2` concurrent streams per connection holding semaphore permits until after `AttachmentDownloadEnd` is queued, cap `sent_bytes <= meta.size_bytes`, and report stalls (`30` second slow timeout) or sanitized denials via `AttachmentDownloadFailed`. Client inline image previews verify raw `PNG` and `JPEG` magic headers inside cross platform `image_guard` before calling `ImageReader::with_format` (`Limits` attached prior to `into_dimensions` with `4096` pixel bounds, `72 MiB` decoder allocation limits, and `2` concurrent decode permits), resizing `DynamicImage` frames to at most `1024` pixels prior to `.into_rgba8()` while moving `Zeroizing<Vec<u8>>` without cloning `8 MiB` buffers, failing closed on decode worker panics instead of caching empty files, expiring stale decrypt or decode entries after `60` seconds, and caching up to `32` items or `32 MiB` in `file_downloads`.

### Voice E2EE and Pure Rust audio DSP (`e2ee_voice.rs`, `codec.rs`, `vad.rs`, `capture.rs`, `jitter.rs`)
Voice datagrams derive sender keys from isolated `VoiceEpochKey` material (`"CesCord-v9-GroupVoiceEpochRoot"`) and seal `VoicePayloadKind` inside `CCORDV6!` AEAD plus strict `Ed25519` (`"CesCord-v6-VoiceSenderSig"`) under outer `CCUDPC2S` / `CCUDPS2C` UDP transport AEAD.

Audio capture and playback use no external C VoIP or codec libraries on Windows (`WASAPI` via `cpal` plus `WinMM` `1` ms timer resolution), while `blake3` retains its built in SIMD and assembly acceleration for throughput:
1. `StreamingResampler` applies a `31` tap Blackman Harris windowed sinc FIR decimator (with half band fast path for `48 kHz -> 24 kHz`, achieving `>45 dB` stopband attenuation at `15 kHz`) paired with a `4` point cubic Hermite interpolator with a `2` sample lookahead seam buffer supporting `+/-0.1%` adaptive clock drift skew (`process_into_with_skew`) and a `15` tap anti imaging post filter.
2. `BiquadHpf` removes sub `85 Hz` rumble with a second order Butterworth filter prior to RMS evaluation, paired with smooth `soft_limit_sample` saturation.
3. Capture (`capture.rs`, `vad.rs`) implements Schmitt trigger hysteresis VAD when voice activated, or bypasses VAD gating in Push to Talk mode while appending a `200 ms` hold tail, `10 ms` raised cosine fade in/fade out (`apply_raised_cosine_fade`), and a terminal `VoicePayloadKind::EndOfSpeech` packet at talk spurts end.
4. `JitterBuffer` (`jitter.rs`) implements `70..400 Hz` zero mean autocorrelation Pitch Overlap Add concealment (`>= 0.45` normalized peak threshold falling back cleanly to fading synthesis), `3 ms` Hann crossfade stitching, gradual gain attenuation after `100 ms` silence or missing packets, smooth recovery fade in, and fill target drift skew telemetry feeding the playback resampler.

## Storage, cross platform relay, and server governance

Servers persist state in `cescord_server_v9.redb` (`SCHEMA_VERSION_CURRENT = 9`), migrating `v2..=v8` databases atomically while adding `USER_SESSIONS_TABLE`, `CHANNEL_BLOBS_TABLE`, `ORPHAN_BLOBS_BY_USER_TABLE` secondary indexes, and the additive `user_prekey_timestamps` table for server controlled prekey grace windows. Windows seals `server_identity.key` strictly with CurrentUser DPAPI (`CCSRVDP9U`, upgrade reading legacy `CCSRVDP8U`, `CCSRVDP8M`, and `CCSRVDP6`) inside files created fail closed with CSPRNG nonces (retrying up to three times only on `ERROR_FILE_EXISTS` without deleting existing files) and owner only protected NTFS SDDL DACLs, then atomically swaps via `MoveFileExW`. Linux enforces `0600` file permissions using randomized `create_new` temporary files with optional `CESCORD_SERVER_KEY_PASSPHRASE` (`CCSRVPW9!`) or raw `CCSRVUX9!` and atomic `rename` with directory sync.

Default server limits enforce `16` concurrent TCP connections per IP (`--max-connections-per-ip`), static UDP port binding via `--udp <ADDR:PORT>` (defaulting to TCP IP port `4243`, fallback `0` under `--fallback-port`), `32 MiB` per user orphan blob quotas, `2 GiB` total blob disk quotas (`--max-blob-disk-mb`), `300` second orphan TTL swept every `60` seconds, `5 MiB` rotating `security_audit.jsonl` logs (`.1`) with lazy reopen and dropped event recovery accounting, `128` bit random invite codes, atomic `MAX_MEMBERS_PER_EPOCH = 128` membership caps, `MAX_SNAPSHOT_GUILDS = 64` and `MAX_GUILD_CHANNELS = 384` (`512` visible channels via three tier active DM prioritization and newest first banned DM fallback), bilateral ban checks in `open_or_create_dm`, `SetUserRole` login guard serialization with authoritative role reloads, `256` user prioritized snapshots (active members first, recent banned users with `signed_prekey: None`), `128` reactor caps with toggle off first and banned or deleted pruning, `BANNED_USERS_TABLE` checks on message writes, `BLAKE3` verification on same size existing blobs, `HashSet` freed blob dedup on channel deletion, Phase 2 rechecks inside `epochs.rs`, sanitized `StorageError::user_message()` and worker join errors across client facing handlers, un nested lock free UDP relay crypto and fan out, and `Role::can_moderate_target` governance. Clients persist trust, vaults, prekey rings, optional Archive Mode cached epochs, strict ephemeral preferences, and edit ledgers inside `client_trust_v8.redb` (`CLIENT_SCHEMA_VERSION = 8`, migrating `v2..=v7 -> v8`). Audio capture and playback explicitly reject unsupported device sample rates outside `8..=96 kHz`, clamp fallback rates to `VOICE_SAMPLE_RATE`, and surface startup errors in UI banners and the Voice and Audio settings tab.
