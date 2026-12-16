# CesCord Protocol and Crypto Specification (`PROTOCOL_VERSION = 7`)

## Framing and wire limits

Length prefixed frames encode via `postcard` using strict deserialization in `crates/proto/src/limits.rs` and `crates/proto/src/codec.rs`:

```text
PROTOCOL_VERSION               = 7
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
MAX_MEMBERS_PER_EPOCH          = 128
MAX_BLOBS_PER_MESSAGE          = 4
MIN_AUDIO_SAMPLE_RATE          = 8000 Hz
MAX_AUDIO_SAMPLE_RATE          = 96000 Hz
MAX_ADPCM_FRAME_BYTES          = 512 B
```

`decode_bounded` verifies non empty payloads within `max_len`, decodes via `postcard::take_from_bytes`, and rejects leftover trailing bytes. Control frame validators verify raw string character and byte bounds before trimming (`check_char_bound`), reject `message_id == 0` in edit frames, check `ed25519_sig.len() == 64` and bounded `mldsa65_sig`, bound download chunks to `ATTACHMENT_DOWNLOAD_CHUNK_SIZE`, cap `AttachmentUploadFailed.reason` and `AttachmentDownloadFailed.reason` to `MAX_REASON_LEN`, and validate PCM sample rates (`8000..=96000`). Golden vector coverage lives in `crates/proto/tests/golden_wire.rs`.

## Transport handshake and directional streams

1. Client sends `ClientHello { version: 7, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates `ML-KEM-768` encapsulation keys, performs `X25519` checking `.was_contributory()`, and runs `ML-KEM-768::Encapsulate` under `handshake_semaphore`.
3. Both endpoints compute `T = BLAKE3::derive_key("CesCord-v5-HybridPQC-Transcript", ...)` binding both versions, random nonces, ephemeral public keys, ciphertext, and server public signing keys.
4. Server signs `T` with cached `Ed25519` and `ML-DSA-65` keys into `ServerHello`.
5. Client derives `composite_identity_fingerprint` (`"CesCord-v5-ServerCompositeIdentity"`), enforces Server TOFU (after pinning newly started local servers prior to TCP connect), verifies both signatures with `verify_strict`, and computes `MS` (`"CesCord-v5-X25519-MLKEM768-MasterSecret"`).
6. Key derivation produces `c2s_tcp_aead_256`, `s2c_tcp_aead_256`, `c2s_udp_voice_aead_256`, `s2c_udp_voice_aead_256`, and `ratchet_rekey_256`.

`EncryptedTcpReader::recv_raw` returns `Zeroizing<Vec<u8>>` to wipe decoded password payloads after validation. `AuthProof` binds user `Ed25519` plus `ML-DSA-65` keys to `T` via `"CesCord-v3-AuthBind"`.

## Group epoch chaining and paced sync

`AuthOk` returns slim channel topology and `active_channel_epochs: Vec<(ChannelId, EpochId)>` without serialized message histories. Clients request epochs and recent history immediately only for the selected active channel while pacing background channel epoch syncs (`200 ms` intervals) and multi channel kick rotations (`350 ms` intervals with rank scaled fallback timers) cleanly inside the server's `TokenBucket(40.0, 15.0/s)`. Failed initial channel loads roll back `loaded_history_channels` safely on `ActionError`.

`RequestChannelEpochs`, `OpenDm`, and `LoadOlderMessages` bound returned epoch slices by byte budget (`2 MiB`, `<= 64` epochs, minimum `1`) and cap historical message payloads cleanly (`1.5 MiB`) so server frames stay comfortably inside both `4 MiB` `OutboundTx` and `9 MiB` `MAX_SERVER_FRAME_LEN` ceilings. When backward gaps exceed a single page (`>256` epochs), `request_next_epoch_page_if_needed` paginates top down from `min_known` using adaptive page sizing (`epoch_bridge_step`) while `ingest_epoch_batch_smart` verifies descending slices (`epochs.iter().rev()`) in place with `O(1)` pending buffer overhead.

`apply_signed_epoch_with_mode` verifies proposer hybrid signatures and bidirectional chain hashes: backward linkage checks `prev_epoch_hash == epoch_hashes[(cid, ep - 1)]` while forward linkage checks `this_hash == epoch_prev_hashes[(cid, ep + 1)]`. Both digests persist inside `EPOCH_CHAIN_V6_TABLE` (`client_trust_v6.redb`) under `fp:<hex>`. Genesis `Epoch 1` refuses `KetuaTongkrongan` exclusions on non DM channels regardless of proposer rank. Reopening an existing DM notifies only the requesting user.

## Chat, attachments, voice, and persistence

### Chat payloads (`e2ee_text.rs`, `chat_ctrl.rs`, `history_ctrl.rs`)
`PlainChatContent` carries `body`, optional `reply_to`, and sender authenticated `reply_preview` (`<= 120` chars). Plaintext bytes encode as `u32_le(len) || postcard(PlainChatContent) || zero_pad` padded to multiples of `CHAT_PADDING_BLOCK_BYTES` (`128`), then seal under `ChaCha20-Poly1305` with sender key `"CesCord-v7-GroupTextSenderKey"` and `57` byte AAD:

```text
"CCORDT7!" || op_tag[1] || target_message_id[8] || channel_id[8] || epoch[8] || sender_id[8] || sender_instance_id[8] || seq[8]
```

`ChatOpContext::New` binds `(op_tag = 0, target_message_id = 0)`, whereas `ChatOpContext::Edit { message_id }` binds `(op_tag = 1, target_message_id = message_id >= 1)`. Both fields also authenticate inside `BLAKE3::derive_key("CesCord-v7-ChatSenderSig", ...)` under dual `Ed25519 + ML-DSA-65` signatures. Live `MessageAdded` rejects rows carrying `edited_at_ms` and validates strict `(msg_id, sender_seq)` monotonicity in `history_seq_ledger`, while `MessageEdited` verifies `ChatOpContext::Edit { message_id }` and queues edits arriving ahead of off thread `HistoryBatchDecrypted` completion. Loaded history verifies in `spawn_blocking` using `New` or `Edit { message_id }` matched to `edited_at_ms` and enforces `history_seq_ledger` ordering on all unedited rows.

### Attachments (`e2ee_text.rs`, `text_plane.rs`, `transfer_ctrl.rs`)
Upload selection uses bounded `File::open` plus `.take(MAX_ATTACHMENT_BYTES + 1)` reads, seals plaintext with `CCORDATT4` AEAD bound to `(channel_id, sender_id)`, and gates chunk streaming per transfer through `AttachmentUploadReady` and `AttachmentUploadFailed`. Server downloads verify multi channel ACL membership and streaming `BLAKE3` integrity in `blobs.rs`, then stream `AttachmentDownloadStart`, `64 KiB` `AttachmentDownloadChunk` frames, and `AttachmentDownloadEnd` inside a bounded per connection spawned task (`<= 2` concurrent transfers) under a `2 MiB` `send_bulk` queue watermark, releasing the semaphore permit immediately before `AttachmentDownloadEnd` and reporting any denial, throttle, or `30` second slow stream abort via `AttachmentDownloadFailed { hash, reason }`. Clients run a two slot download scheduler (`download_queue`) with `15` second failure cooldowns, `60` second TTL cleanup, `decrypting_attachments` save tracking, off thread AEAD decryption and guarded image decoding, and local RAM (`file_downloads`) texture redecoding after GPU cache eviction.

### Voice E2EE (`e2ee_voice.rs`, `voice_client.rs`)
Inner packets derive keys via `"CesCord-v6-GroupVoiceSenderKey"`, seal with `CCORDV6!`, and append a `64` byte strict `Ed25519` signature computed over `"CesCord-v6-VoiceSenderSig"`. `SharedVoiceCrypto::open_incoming` checks `check_replay_map`, verifies `Ed25519` plus AEAD via `open_voice_e2ee_stateless`, and commits `commit_replay_map` (`4` instances per sender epoch) only after authentication passes. Outer UDP transport datagrams remain protected by `CCUDPC2S` and `CCUDPS2C`.

### Windows storage and Safety Numbers
`compute_safety_number` produces twelve 5 digit groups using `"CesCord-v5-SafetyNumber-XOF"` rejection sampling. Both binaries enforce `#[cfg(not(windows))] compile_error!`. Servers store state in `cescord_server_v7.redb` (`SCHEMA_VERSION_CURRENT = 7`) alongside Windows DPAPI sealed `server_identity.key` (`CCSRVDP6`) replaced atomically via `MoveFileExW`, automatically migrating `v2` through `v6` databases (preserving existing `v6` hash chained epochs alongside credentials, bans, topology, and system notices while clearing pre `v7` ciphertexts). Client stores reside in `client_trust_v6.redb` (`CLIENT_SCHEMA_VERSION = 6`).
