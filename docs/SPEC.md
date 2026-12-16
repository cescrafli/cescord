# CesCord Protocol and Crypto Specification (`PROTOCOL_VERSION = 6`)

## Framing and wire limits

Length prefixed frames encode via `postcard` using strict deserialization in `crates/proto/src/limits.rs` and `crates/proto/src/codec.rs`:

```text
PROTOCOL_VERSION               = 6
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
MAX_USERNAME_LEN               = 24 B
MAX_DISPLAY_NAME_LEN           = 32 B
MAX_PASSWORD_LEN               = 128 B
MAX_MEMBERS_PER_EPOCH          = 128
MAX_BLOBS_PER_MESSAGE          = 4
MIN_AUDIO_SAMPLE_RATE          = 8000 Hz
MAX_AUDIO_SAMPLE_RATE          = 96000 Hz
MAX_ADPCM_FRAME_BYTES          = 512 B
```

`decode_bounded` verifies non empty payloads within `max_len`, decodes via `postcard::take_from_bytes`, and rejects leftover trailing bytes. Control frame validators verify raw string character and byte bounds before trimming (`check_char_bound`), check `ed25519_sig.len() == 64` and bounded `mldsa65_sig`, bound download chunks to `ATTACHMENT_DOWNLOAD_CHUNK_SIZE`, and validate PCM sample rates (`8000..=96000`). Golden vector coverage lives in `crates/proto/tests/golden_wire.rs`.

## Transport handshake and directional streams

1. Client sends `ClientHello { version: 6, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates `ML-KEM-768` encapsulation keys, performs `X25519` checking `.was_contributory()`, and runs `ML-KEM-768::Encapsulate` under `handshake_semaphore`.
3. Both endpoints compute `T = BLAKE3::derive_key("CesCord-v5-HybridPQC-Transcript", ...)` binding both versions, random nonces, ephemeral public keys, ciphertext, and server public signing keys.
4. Server signs `T` with cached `Ed25519` and `ML-DSA-65` keys into `ServerHello`.
5. Client derives `composite_identity_fingerprint` (`"CesCord-v5-ServerCompositeIdentity"`), enforces Server TOFU, verifies both signatures with `verify_strict`, and computes `MS` (`"CesCord-v5-X25519-MLKEM768-MasterSecret"`).
6. Key derivation produces `c2s_tcp_aead_256`, `s2c_tcp_aead_256`, `c2s_udp_voice_aead_256`, `s2c_udp_voice_aead_256`, and `ratchet_rekey_256`.

`EncryptedTcpReader::recv_raw` returns `Zeroizing<Vec<u8>>` to wipe decoded password payloads after validation. `AuthProof` binds user `Ed25519` plus `ML-DSA-65` keys to `T` via `"CesCord-v3-AuthBind"`.

## Group epoch chaining and slim snapshots

`AuthOk` returns slim channel topology and `active_channel_epochs: Vec<(ChannelId, EpochId)>` without serialized message histories, ensuring login snapshots stay well below `MAX_SERVER_FRAME_LEN` regardless of member or channel count. Clients pull initial and older channel messages on demand via `LoadOlderMessages` and fetch epoch pages via `RequestChannelEpochs` bounded by `2 MiB` per reply (`<= 64` epochs, minimum `1` epoch). When pending epochs remain unbridged across longer offline spans or historical jumps, `request_next_epoch_page_if_needed` continues pagination until contiguous verification succeeds.

`apply_signed_epoch_with_mode` verifies proposer hybrid signatures and bidirectional chain hashes: backward linkage checks `prev_epoch_hash == epoch_hashes[(cid, ep - 1)]` while forward linkage checks `this_hash == epoch_prev_hashes[(cid, ep + 1)]`. Both hashes persist in `EPOCH_CHAIN_V6_TABLE` inside `client_trust_v6.redb` under `fp:<hex>`; upon restart, persisted hashes verify incoming epochs while still rehydrating unwrapped `ChannelEpochKey` entries into `keyring` and `epoch_rosters`. During genesis `Epoch 1`, non DM channels forbid locking out any active `KetuaTongkrongan` regardless of proposer role.

## Chat, attachments, voice, and Safety Numbers

### Chat payloads (`e2ee_text.rs`, `chat_ctrl.rs`)
Plaintext bytes encode as `u32_le(len) || postcard(PlainChatContent) || zero_pad` padded to multiples of `CHAT_PADDING_BLOCK_BYTES` (`128`), then seal under `ChaCha20-Poly1305` with sender key `"CesCord-v6-GroupTextSenderKey"` and `48` byte AAD `"CCORDT6!" || channel_id || epoch || sender_id || sender_instance_id || seq`. `seal_chat_payload` appends hybrid sender signatures (`ed25519_sig`, `mldsa65_sig`) computed over `BLAKE3::derive_key("CesCord-v6-ChatSenderSig", ...)`. Live frames check read only `check_text_replay`, verify signatures and AEAD before committing `commit_text_replay` (`MAX_INSTANCES_PER_SENDER_EPOCH = 4`). Loaded history (`OlderMessages` and `DmOpened`) routes cleanly through `pending_history_raw` and `spawn_blocking` off thread batch verification via `open_chat_payload_stateless`, preserving composer drafts whenever immediate encryption fails.

### Attachments (`e2ee_text.rs`, `text_plane.rs`, `transfer_ctrl.rs`)
File selection checks file size bounds via metadata before allocating heap memory, seals plaintext with `CCORDATT4` AEAD bound to `(channel_id, sender_id)`, and streams `32 KiB` chunks across `upload_tx`. Downloads verify multi channel ACL membership and streaming `BLAKE3` integrity in `blobs.rs`, then stream `AttachmentDownloadStart`, `64 KiB` `AttachmentDownloadChunk` frames, and `AttachmentDownloadEnd` inside a bounded per connection spawned task (`<= 2` concurrent transfers) respecting a `2 MiB` `send_bulk` queue watermark without interrupting TCP heartbeats or evicting slower connections. Clients reject unsolicited download starts, cap `inflight_downloads` at `8`, and expire stalled transfers after `60` seconds.

### Voice E2EE (`e2ee_voice.rs`, `voice_client.rs`)
Inner packets derive keys via `"CesCord-v6-GroupVoiceSenderKey"`, seal with `CCORDV6!`, and append a `64` byte strict `Ed25519` signature computed over `"CesCord-v6-VoiceSenderSig"`. `SharedVoiceCrypto::open_incoming` checks `check_replay_map`, verifies `Ed25519` plus AEAD via `open_voice_e2ee_stateless`, and commits `commit_replay_map` (`4` instances per sender epoch) only after authentication passes. Outer UDP transport datagrams remain protected by `CCUDPC2S` and `CCUDPS2C`.

### Persistence and Safety Numbers
`compute_safety_number` produces twelve 5 digit groups using `"CesCord-v5-SafetyNumber-XOF"` rejection sampling. Servers store state in `cescord_server_v6.redb` (`SCHEMA_VERSION_CURRENT = 6`) alongside Windows DPAPI sealed `server_identity.key` (`CCSRVDP6`) written atomically via `MoveFileExW` or Unix `0o600` seed files, automatically migrating `v2` through `v5` schemas while preserving user credentials, roles, bans, sessions, topology, and system notices. Client trust stores use `client_trust_v6.redb` (`CLIENT_SCHEMA_VERSION = 6`).
