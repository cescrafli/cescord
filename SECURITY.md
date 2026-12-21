# CesCord Security Model

CesCord protects text messages, replies, attachments, and voice audio end to end by combining classical primitives with NIST post quantum standards (`X25519` paired with `ML-KEM-768` from FIPS 203, and `Ed25519` paired with `ML-DSA-65` from FIPS 204). The desktop client (`cescord` and `cescord-client-core`) targets Windows exclusively, while `cescord-proto`, `cescord-crypto`, and `cescord-server` support both Windows and Linux.

## Network adversaries

Control and chat sessions negotiate ephemeral `X25519` plus `ML-KEM-768` transport keys (`ClientHello` and `ServerHello`, `PROTOCOL_VERSION = 9`), maintaining secrecy as long as either primitive remains unbroken. Servers sign the transcript digest (`CesCord-v5-HybridPQC-Transcript`) with cached `Ed25519` and `ML-DSA-65` keys verified via `verify_strict`, while clients enforce Server TOFU pinning in `TRUSTED_SERVERS_TABLE`. Local host launches pin their own server composite fingerprint before TCP dialing completes.

Authentication proofs bind user identity signatures to the session transcript via `CesCord-v3-AuthBind`. TCP traffic uses independent send and receive ciphers (`c2s_tcp_aead_256` and `s2c_tcp_aead_256`), and UDP voice datagrams use separate directional ciphers (`CCUDPC2S` and `CCUDPS2C`). Dedicated `rekey_bucket` scheduling keeps TCP transport rekeys exempt from chat rate limit throttling so sender and receiver cipher epochs never desynchronize. Server UDP paths verify transport AEAD tags prior to recording client endpoints, and `JoinVoice` plus channel deletion hold `udp_rooms` write locks atomically to prevent stale room routing races.

## Compromised server disk, passive relays, and static identity compromise

A party possessing `cescord_server_v9.redb`, encrypted `attachments/*.bin` blobs, sealed identity vaults, or passive packet logs still cannot read messages, voice audio, or uploaded files. Even if an attacker compromises a member's long term static identity keys alongside historical server epoch proposals, past and future epochs encrypted after a prekey retirement grace window remain unrecoverable because `ChannelEpochKey` secrets encapsulate to each recipient's rotating `HybridSignedPrekeySecret` (`X25519 + ML-KEM-768`) rather than static identity keys alone.

Signed prekeys rotate automatically every `7` days (`PREKEY_AUTO_ROTATE_MS`) or on manual user action via `PublishSignedPrekey`. Superseded prekeys stay sealed during a single generation `24` hour overlap grace window (`PREKEY_GRACE_MS`) before permanent zeroization and deletion. Clients reconcile their active local prekey identifier against server bundles on every `AuthOk` and retry publishing every `5` seconds until `PeerBundleUpdated` confirms receipt.

CesCord intentionally enforces a one account per device model to eliminate multi device prekey races and epoch lockouts. Moving an account to a new PC uses an Argon2id encrypted `.cescord-id` backup file (`CCIDBKP9`) carrying both the `160` byte identity seed and the `112` byte active signed prekey secret.

## Dual mode forward secrecy and RAM hygiene

`ChannelKeyring` enforces true intra epoch RAM forward secrecy. Immediately after `install_epoch` seeds per member `ReceiverChainState` ratchets and derives an isolated `VoiceEpochKey`, the raw `ChannelEpochKey` root is zeroized and dropped; it is never kept in `ActiveSession` memory. Each member's live symmetric text ratchet steps forward with keyed BLAKE3 (`b"msg"` and `b"next"`) overwriting prior chain keys immediately, bounding out of order skips to `MAX_SKIPPED_RATCHET_KEYS = 64`, softly rotating at `3840` steps, and hard stopping at `4096` steps.

To prevent cross restart nonce reuse without persisting sequence counters, cold hydrated epochs arriving from `ChannelEpochs` or `OlderMessages` pass `my_live_uid = None` so `ChannelKeyring` omits `SenderChainState`. The first outgoing message after restart automatically rotates to `ep + 1` with a fresh sender chain.

Users choose between two explicit history modes on the client:

1. Archive Mode (default) caches wrapped epoch secrets in `EPOCH_SECRETS_DPAPI_TABLE` sealed by Windows DPAPI so scrolling `OlderMessages` continues to decrypt historical chats. Raw secrets are lazily loaded ONLY inside short lived `spawn_blocking` workers for the referenced `(channel_id, epoch_id)` pairs and zeroized when decryption finishes. No raw epoch root persists in `ActiveSession` RAM.
2. Strict Ephemeral FS Mode disables all writes to `EPOCH_SECRETS_DPAPI_TABLE`, purges existing cached epoch secrets on enable, and locks historical messages whose keys are no longer live in memory.

Text payloads drop `sender_instance_id` on the wire, pad `PlainChatContent` (including sender signed `reply_preview` quotes up to `120` chars) to `128` byte boundaries under `61` byte `CCORDT9!` associated data, and attach dual `Ed25519 + ML-DSA-65` signatures (`CesCord-v9-ChatSenderSig`). Payloads bind operation type (`New` vs `Edit { message_id, edit_revision }`) alongside `edit_revision` and `signed_at_unix_ms`. Unauthenticated, missing epoch, or tampered `MessageEdited` frames never mutate an already decrypted message; rejected edits are recorded inside the bounded deduplicated equivocation alert list instead. Attachments seal plaintext with `CCORDATT4` bound to `(channel_id, sender_id)`, and voice payloads seal audio frames under `CCORDV6!` signed with strict `Ed25519` (`CesCord-v6-VoiceSenderSig`).

## Equivocating or malicious servers

Epoch proposals chain cryptographically to `prev_epoch_hash` inside `EPOCH_CHAIN_V6_TABLE` scoped strictly by server fingerprint (`fp:<hex>`). Bidirectional verification rejects forked branches and rewritten history, while top down historical bridging (`ingest_epoch_batch_smart` with safe checked subtraction bounds and adaptive page sizing) crosses arbitrary gaps without exhausting bounded pending queues. Edits and `OlderMessages` pages are verified against persisted `(max_edit_rev, max_signed_at_ms)` tuples in `MESSAGE_EDIT_LEDGER_TABLE`, and unedited `New` history rows must strictly advance `(MessageId, sender_seq)` inside the bounded `history_seq_ledger` (`128` outer keys).

Access control rejects open registrations after bootstrap unless a valid `128` bit server invite code is supplied (or `--allow-open-registration` is enabled), enforces atomic `128` active member limits across registration and unbans, preserves Owner genesis keys against kicks, re verifies live channel existence and proposer role inside Phase 2 write transactions (`epochs.rs`), exempts migrated `signed_prekey: None` accounts during Genesis Epoch 1 creation, and paces multi room sync and kick rotations cleanly under server token buckets.

## Local device storage and boundaries

Client trust databases (`client_trust_v8.redb`) reside under `%LOCALAPPDATA%\CesCord\cescord_data\client` (or `CESCORD_DATA_DIR`), sealing identity prekey rings (`PREKEY_RING_DPAPI_TABLE`), optional Archive Mode cached epoch secrets (`EPOCH_SECRETS_DPAPI_TABLE`), session tokens (`SecretToken`), and auto unlock keys under Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`). Password buffers clear only upon `AuthOk`, `logout()`, or `Drop`, and cached attachment keys zeroize on eviction.

Server keys eliminate the legacy `--dpapi-local-machine` flag. On Windows, `server_identity.key` seals strictly under CurrentUser DPAPI (`CCSRVDP9U`) inside a file created with a protected owner only NTFS SDDL DACL (`D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)`) and atomically swapped via `MoveFileExW`. On Linux, `server_identity.key` enforces `0600` permissions, supports passphrase sealing via `CESCORD_SERVER_KEY_PASSPHRASE` (`CCSRVPW9!`) or raw `CCSRVUX9!` fallback, and atomically swaps via `rename` plus parent directory sync. Release desktop builds resolve `cescord-server.exe` strictly in the executable directory to prevent parent directory binary planting.

Active unlocked endpoints still carry live symmetric chain keys in process memory on the same signed in Windows user account. The relay server continues to observe metadata such as socket IP addresses, usernames, channel rosters, invite attempts, message timestamps, typing indicators, voice occupancy, and `128` byte padded message buckets.

## Denial of service defenses

Bounded wire codecs reject oversized inputs before trimming and disallow trailing bytes. Server admission limits each source IP to `16` concurrent TCP connections (`--max-connections-per-ip`), applies `preauth_dur` across handshake frames and timed `argon2_semaphore` acquisition, caps total upload memory (`UploadMemoryLease`, default `128 MiB`), caps per user orphan blobs (`32 MiB`) and total blob disk usage (`--max-blob-disk-mb`, default `2048 MiB`), expires abandoned uploads after `60` seconds idle or `15` minutes total ceiling, runs orphan blob sweeps every `60` seconds, caps `RequestChannelEpochs` and `LoadOlderMessages` responses at `2 MiB` and `1.5 MiB`, caps per connection outbound backlog at `4 MiB`, holds download semaphore permits past `AttachmentDownloadEnd`, uses non blocking UDP `try_send_to`, and rotates `security_audit.jsonl` at `5 MiB` with dropped event recovery accounting. On the client, `ScopedActionError` isolates channel failures and restores composer draft backups whenever epoch creation fails.

## Verification

Workspace tests across all five crates verify `v2..=v8` server and `v2..=v7` client migrations, CurrentUser DPAPI and Linux `0600` key protection, per IP connection caps, static UDP binding, atomic voice channel deletion, orphan blob quotas, audit `.1` rotation, `128` member registration caps, `128` bit invite codes, Genesis Epoch 1 exemption for migrated prekeyless accounts, `.cescord-id` export and import tamper rejection, `ChannelKeyring` true RAM forward secrecy and Strict Ephemeral FS Mode, malicious `MessageEdited` immutability with `u64::MAX` timestamps, cold hydrated post restart auto rotation, Hermite `10 ms` chunk seam continuity, `31` tap FIR stopband attenuation, Pitch Overlap Add PLC, headless UI rendering, and `supply_chain_policy` checks alongside configured `deny.toml` policies and standalone fuzzer suites (`fuzz/`).
