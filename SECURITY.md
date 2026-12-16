# CesCord Security Model

CesCord encrypts text chat, file attachments, and voice audio end to end using classical algorithms paired with NIST post quantum primitives (`X25519` alongside `ML-KEM-768` from FIPS 203, and `Ed25519` alongside `ML-DSA-65` from FIPS 204). Desktop builds target Windows while `cescord-server` compiles on both Windows and Unix systems.

## Network attackers

Traffic travels over an ephemeral `X25519` plus `ML-KEM-768` key exchange (`ClientHello` and `ServerHello`, protocol version `6`), preserving session confidentiality if either primitive holds. Servers sign the transcript digest (`CesCord-v5-HybridPQC-Transcript`) with cached `Ed25519` and `ML-DSA-65` keys verified strictly via `verify_strict`, while clients pin that server composite fingerprint under Server TOFU (`TRUSTED_SERVERS_TABLE`).

Client registration, login, and token resume proofs sign the active session `transcript_hash` via `CesCord-v3-AuthBind`. Symmetric ciphers remain isolated by traffic direction across TCP (`c2s_tcp_aead_256` and `s2c_tcp_aead_256`) and UDP (`UdpVoiceSender` and `UdpVoiceReceiver` tagged with `CCUDPC2S` and `CCUDPS2C`). Server UDP handlers validate transport AEAD before recording peer socket addresses, blocking reflection and outsider packet injection.

## Compromised server disk or passive relay

Someone holding `cescord_server_v6.redb`, `attachments/*.bin`, sealed identity blobs, or passive relay logs still lacks epoch keys, client identity keys, plaintexts, voice audio, and file keys. Each client connection picks a CSPRNG `sender_instance_id` (`ChannelKeyring::new`) with overflow checked `u64` counters (`checked_add`), avoiding `(key, nonce)` collisions across reconnects. Incoming TCP reads into `Zeroizing<Vec<u8>>` wipe plaintext login credentials from server heap immediately after frame decoding, and `HybridUserIdentity` stores expanded private matrices in exclusively owned `Box` fields that zeroize immediately upon drop.

Text messages pad payloads to `128` byte multiples before encryption under `CCORDT6!`, and carry per message `Ed25519` plus `ML-DSA-65` sender signatures (`CesCord-v6-ChatSenderSig`). Voice frames carry strict `Ed25519` sender signatures (`CesCord-v6-VoiceSenderSig`) under `CCORDV6!`. Every incoming live packet verifies both sender signature and AEAD before allocating or updating replay map state (`MAX_INSTANCES_PER_SENDER_EPOCH = 4`). Loaded history separates into `pending_history_raw` and verifies signatures off the UI thread without poisoning live replay windows.

Attachments seal bytes with `CCORDATT4` AEAD authenticated data bound to `(channel_id, sender_id)`. `BLOB_CHANNELS_TABLE` isolates download permissions per room, while clients read filenames and MIME types solely from the encrypted message payload. Passwords use salted `Argon2id` PHC hashes with uniform login failures preventing username or password oracle leaks. On Windows, `server_identity.key` is sealed with DPAPI (`CCSRVDP6`) and replaced atomically via `MoveFileExW` (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`); on Unix hosts the server stores keys atomically with strict `0o600` file permissions.

## Equivocating or malicious server

Every group epoch proposal commits to `prev_epoch_hash = group_proposal_hash(prev_proposal)`. Clients store both `prev_epoch_hash` and `this_hash` inside `EPOCH_CHAIN_V6_TABLE` (`client_trust_v6.redb`) scoped strictly under `fp:<hex>`, while still validating and rehydrating local keyring secrets from verified server chains on restart. During live operation and when paging `OlderMessages`, `apply_signed_epoch_with_mode` enforces bidirectional forward and backward hash chain checks (`ep - 1` backward and `ep + 1` forward), blocking forged historical injections. Multi page `RequestChannelEpochs` continuation handles arbitrarily long offline gaps safely.

Rotations validate duplicate free recipient rosters, reject genesis `KetuaTongkrongan` exclusions even from `Hansip` accounts, and verify proposer signatures in a `redb` read transaction before taking the global write lock. Only `KetuaTongkrongan` can unban accounts (`UnbanUser`) or delete `SystemNotice` and higher rank posts. Following a kick, all active clients advance `min_live_epoch` across open and known server channels immediately, elect a prioritized rotator (`Owner` then `Hansip` then `Warga`), and arm a 3 second fallback timer selecting the highest ranked remaining candidate cleanly.

Limitation disclosure: group `ChannelEpochKey` wrapping in protocol `v6` encapsulates directly to members' long term static `X25519` and `ML-KEM-768` public keys rather than rotated one time prekeys. While live per sender signatures block group member or malicious server impersonation, compromising a member's static long term private key together with historical server epoch envelopes remains capable of unwrapping recorded epoch secrets from prior rooms.

## Local device protection

Client databases reside at `%LOCALAPPDATA%\CesCord\cescord_data\client\client_trust_v6.redb` and client secrets reside sealed under Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`). Identity key vaults encrypt seeds under `fp:<hex>` isolation using `Argon2id` and `ChaCha20-Poly1305` with persisted cost fields inside `EncryptedIdentityVault`, falling back to legacy address keys only when `TRUSTED_SERVERS_TABLE` does not pin a conflicting server identity. Auto resume secrets (`sealed_token`, `sealed_auto_key`) encrypt via `CesCord-Client-DPAPI-v5`.

## Denial of service protections and metadata boundaries

Protocol codecs apply length caps on raw un trimmed input strings, reject trailing bytes, and bound message sizes. Outbound server queues enforce a `4 MiB` byte limit (`MAX_CONN_OUTBOUND_BYTES`), limit `RequestChannelEpochs` responses to `2 MiB` pages (`<= 64` epochs), and stream `64 KiB` attachment downloads asynchronously in spawned tasks (`<= 2` concurrent per connection) under a `2 MiB` `send_bulk` watermark so slower clients are never evicted while ping and chat remain responsive. Clients reject unrequested `AttachmentDownloadStart` frames, cap `inflight_downloads` to `8` entries with `60` second TTL eviction, and validate picked upload file sizes via metadata before reading bytes.

The server still observes metadata including socket IP addresses, usernames, channel rosters, DM pair IDs, timestamps, typing notifications, voice presence, and padded ciphertext buckets. `MessageBody::SystemNotice` frames are server originated notices (`sender_id == 0`). Unlocked memory remains exposed to same session malware, and deleting local client databases without a password makes prior encrypted history unrecoverable.

## Verification

Unit, lifecycle migration (`v2..=v5 -> v6`), DPAPI and `MoveFileExW` atomic overwrite, 8 MiB concurrent streaming, >64 epoch offline multi page sync, kick fallback, and DoS suites run under `cargo test --workspace`. Headless GUI and 0 soundcard regression tests run in `cescord-client`, repository supply chain policy and `cargo-deny` (`publish = false`, `allow-wildcard-paths = true`, zero `LICENSE` files) guard dependency hygiene, micro benchmarks measure crypto and 20 ms audio latency, live hardware checks run via `--features smoke-test -- --smoke-test-windows`, and all five fuzzers share deterministic seeds matching target fixtures under `fuzz/`.
