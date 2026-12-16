# CesCord Security Model

CesCord targets Windows desktop systems and encrypts text chat, file attachments, and voice audio end to end using classical algorithms paired with NIST post quantum primitives (`X25519` alongside `ML-KEM-768` from FIPS 203, and `Ed25519` alongside `ML-DSA-65` from FIPS 204).

## Network attackers

Traffic travels over an ephemeral `X25519` plus `ML-KEM-768` key exchange (`ClientHello` and `ServerHello`, protocol version `6`), preserving session confidentiality if either primitive holds. Servers sign the transcript digest (`CesCord-v5-HybridPQC-Transcript`) with cached `Ed25519` and `ML-DSA-65` keys verified strictly via `verify_strict`, while clients pin that server composite fingerprint under Server TOFU (`trusted_servers`).

Client registration, login, and token resume proofs sign the active session `transcript_hash` via `CesCord-v3-AuthBind`. Symmetric ciphers remain isolated by traffic direction across TCP (`c2s_tcp_aead_256` and `s2c_tcp_aead_256`) and UDP (`UdpVoiceSender` and `UdpVoiceReceiver` tagged with `CCUDPC2S` and `CCUDPS2C`). Server UDP handlers validate transport AEAD before recording peer socket addresses, blocking reflection and outsider packet injection.

## Compromised server disk or passive relay

Someone holding `cescord_server_v6.redb`, `attachments/*.bin`, DPAPI sealed blobs, or passive relay logs still lacks epoch keys, client identity keys, plaintexts, voice audio, and file keys. Each client connection picks a CSPRNG `sender_instance_id` (`ChannelKeyring::new`) with overflow checked `u64` counters (`checked_add`), avoiding `(key, nonce)` collisions across reconnects. Incoming UDP reads into `Zeroizing<Vec<u8>>` wipe plaintext login credentials from server heap immediately after frame decoding.

Text messages pad payloads to `128` byte multiples before encryption under `CCORDT6!`, and carry per message `Ed25519` plus `ML-DSA-65` sender signatures (`CesCord-v6-ChatSenderSig`). Voice frames carry strict `Ed25519` sender signatures (`CesCord-v6-VoiceSenderSig`) under `CCORDV6!`. Every incoming packet verifies both sender signature and AEAD BEFORE allocating or updating replay map state (`MAX_INSTANCES_PER_SENDER_EPOCH = 4`).

Attachments seal bytes with `CCORDATT4` AEAD authenticated data bound to `(channel_id, sender_id)`. `BLOB_CHANNELS_TABLE` isolates download permissions per room, while clients read filenames and MIME types solely from the encrypted message payload. Passwords use salted `Argon2id` PHC hashes with uniform login failures preventing username or password oracle leaks, and server long term keys in `server_identity.key` are sealed with Windows DPAPI (`CCSRVDP6`).

## Equivocating or malicious server

Every group epoch proposal commits to `prev_epoch_hash = group_proposal_hash(prev_proposal)`. Clients store both `prev_epoch_hash` and `this_hash` inside `EPOCH_CHAIN_V6_TABLE` (`client_trust_v6.redb`) scoped strictly under `fp:<hex>`. During live operation and when paging `OlderMessages`, `apply_signed_epoch_with_mode` enforces bidirectional forward and backward hash chain checks (`ep - 1` backward and `ep + 1` forward), blocking forged historical injections.

Rotations validate duplicate free recipient rosters, reject genesis `KetuaTongkrongan` exclusions even from `Hansip` accounts, and verify proposer signatures in a `redb` read transaction before taking the global write lock. Only `KetuaTongkrongan` can unban accounts (`UnbanUser`) or delete `SystemNotice` and higher rank posts. Following a kick, all active clients advance `min_live_epoch` immediately, elect a prioritized rotator (`Owner` then `Hansip` then `Warga`), and arm a 3 second fallback timer so dropped rotators never freeze channels.

Limitation disclosure: group `ChannelEpochKey` wrapping in protocol `v6` encapsulates directly to members' long term static `X25519` and `ML-KEM-768` public keys rather than rotated one time prekeys. While live per sender signatures block group member or malicious server impersonation, compromising a member's static long term private key together with historical server epoch envelopes remains capable of unwrapping recorded epoch secrets from prior rooms.

## Local device protection

Client databases reside at `%LOCALAPPDATA%\CesCord\cescord_data\client\client_trust_v6.redb` and server secrets reside sealed under DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`). Identity key vaults encrypt seeds using `Argon2id` and `ChaCha20-Poly1305` storing cost fields inside `EncryptedIdentityVault`, while auto resume secrets (`sealed_token`, `sealed_auto_key`) encrypt via `CesCord-Client-DPAPI-v5`.

## Denial of service protections and metadata boundaries

Protocol codecs apply length caps on raw un trimmed input strings, reject trailing bytes, enforce outbound server frame queues capped at `4 MiB` (`MAX_CONN_OUTBOUND_BYTES`), stream blob downloads in `64 KiB` chunks over verified streaming BLAKE3 reads, cap simultaneous preauth handshakes via `handshake_semaphore`, cap `argon2_semaphore`, reset broken upload chunks cleanly, index UDP forwarding targets by room, and evict idle rate limit buckets without clearing active flood limits.

The server still observes metadata including socket IP addresses, usernames, channel rosters, DM pair IDs, timestamps, typing notifications, voice presence, and padded ciphertext buckets. `MessageBody::SystemNotice` frames are server originated notices (`sender_id == 0`). Unlocked Windows memory remains exposed to same session malware, and deleting local client databases without a password makes prior encrypted history unrecoverable.

## Verification

Unit, lifecycle migration (`v2..=v5 -> v6`), DPAPI key upgrade, 8 MiB streaming, epoch equivocation, and DoS suites execute under `cargo test --workspace`, headless GUI and 0 soundcard regression checks run in `cescord-client`, release policy (`no LICENSE`, no wildcard versions) runs locally alongside `cargo-deny` in Windows CI, live hardware checks run via `--features smoke-test -- --smoke-test-windows`, and all five targets run directly under `fuzz/`.
