# CesCord

CesCord is a local first text chat and voice application built purely in Rust for Windows (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`). Text messages, reply quotes, file attachments, and voice audio stay end to end encrypted with hybrid classical and NIST post quantum cryptography (`X25519` paired with `ML-KEM-768`, and `Ed25519` paired with `ML-DSA-65`).

## Architecture overview

The diagram below traces the Windows desktop client, local or LAN relay server, DPAPI sealed storage, and pure Rust audio pipeline.

```mermaid
flowchart LR
    subgraph Client["cescord (Windows Desktop App)"]
        UI["egui / eframe OpenGL UI"]
        Core["cescord-client-core (Controllers, Prekeys, Ratchet, Trust DB)"]
        NetTCP["TCP Control & Chat Transport"]
        NetUDP["UDP Voice Transport"]
        Audio["VoiceAudioSink -> Mixer -> WASAPI"]
    end

    subgraph Security["Hybrid Crypto & Windows Storage"]
        PQ["X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65"]
        DPAPI["Windows DPAPI + MoveFileExW + redb"]
    end

    subgraph Server["cescord-server (Local or LAN Relay)"]
        Relay["TCP Plane + Room Indexed UDP Forwarder"]
        Store["cescord_server_v8.redb + Encrypted Blobs"]
    end

    UI <-->|"WakeupSlot + State"| Core
    Core --- PQ
    Core --- DPAPI
    Core <--> NetTCP
    NetTCP <-->|"ChaCha20-Poly1305"| Relay
    Relay <-->|"ChaCha20-Poly1305"| NetUDP
    NetUDP -->|"Direct bypass"| Audio
    Relay <--> Store
```

## Workspace layout

The repository contains five private workspace crates (`publish = false`) plus a standalone fuzzing crate under `fuzz`, with All Rights Reserved and no external license file:

1. `crates/proto` (`cescord-proto`) defines the `v8` wire protocol (`PROTOCOL_VERSION = 8`), `SignedPrekeyBundle` and `WrappedMemberKey` with prekey identifiers, bounded symmetric ratchet constants (`MAX_RATCHET_STEPS_PER_EPOCH = 4096`, `SOFT_ROTATE_RATCHET_THRESHOLD = 3840`), `EncryptedChatPayload` carrying sender signed `edit_revision` and `signed_at_unix_ms`, `ZeroizeOnDrop` attachment key secrets, `SecretToken` credential wrappers, `VoicePayloadKind::EndOfSpeech`, `ScopedActionError`, invite code and ban list control frames, and `Role::can_moderate_target` hierarchy checks enforced strictly through `postcard::take_from_bytes`.
2. `crates/crypto` (`cescord-crypto`) implements the hybrid transport handshake, strict `Ed25519` verification, directional TCP and UDP AEAD streams, `HybridSignedPrekeySecret` generation and verification, single pass `VerifiedEpochProposal` validation, forward secure group epoch wrapping onto peer rotating prekeys, bounded per sender BLAKE3 symmetric text ratchets, `ChatOpContext` domain separation (`New` vs `Edit { message_id, edit_revision }`), and zeroized stack secrets.
3. `crates/server` (`cescord-server`) runs the local or LAN Windows relay server sealed by user or machine scoped Windows DPAPI (`CCSRVDP8U` or `CCSRVDP8M` via `--dpapi-local-machine`) and atomic `MoveFileExW` replacement (`cescord_server_v8.redb` migrating cleanly across `v2..=v7`), `128` bit random server invite codes (`--invite-code` and `--allow-open-registration`), active `128` member caps across registration and unbans, dedicated `RekeyNotice` rate limit isolation, global `UploadMemoryLease` caps (`--max-upload-ram-mb`, default `128 MiB`) with `30` second orphan cleanup ticks, backpressure safe download tasks holding semaphore permits past `AttachmentDownloadEnd`, `ScopedActionError` routing, and `JSONL` security audit logs (`security_audit.jsonl`).
4. `crates/client-core` (`cescord-client-core`) houses Windows controllers, storage, networking, and pure Rust audio DSP: `client_trust_v7.redb` (`PREKEY_RING_DPAPI_TABLE` with `7` day auto rotation and `24` hour grace purge, `EPOCH_SECRETS_DPAPI_TABLE`, and `MESSAGE_EDIT_LEDGER_TABLE` anti rollback protection), proactive ratchet rotation, `Purge Local Epoch Cache`, sibling constrained release binary lookup with `KILL_ON_JOB_CLOSE` Job Object ownership, and a pure Rust audio pipeline featuring a `31` tap Blackman Harris FIR decimator, cubic Hermite adaptive drift skew (`±0.1%`), `85 Hz` Butterworth high pass filter, Schmitt hysteresis VAD, Push to Talk hold tail with `10 ms` raised cosine fades and `EndOfSpeech`, plus `70..400 Hz` Pitch Overlap Add packet loss concealment.
5. `crates/client` (`cescord-client`) delivers the `egui` and `eframe` Windows desktop interface with dynamic `%WINDIR%\Fonts` discovery, invite code onboarding, offline and online member moderation, Quantum Shield prekey rotation and epoch cache purge actions, Owner invite code and ban management settings, live voice stage security banners, and optional `smoke-test` gated headless verification.
6. `fuzz` maintains five standalone Windows fuzzing targets seeded with shared deterministic `v8` keys, signed prekeys, ratcheted chat ciphertexts, control frames, and resampling buffers.

Further cryptographic and threat model details appear in [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

## Building, benchmarking, and testing

Building requires Rust 1.89 or newer on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`).

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --release --workspace
cargo deny check advisories bans sources licenses
```

To execute micro benchmarks, standalone fuzz targets, or headless UI and live Windows audio hardware smoke checks:

```sh
cargo bench -p cescord-crypto
cargo bench -p cescord-client-core
cargo run --manifest-path fuzz/Cargo.toml --release --bin fuzz_protocol -- --runs=25000
cargo run --release -p cescord-client --features smoke-test -- --smoke-test-windows
```

Release compilation produces `target\release\cescord.exe` for the desktop client (excluding test scaffolding) and `target\release\cescord-server.exe` for the relay server. All Rights Reserved.

## Keyboard shortcuts

Inside the message composer, `Enter` sends, `Shift+Enter` inserts a newline, and `Up Arrow` on an empty field opens editing for your most recent message. Anywhere during a session, `Ctrl+K` opens the quick switcher, `Ctrl+Shift+M` toggles microphone mute, `Ctrl+Shift+D` toggles deafen, and `Esc` dismisses active modals, popovers, replies, or edits.
