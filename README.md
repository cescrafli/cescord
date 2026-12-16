# CesCord

CesCord is a local first chat and voice application written purely in Rust for Windows (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`). Messages, file attachments, and voice audio are encrypted end to end using classical cryptography paired with post quantum primitives (`X25519` alongside `ML-KEM-768`, and `Ed25519` alongside `ML-DSA-65`).

## Architecture overview

The diagram below traces the Windows client, relay server, encrypted storage, and real time audio pipeline.

```mermaid
flowchart LR
    subgraph Client["cescord (Windows Desktop App)"]
        UI["egui / eframe OpenGL UI"]
        Core["cescord-client-core (Controllers, E2EE Ring, Trust DB)"]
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
        Store["cescord_server_v7.redb + Encrypted Blobs"]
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

## Project layout

The repository contains five private workspace crates (`publish = false`) plus a standalone fuzzing package:

1. `crates/proto` (`cescord-proto`) defines the `v7` wire protocol for control frames, operation separated chat payloads (`PlainChatContent` with authenticated `reply_preview`), voice packets, symmetrical `AttachmentUploadFailed` and streaming `64 KiB` downloads with `AttachmentDownloadFailed`, slim login snapshots without preloaded message history, and chained group epochs, rejecting trailing bytes via `postcard::take_from_bytes` and verifying `message_id != 0` edit bounds alongside fixed byte vectors.
2. `crates/crypto` (`cescord-crypto`) handles the hybrid transport handshake, cached `ML-DSA-65` and `ML-KEM-768` signing/decapsulation keys, exclusive `Box` secret ownership on `HybridUserIdentity` with `ZeroizeOnDrop`, strict `Ed25519` verification (`verify_strict`), zeroizing incoming TCP reads, directional TCP and UDP ciphers, `Argon2id` vaults with persisted cost fields, transcript bound `AuthProof` checks, `128` byte chat padding, and `ChatOpContext` separation (`New` vs `Edit(message_id)`).
3. `crates/server` (`cescord-server`) runs the local or LAN Windows relay server sealed by `DPAPI` and `MoveFileExW` atomic replacement (`cescord_server_v7.redb` staged upgrades across `v2..=v6`), persistent bans, role hierarchy checks, byte bounded outbound queues (`4 MiB` cap with `2 MiB` bulk stream headroom), `2 MiB` bounded `RequestChannelEpochs` and `LoadOlderMessages` history slices, non blocking spawned download tasks releasing semaphore permits before `AttachmentDownloadEnd`, passive peer safe `OpenDm`, room indexed UDP forwarding, and `JSONL` security audit logs (`security_audit.jsonl`).
4. `crates/client-core` (`cescord-client-core`) isolates Windows client logic into focused submodules (`chat_ctrl.rs`, `history_ctrl.rs`, `dispatch.rs`, `frame_handlers.rs`, `transfer_ctrl.rs`, `e2ee_ctrl.rs`, `connect_ctrl.rs`, `voice_ctrl.rs`, `state.rs`): Windows `DPAPI` keystore protection, bidirectional epoch hash verification in `client_trust_v6.redb` scoped under `fp:<hex>`, synchronous local server TOFU pinning prior to connect, monotonic `New` history sequence checks, paced epoch syncs and kick rotations, top down backward epoch bridging across arbitrarily large gaps, bounded `File::open` attachment reads, off thread file decryption and two slot download scheduling with RAM redecoding, Win32 Job Object server lifecycle control, atomic `SPSC` audio rings, `WinMM` `1 ms` cadence, and sequence jitter buffering.
5. `crates/client` (`cescord-client`) builds the `egui` and `eframe` Windows desktop app on OpenGL, sharing a single native save dialog helper, querying `file_downloads` RAM caches before queueing network transfers, storing profiles under `%LOCALAPPDATA%\CesCord\cescord_data` (or `CESCORD_DATA_DIR`), formatting timestamps via native Win32 time APIs, and gating `--smoke-test-windows` behind the optional `smoke-test` feature flag.
6. `fuzz` builds five standalone Windows mutation targets seeded with shared deterministic `v7` frames (`New`, `Edit`, `AttachmentUploadFailed`, `AttachmentDownloadFailed`) and keys for protocol codecs, Markdown spans, transport crypto, group E2EE payloads, and ADPCM resampling.

More details live in [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

## Building, benchmarking, and testing

You need Rust 1.89 or newer on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`).

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --release --workspace
cargo deny check advisories bans sources licenses
```

To run micro benchmarks, standalone fuzzers, or live OpenGL plus WASAPI hardware checks:

```sh
cargo bench -p cescord-crypto
cargo bench -p cescord-client-core
cargo run --manifest-path fuzz/Cargo.toml --release --bin fuzz_protocol -- --runs=25000
cargo run --release -p cescord-client --features smoke-test -- --smoke-test-windows
```

Release builds produce `target\release\cescord.exe` for the desktop client (without test scaffolding) and `target\release\cescord-server.exe` for the relay server. Enabling local host mode starts `cescord-server.exe` beside `cescord.exe` asynchronously pinned to `trusted_servers` before TCP auth and bound to a `KILL_ON_JOB_CLOSE` Win32 Job Object.

## Keyboard shortcuts

Inside the composer, `Enter` sends messages, `Shift+Enter` adds a newline, and `Up Arrow` on an empty box edits your last message. Anywhere in an active session, `Ctrl+K` opens the quick switcher, `Ctrl+Shift+M` toggles mute, `Ctrl+Shift+D` toggles deafen, and `Esc` closes modals, popovers, or active reply and edit bars.
