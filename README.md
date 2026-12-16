# CesCord

CesCord is a real time chat and voice application written purely in Rust. Desktop GUI clients target Windows, while the relay server builds cleanly across Windows and Linux. Messages, file attachments, and voice audio are encrypted end to end using classical cryptography paired with post quantum primitives (`X25519` alongside `ML-KEM-768`, and `Ed25519` alongside `ML-DSA-65`).

## Project layout

The repository contains five private workspace crates (`publish = false`) plus a standalone fuzzing package:

1. `crates/proto` (`cescord-proto`) defines the `v6` wire protocol for control frames, sender signed encrypted chat payloads, voice packets, streaming `64 KiB` downloads, slim login snapshots without preloaded message history, and chained group epochs, checking bounds before accepting frames via `postcard::take_from_bytes` and verifying fixed byte vectors.
2. `crates/crypto` (`cescord-crypto`) handles the hybrid transport handshake, cached `ML-DSA-65` and `ML-KEM-768` signing/decapsulation keys, exclusive `Box` secret ownership on `HybridUserIdentity` with immediate drop zeroization, strict `Ed25519` verification (`verify_strict`), zeroizing incoming TCP reads, directional TCP and UDP ciphers, `Argon2id` vaults with saved cost parameters, transcript bound `AuthProof` checks, `128` byte chat padding, and bounded post AEAD replay maps.
3. `crates/server` (`cescord-server`) runs the local or LAN relay server cross platform (`DPAPI` plus `MoveFileExW` on Windows, `0o600` file permissions plus POSIX atomic rename on Unix) with `redb` (`cescord_server_v6.redb` staged upgrades across `v2..=v5`), persistent bans, role hierarchy checks, byte bounded outbound queues (`4 MiB` cap with `2 MiB` bulk stream headroom), non blocking spawned download tasks, `2 MiB` byte bounded `RequestChannelEpochs` pages, room indexed UDP forwarding, and `JSONL` security audit logs (`security_audit.jsonl`).
4. `crates/client-core` (`cescord-client-core`) holds Windows client state decoupled from the interface inside modular controllers (`connect_ctrl.rs`, `dispatch.rs`, `transfer_ctrl.rs`, `chat_ctrl.rs`, `e2ee_ctrl.rs`, `voice_ctrl.rs`): Windows `DPAPI` keystore storage, bidirectional epoch hash verification in `client_trust_v6.redb` scoped by `fp:<hex>`, Win32 Job Object local server lifecycle control, atomic `SPSC` audio rings, zero alloc scratch resampling, `WinMM` `1 ms` audio timer cadence, sequence jitter buffering, asynchronous server startup and history batch decryption, multi page epoch bridges, and fallback kick rotator election.
5. `crates/client` (`cescord-client`) builds the `egui` and `eframe` Windows desktop app on OpenGL, checking file metadata sizes before reading picked uploads, storing profiles inside `%LOCALAPPDATA%\CesCord\cescord_data` (or `CESCORD_DATA_DIR`), formatting timestamps via native Win32 time APIs, and gating `--smoke-test-windows` behind the optional `smoke-test` feature flag.
6. `fuzz` builds five standalone mutation targets seeded with shared deterministic `v6` frames and keys for protocol codecs, Markdown spans, transport crypto, group E2EE payloads, and ADPCM resampling.

More details live in [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

## Building, benchmarking, and testing

You need Rust 1.89 or newer on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`) for the full workspace, or on Linux for `cescord-server`.

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --release --workspace
cargo deny check advisories bans sources licenses
```

To run the micro benchmarks, standalone fuzzers, or live OpenGL plus WASAPI hardware check:

```sh
cargo bench -p cescord-crypto
cargo bench -p cescord-client-core
cargo run --manifest-path fuzz/Cargo.toml --release --bin fuzz_protocol -- --runs=25000
cargo run --release -p cescord-client --features smoke-test -- --smoke-test-windows
```

Release builds output `target\release\cescord.exe` for the desktop client (without test scaffolding) and `target\release\cescord-server.exe` for the server. Enabling local host mode starts `cescord-server.exe` beside `cescord.exe` asynchronously bound to a `KILL_ON_JOB_CLOSE` Win32 Job Object.

## Keyboard shortcuts

Inside the composer, `Enter` sends messages, `Shift+Enter` adds a newline, and `Up Arrow` on an empty box edits your last message. Anywhere in an active session, `Ctrl+K` opens the quick switcher, `Ctrl+Shift+M` toggles mute, `Ctrl+Shift+D` toggles deafen, and `Esc` closes modals, popovers, or active reply and edit bars.
