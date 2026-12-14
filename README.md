# CesCord

**CesCord** is a fast, lightweight, 100% pure-Rust local chat and voice desktop application built with native GPU rendering and Hybrid Classical + Post-Quantum Cryptography.

## Features

- **100% Pure Rust Stack**: Native GPU desktop UI (`eframe` / `egui`), async networking (`tokio`), embedded ACID storage (`redb`), and WASAPI audio (`cpal`) with zero browser runtime overhead.
- **Hybrid Classical + Post-Quantum Security**:
  - **Key Exchange**: `X25519` + **NIST FIPS 203 `ML-KEM-768`** combined via domain-separated `BLAKE3` KDF.
  - **Server Identity & Anti-MITM**: Dual signatures with **`Ed25519` + NIST FIPS 204 `ML-DSA-65`** and client-side Trust-On-First-Use (`TOFU`) pinning.
  - **Transport & Voice Encryption**: `ChaCha20-Poly1305` (256-bit keys) with automatic/manual key ratcheting and a 64-packet UDP anti-replay window.
  - **Authentication & Integrity**: `Argon2id` password hashing, `BLAKE3` content-addressed file attachments, and `Zeroize` secret memory clearing.
- **Chat, Direct Messages, & Voice**:
  - Categorized text and voice channels, private Direct Messages (`DM`), message grouping, Markdown formatting, replies, edits, pinned messages, reactions, typing indicators, search, drag-and-drop file sharing, and `Ctrl+K` Quick Switcher.
  - Real-time 24 kHz **IMA-ADPCM (4:1)** voice channels, Voice Stage view, Push-to-Talk, WASAPI device selection, mic loopback test, and procedural synthesizer soundboard.

## Building & Running

Requires Rust (`1.89+`, tested on `1.100.1`).

```sh
# Run all unit and integration tests
cargo test

# Build optimized release binaries
cargo build --release
```

Release executables are produced at:
- `target/release/cescord.exe` — Desktop client (also supports 1-click embedded local server hosting)
- `target/release/cescord-server.exe` — Standalone local/LAN server

### Keyboard Shortcuts

- `Enter` / `Shift+Enter`: Send message / insert newline
- `Up Arrow` (empty composer): Edit your last sent message
- `Ctrl+K`: Quick Switcher
- `Ctrl+Shift+M` / `Ctrl+Shift+D`: Toggle Mute / Deafen
- `Esc`: Close overlays, modals, or cancel reply/edit
