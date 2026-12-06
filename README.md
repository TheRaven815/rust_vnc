<div align="center">

<img src="packaging/assets/rustvnc.png" alt="RustVNC Logo" width="96" height="96" />

# RustVNC

**A modern, pure-Rust, cross-platform VNC Viewer & Inbound Host Server**

[![English](https://img.shields.io/badge/Language-English-2F6FED?style=for-the-badge)](README.md)
[![Türkçe](https://img.shields.io/badge/Dil-T%C3%BCrk%C3%A7e-E0823D?style=for-the-badge)](README.tr.md)

<br />

[![CI](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml/badge.svg)](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.85%2B%20(Edition%202024)-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-10B981.svg)](LICENSE-MIT)
[![Unsafe Code](https://img.shields.io/badge/Core-forbid(unsafe__code)-0EA5E9)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS-475569)](#quick-start)

<br />

<img src="docs/assets/hero-banner.jpg" alt="RustVNC Remote Desktop Showcase" width="960" />

</div>

---

## Overview

**RustVNC** (`rustvnc` & `rustvnc-server`) is a high-performance, security-first remote desktop suite written in **100% pure Rust by default**—requiring no CMake, NASM, or OpenSSL to compile. Powered by `winit`, `wgpu`, and `egui`, it delivers GPU-accelerated multi-session viewing, enterprise encryption (`VeNCrypt` TLS 1.3, `RA256`/`RA2`, Apple `ARD`), and an integrated inbound VNC server inside a clean modular workspace.

| Pillar | What It Means in Practice |
| :--- | :--- |
| **Pure-Rust Zero-C Defaults** | Single `cargo build` on Windows, Linux, and macOS using `rustls`, `zlib-rs`, `zune-jpeg`, and `jpeg-encoder`. Optional `turbojpeg` / `h264` Cargo features available. |
| **Memory & Process Safety** | `#![forbid(unsafe_code)]` enforced across all 9 protocol, codec, crypto, config, IPC, and GUI crates. OS FFI is strictly isolated inside `rfb-hardening` and `rfb-server`. |
| **GPU-Accelerated Desktop UX** | Dirty-region `wgpu` texture uploads, hybrid tabs + detached multi-monitor windows, cached SQLite thumbnails, adaptive `QualSelector`, and docked/auto-hiding toolbars. |
| **Viewer + Inbound Server** | Connect to any standard VNC server **and** share your own screen directly from the built-in **This Device** panel or standalone `rustvnc-server` CLI / Windows Service. |

---

## Key Features

### Desktop Viewer (`rustvnc`)
- **Modern Multi-Session UI:** Address Book with favorites, tags, search, live mDNS/Bonjour LAN discovery (`_rfb._tcp.local.`), cached SQLite desktop thumbnails, hybrid tab bar + detachable OS windows (`MultiSurface`), and full **English / Turkish** localization with dark & light themes.
- **High-Throughput Pure-Rust Codecs:** `Tight` + `zune-jpeg`, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `CopyRect`, `Raw`, plus H.264/OpenH264 Annex-B framing with pluggable decoder support.
- **Low-Latency Frame Pacing:** Dedicated CPU decode worker thread, `Fence` RTT estimation, `ContinuousUpdates`, `ExtendedDesktopSize`, `ClientRedirect (-311)` confirmation, and fast-path `BGRA`/`RGBA`/`RGB565` pixel blitting.
- **Rich Remote Productivity:**
  - **Clipboard Sync:** Bidirectional `ExtendedClipboard` + legacy Latin-1/UTF-8 with echo suppression.
  - **Live Audio Output:** QEMU Audio (`-259`) with lock-safe ring buffer, linear resampler, and live `cpal` OS speaker playback on Windows & macOS.
  - **Screen Recording:** Pure-Rust RIFF/AVI recorder supporting **MJPEG** (with adaptive bitrate quality steering) and **Raw BGR24**.
  - **Collaboration & Tools:** File Manager, live Chat panel, on-screen Annotations, Remote Print Spooler (`RemotePrinting -322`), XVP power controls, OS System Tray, and single-instance `rustvnc://` URI / `.vnc` file handling.
- **Flexible Networking:** Direct TCP, HTTP `CONNECT`, SOCKS5, **Windows WinHTTP** automatic system proxy (WPAD/PAC & IE settings), and Reverse VNC (`rustvnc listen`).

### Inbound Host Server (`rustvnc-server` & In-App "This Device")
- **Cross-Platform Capture & Input:** Windows DXGI Desktop Duplication / GDI + `SendInput` (Unicode & Turkish layout aware), plus zero-C-dep Unix capture (`grim`/`import`/`screencapture`) and input (`xdotool`/`ydotool`) adapters.
- **Encrypted by Default:** Ephemeral or configured `VeNCrypt` TLS 1.3 (`X509Plain`, `TLSPlain`), `RA256` (RSA-2048 + AES-256-EAX), and optional `VncAuth` fallback.
- **Access Control & Privacy Mode:** Role-Based Access Control (`Admin`, `Standard`, `ViewOnly`, `InputOnly`), interactive `AllowConnection` approval dialog, 9-digit **Code Connect** ticket minting, and Windows Privacy Curtain (`WDA_EXCLUDEFROMCAPTURE`) supporting **custom JPEG curtain images**.
- **Enterprise Hosting Ready:** Runs in User Mode (no admin required) or as a **Windows Session 0 Service** via Win32 SCM paired with a User-Session Named Pipe Broker.

---

## Security & Hardening

<div align="center">
  <img src="docs/assets/security-stack.svg" alt="RustVNC Defense-in-Depth Security Stack" width="960" />
</div>

- **TOFU Host Verification (`SecVerifier`):** Every RSA/X.509 server identity is fingerprinted with SHA-256 + a 6-word mnemonic. Key changes trigger an immediate MITM block (`DeviceIdentityChanged`).
- **Zeroized Credentials:** Secrets are stored in the native OS Keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service) or an optional **Argon2id + AES-256-GCM Master Password Vault** with auto-lock timeout.
- **OS Process Mitigations (`rfb-hardening`):** Automatically enables Windows DEP, ASLR, strict handle checks, and ACG (or Linux Landlock + seccomp-bpf) at startup, paired with Ed25519 signed update verification and one-click secret-redacted Diagnostics ZIP export.

---

## Server Compatibility

| Server | RFB Version | Security Types | Pixel Encodings |
| :--- | :---: | :--- | :--- |
| **RealVNC Server** | `3.8` *(clean downgrade from 5.x/6.x)* | `RA256`, `RA2`, `VeNCrypt` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **WayVNC** *(wlroots / Raspberry Pi)* | `3.8` | `VeNCrypt` TLS, `RA256`, `VncAuth`, `None` | `Tight` + JPEG, `ZRLE`, `Hextile`, `Raw` |
| **TigerVNC** *(`Xvnc` / `x0vncserver`)* | `3.8` | `VeNCrypt` (`TLS*`/`X509*`), `RA2`/`RA256`, `VncAuth` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **TightVNC** | `3.8` | `VncAuth`, `None` | `Tight` + JPEG, `Hextile`, `CopyRect`, `CoRRE`, `RRE`, `Raw` |
| **x11vnc** | `3.8` | `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Zlib`, `ZlibHex`, `Hextile`, `Raw` |
| **QEMU VNC** | `3.8` | `VeNCrypt` TLS/X.509, `VncAuth`, `None` | `Tight`, `ZRLE`, `Hextile`, `Raw` + QEMU Audio/Keys/LED |
| **Apple Screen Sharing** | `3.8` | `ARD / DH (30)`, `VncAuth` | `ZRLE`, `Zlib`, `Hextile`, `Raw` |

> See the full feature matrix in [`docs/COMPATIBILITY_MATRIX.md`](docs/COMPATIBILITY_MATRIX.md) and wire-level protocol notes in [`docs/RA2_RA256_PROTOCOL.md`](docs/RA2_RA256_PROTOCOL.md).

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="RustVNC 11-Crate Modular Architecture" width="960" />
</div>

<details>
<summary><strong>Explore all 11 workspace crates</strong></summary>

| Crate | Unsafe Policy | Responsibility |
| :--- | :---: | :--- |
| `rfb-core` | `forbid` | RFB 3.3–3.8 wire types, security/encoding IDs, `PixelFormat`, errors, branding |
| `rfb-transport` | `forbid` | Async TCP framing, HTTP `CONNECT` & SOCKS5 proxies, Reverse VNC listener, mDNS discovery |
| `rfb-crypto` | `forbid` | `VeNCrypt` TLS/X.509 (`rustls`), `RA2`/`RA256` (RSA + AES-EAX), Apple `ARD`, `VncAuth`, `SecVerifier` |
| `rfb-decode` | `forbid` | Pure-Rust decoders (`Tight`/JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `H264`) |
| `rfb-framebuffer` | `forbid` | Dirty-region RGBA framebuffer, fast pixel format conversion, overlap-safe `CopyRect` |
| `rfb-config` | `forbid` | Priority config registry, SQLite store, `.vnc` parser, OS Keyring, Argon2id vault, Ed25519 updater, diagnostics ZIP |
| `rfb-ipc` | `forbid` | `EventBus`, single-instance loopback IPC, `rustvnc://` URI parser, ring-buffer structured logging |
| `rfb-client` | `forbid` | Async session runner, flow control (`Fence`, `ContinuousUpdates`), cursor & clipboard managers |
| `rfb-app` | `forbid` | Desktop GUI (`winit` + `wgpu` + `egui`), CLI, audio, MJPEG recorder, print spooler, tray, inbound UI |
| `rfb-hardening` | `deny` *(isolated FFI)* | Windows Process Mitigations, Linux Landlock/seccomp-bpf, Windows WinHTTP proxy resolver |
| `rfb-server` | `deny` *(isolated FFI)* | Inbound VNC host (`rustvnc-server`), OS screen capture & input injection, RBAC, Privacy Mode, Win32 Service |

</details>

---

## Quick Start

### Prerequisites
- **Rust `1.89+`** (Edition 2024) — install via [rustup.rs](https://rustup.rs/)
- No C/C++ build dependencies required for default builds (`cargo build` works out of the box).

### Build & Run the Viewer (`rustvnc`)

```bash
# Clone the repository
git clone https://github.com/TheRaven815/rust_vnc.git
cd rust_vnc

# Launch the Desktop Address Book GUI
cargo run --release -p rfb-app

# Connect directly to a VNC server
cargo run --release -p rfb-app -- connect 192.0.2.10:5900 --encryption always-maximum

# Connect using a .vnc profile or rustvnc:// URI (supports single-instance wakeup)
cargo run --release -p rfb-app -- open "rustvnc://192.0.2.10:5900?encryption=PreferOn"

# Listen for an incoming Reverse VNC server connection
cargo run --release -p rfb-app -- listen --bind 0.0.0.0:5500

# Discover VNC servers on your LAN via mDNS / Bonjour
cargo run --release -p rfb-app -- discover --timeout-secs 3

# Export a secret-redacted diagnostics ZIP bundle
cargo run --release -p rfb-app -- diagnostics
```

### Run the Standalone Inbound Server (`rustvnc-server`)

```bash
# Start an encrypted inbound VNC server in User Mode with interactive connection approval
cargo run --release -p rfb-server -- run \
  --bind 0.0.0.0:5900 \
  --username admin \
  --password "change-me" \
  --require-approval \
  --privacy-mode
```

### Quality Gates & Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

---

## Documentation

| Guide | Description |
| :--- | :--- |
| [User Guide](docs/USER_GUIDE.md) | Desktop UI walkthrough, shortcuts, CLI usage, `.vnc` files, and URI handling |
| [Compatibility Matrix](docs/COMPATIBILITY_MATRIX.md) | Supported VNC servers, security types, pixel encodings, and RFB extensions |
| [RA2 / RA256 Wire Protocol](docs/RA2_RA256_PROTOCOL.md) | Technical specification of RSA-AES (`RA2`/`RA256`) and `VeNCrypt 0.2` handshakes |
| [Developer Guide](docs/DEVELOPER_GUIDE.md) | Workspace conventions, adversarial fuzz testing (`cargo-fuzz`), and live interop tests |
| [Performance Benchmarks](docs/PERFORMANCE_BENCHMARKS.md) | Criterion benchmark suites and decoder throughput profiling |
| [Release & Signing](docs/RELEASE_AND_SIGNING.md) | MSI / `.deb` / `.rpm` / AppImage / Flatpak / `.dmg` packaging and Ed25519 updates |
| [Implementation Roadmap](RUST_VNC_PLAN.md) | Architecture decisions and milestone checklist |

---

## Contributing & License

Contributions, bug reports, and pull requests are welcome! Please ensure `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass before submitting changes.

Dual-licensed under either:
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
