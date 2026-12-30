# Developer Guide

## Architecture Overview

`rustvnc` is organized as a modular Cargo workspace with strict dependency layering and zero circular dependencies:

| Crate | Responsibility | `unsafe` Policy |
|---|---|---|
| `rfb-core` | Pure RFB 3.3–3.8 constants, wire codecs, handshake `RfbState` machine, X11 `KeySym` (incl. Turkish Unicode), branding | `#![forbid(unsafe_code)]` |
| `rfb-transport` | Async TCP/TLS/Proxy (`HTTP CONNECT`, `SOCKS5`, system proxy), Reverse VNC listener, mDNS discovery and announcement | `#![forbid(unsafe_code)]` |
| `rfb-crypto` | `VncAuth`, `VeNCrypt` (`rustls`), `RA2/RA256` (`AesEaxStream`), Apple `ARD`, `SecVerifier` TOFU | `#![forbid(unsafe_code)]` |
| `rfb-framebuffer` | `FullFramePixelBuffer`, fast-path `ColorConverter` (`BGRA`/`RGBA`/`RGB565`/`Indexed8`), `Region` damage tracking | `#![forbid(unsafe_code)]` |
| `rfb-decode` | `Raw`, `CopyRect`, `RRE`, `Hextile`, `Zlib`, `TRLE`, `ZRLE`, `Tight` + JPEG, `QualSelector`, wire framing | `#![forbid(unsafe_code)]` |
| `rfb-config` | Priority `ConfigRegistry`, TOML + SQLite `AppStore`, `.vnc` parser, OS Keyring + Master Vault, Ed25519 updater, redacted diagnostics ZIP | `#![forbid(unsafe_code)]` |
| `rfb-hardening` | Isolated OS process mitigation wrappers (`SetProcessMitigationPolicy`, Linux `prctl`/Landlock/seccomp-bpf) | `#![deny(unsafe_code)]` (audited syscall FFI only) |
| `rfb-platform` | System shortcut grab (`WH_KEYBOARD_LL`, Wayland `keyboard-shortcuts-inhibit`, `XGrabKeyboard`), link and `.vnc` file association, terminal output of the Windows GUI program, and the H.264 encoder and decoder of Media Foundation | `#![deny(unsafe_code)]` (audited FFI only) |
| `rfb-ipc` | Single-instance loopback wakeup, `rustvnc://` URI parser, `MemoryLogBuffer`, rotating log files | `#![forbid(unsafe_code)]` |
| `rfb-client` | Headless async VNC session engine + dedicated `"rfb-decoder"` CPU thread pipeline | `#![forbid(unsafe_code)]` |
| `rfb-app` | Desktop GUI (`winit` + `wgpu` + `egui`), multi-session tabs/detach/`MultiSurface`, CLI entrypoint | `#![forbid(unsafe_code)]` |
| `rfb-server` | VNC server, built into `rfb-app` and as the program `rustvnc-server`: screen capture, encoders, input injection, roles, privacy mode, experimental Windows service | `#![deny(unsafe_code)]` (audited FFI only) |

### Conventions

- Texts of the interface are written where they are shown, as `t(locale, "Türkçe", "English")`. Other crates contain no translated texts.
- `LaunchOptions` in `crates/rfb-app/src/launch.rs` describes a connection. Address book entries, `vnc://` addresses, `.vnc` files, reconnects and redirects are converted there and nowhere else.
- Limits for data from a server are in `rfb-decode`; the framing layer and the decoders share them through `wire.rs` and `rre.rs`.
- A server password is a `rfb_server::Password`, either the text or an Argon2id hash. Security types that need the text ask with `Password::text` and are not offered without it.
- H.264 is optional everywhere. `rfb-platform::video` loads `mfplat.dll` while running, because Windows N does not have it. An encoder that fails is not used again for that viewer; a viewer whose decoder fails asks the server for the other encodings.
- The tray icon on Linux is a `StatusNotifierItem` on D-Bus (`tray/linux.rs`) and needs no GTK. Desktops without support for it, such as GNOME without an extension, do not show it.
- [DESIGN.md](DESIGN.md) describes the interface.

## Build & Quality Gates

Builds need no CMake, NASM or OpenSSL. They do need a C compiler, because SQLite is compiled from its C source, and on Linux the packages that `packaging/linux/install-build-deps.sh` installs, among them `libpipewire` for the server.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check
```

`rust-toolchain.toml` sets the Rust version for local builds, CI and releases. CI has one job each for Linux and Windows; macOS is not checked. The Linux job also runs `cargo deny` and checks that it still builds with `rust-version` from `Cargo.toml`, the lowest supported version.

Tests against other VNC software (Linux only, skipped by default):
```bash
cargo test -p rfb-server --test interop -- --ignored     # TigerVNC, x11vnc, QEMU, noVNC
cargo test -p rfb-app --test first_start -- --ignored    # first start in an empty home folder, with and without the sandbox
```
They bring their own virtual screens and do not touch your desktop. `.github/workflows/interop.yml` lists the packages they need. It runs them every Monday and can be started by hand.

Optional live server interop test (skipped by default):
```bash
VNC_TEST_HOST=192.0.2.10:5900 VNC_TEST_PASS=secret \
  cargo test -p rfb-client --test live_interop -- --ignored --nocapture
```

## Fuzzing

1. **In-workspace deterministic adversarial fuzz tests** run automatically on every `cargo test --workspace`:
   - `crates/rfb-core/tests/fuzz_corpus.rs` (10,000 wire/handshake mutations)
   - `crates/rfb-decode/tests/fuzz_corpus.rs` (3,000 decoder mutations + 2 MiB decompression-bomb rejection test)
   - `crates/rfb-config/tests/fuzz_corpus.rs` (5,000 `.vnc`/TOML/PNG mutations)
2. **Continuous `libFuzzer` (`cargo-fuzz`)** targets live in `fuzz/` (excluded from default workspace build):
   ```bash
   cargo +nightly fuzz run fuzz_rfb_core -- -max_total_time=60
   cargo +nightly fuzz run fuzz_rfb_decode -- -max_total_time=60 -rss_limit_mb=2048
   cargo +nightly fuzz run fuzz_rfb_config -- -max_total_time=60
   ```
   `.github/workflows/fuzz.yml` runs each target for ten minutes every Monday. If a target fails, the run keeps the input that caused it.

## Benchmarking & Profiling

Run Criterion micro-benchmarks:
```bash
cargo bench -p rfb-framebuffer --bench fb_bench
cargo bench -p rfb-decode --bench decode_bench
```

See [PERFORMANCE_BENCHMARKS.md](./PERFORMANCE_BENCHMARKS.md) for measured baseline numbers and `tracy` / `tokio-console` profiling notes.
