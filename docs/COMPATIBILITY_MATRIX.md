# Protocol & Server Compatibility Matrix

## Server Interoperability

What RustVNC supports for each server. Only the software in the next table is tested regularly; the other rows follow from the protocol and from earlier tries by hand, whose versions were not recorded.

| Server | Protocol Version | Auth / Encryption | Encodings | Notes |
|---|---|---|---|---|
| **RealVNC Server** | RFB 3.8 (downgrades cleanly from 5.x/6.x) | `RA256 (129)`, `RA2 (5)`, `VeNCrypt (19)` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` | Tried by hand; see [the protocol notes](RA2_RA256_PROTOCOL.md) |
| **WayVNC** (wlroots / Raspberry Pi) | RFB 3.8 | `VeNCrypt (19)` TLS, `RA256`, `VncAuth`, `None` | `Tight` + JPEG, `ZRLE`, `Hextile`, `Raw` | Tried by hand |
| **TigerVNC (`Xvnc` / `x0vncserver`)** | RFB 3.8 | `VeNCrypt (19)` (`X509*`), `RA2/RA256`, `VncAuth` (the default `TLSVnc` is not supported) | `Tight`, `ZRLE`, `Hextile`, `CopyRect`, `Raw` | Full `ExtendedDesktopSize`, `Fence`, `ContinuousUpdates`, `ExtendedClipboard` |
| **TightVNC** | RFB 3.8 | `VncAuth (2)`, `None (1)` | `Tight` + JPEG, `Hextile`, `CopyRect`, `RRE`, `Raw` | Not tested regularly |
| **x11vnc** | RFB 3.8 | `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Zlib`, `Hextile`, `CopyRect`, `Raw` | Supports legacy `ClientCutText` / `ServerCutText` |
| **QEMU VNC** | RFB 3.8 | `VeNCrypt` with X.509 (`tls-creds-x509`, not `tls-creds-anon`), `VncAuth`, `None` | `Tight`, `ZRLE`, `Hextile`, `Raw` | Supports `QEMU Extended Key (-258)`, `LED State (-261)`, `QEMU Audio (-259)` |
| **Apple Screen Sharing** | RFB 3.8 | `ARD / DH (30)`, `VncAuth` | `ZRLE`, `Zlib`, `Hextile`, `Raw` | Not tested regularly |

### Tested automatically

`.github/workflows/interop.yml` connects RustVNC to this software every week and compares pictures, keys, mouse and clipboard on both sides. The versions are those of Ubuntu 24.04; all of them passed on 2026-12-30:

| Software | Version | Tested with |
|---|---|---|
| TigerVNC server | 1.13.1 | RustVNC viewer: `Raw`, `CopyRect`, `RRE`, `Hextile`, `ZRLE`, `Tight`, `VncAuth`, `X509None`, `X509Vnc`, `RA2`, `RA2ne`, `RA2_256`, `RA2ne_256`, resize, clipboard |
| x11vnc | 0.9.16 | RustVNC viewer: the same encodings, `CoRRE` and `Zlib`, `VncAuth` |
| QEMU | 8.2.2 | RustVNC viewer: `None`, `VncAuth`, X.509 with and without password, `Raw`, `Hextile`, `Zlib`, `ZRLE`, `Tight`, key codes |
| TigerVNC viewer | 1.13.1 | RustVNC server |
| noVNC | 1.3.0 | RustVNC server, in Google Chrome |

## RFB Protocol Feature Coverage

### Security Types
- [x] `None (1)` — requires one-time confirmation unless allowed
- [x] `VncAuth (2)` — DES-ECB bit-reversed key challenge/response (`zeroize`)
- [x] `RA2 (5)`, `RA2ne (6)`, `RA256 (129)`, `RAne256 (130)` — RSA-2048/3072 + AES-128/256-EAX encrypted stream (`RA2UserPass` & `RA2Pass`)
- [x] `VeNCrypt (19)` v0.2 — `X509None (260)`, `X509Vnc (261)`, `X509Plain (262)` over `rustls` (`ring`), and the unencrypted `None (1)` and `VncAuth (2)` after confirmation
- [ ] `VeNCrypt` `TLSNone (257)`, `TLSVnc (258)`, `TLSPlain (259)` — anonymous TLS without a certificate; not implemented by `rustls`. If a server offers nothing else, RustVNC tries its other security types, unless the encryption level is `AlwaysMaximum`
- [x] `DH / Apple ARD (30)` — Diffie-Hellman + MD5 + AES-128-ECB

### Pixel Encodings
- [x] `Raw (0)`
- [x] `CopyRect (1)` (overlap-safe `memmove` semantics)
- [x] `RRE (2)` and `CoRRE (4)`
- [x] `Hextile (5)` (all subencoding flags)
- [x] `Zlib (6)` and `ZlibHex (8)` (persistent session zlib stream + decompression-bomb cap)
- [x] `TRLE (15)` (16×16 tiles) and `ZRLE (16)` (64×64 tiles, both with 3-byte `CPIXEL`, Solid/Raw/Packed Palette/Plain RLE/Palette RLE)
- [x] `Tight (7)` (4 zlib streams, Fill/Basic/JPEG, Copy/Palette/Gradient filters, `zune-jpeg`)
- [x] `JPEG (21)`
- [x] `Open H.264 (50)` on Windows, for moving parts of the screen, with Media Foundation (graphics hardware, or the processor if chosen). The viewer offers it after `Tight` when the encoding is automatic. Not available on Linux
- [ ] `H.264 (20)`

### Pseudo-Encodings & Extension Channels
- [x] `DesktopSize (-223)`, `LastRect (-224)`, `DesktopName (-307)`
- [x] `ExtendedDesktopSize (-308)` + `SetDesktopSize (251)` (dynamic resolution & multi-monitor)
- [x] `Cursor (-239)`, `XCursor (-240)`, `CursorWithAlpha (-314)`
- [x] `Fence (-312)` + `ClientFence`/`ServerFence (248)` (RTT measurement & backpressure)
- [x] `ContinuousUpdates (-313)` + `EnableContinuousUpdates (150)`
- [x] `QEMU Extended Key (-258)`, `QEMU Audio (-259)`, `QEMU LED State (-261)`
- [x] `ExtendedMouseButtons (-316)`
- [x] `Extended Clipboard (0xC0A1E5CE)` + legacy `ClientCutText`/`ServerCutText` (UTF-8 / ISO-8859-1)
- [x] UltraVNC `rfbFileTransfer (7)` (client & built-in/standalone `rustvnc-server`), `TextChat (11)`, `XVP (250)`
