# RustVNC Viewer — User Guide

`rustvnc` is a pure-Rust, cross-platform VNC Viewer built with `winit`, `wgpu`, and `egui`. It connects directly to standard and enterprise VNC servers (`RealVNC Server`, `WayVNC`, `TigerVNC`, `TightVNC`, `x11vnc`, `QEMU`, and `Apple Screen Sharing`).

## Quick Start

### Launch the Desktop Address Book
```bash
rustvnc
# or explicitly:
rustvnc gui
```

### Direct Connect via CLI
```bash
rustvnc connect 192.0.2.10:5900
rustvnc connect 192.0.2.10:5900 --encryption always-maximum --encoding auto
rustvnc connect --vnc-file office.vnc
```

### Open a `rustvnc://` URI or `.vnc` File (Single-Instance Wakeup)
```bash
rustvnc open "rustvnc://192.0.2.10:5900?encryption=PreferOn"
rustvnc open office.vnc
```
If a `rustvnc` window is already running, the new target is forwarded over local loopback IPC and opens as a new tab in the existing window.

### Reverse VNC (Listening Viewer)
```bash
rustvnc listen --bind 0.0.0.0:5500
```
Or toggle **Start Listening** in the Address Book sidebar under **Tools -> Reverse VNC**.

### Local Network Discovery (mDNS / Bonjour)
```bash
rustvnc discover --timeout-secs 3
```
Or click **Scan LAN (mDNS)** in the Address Book sidebar to list `_rfb._tcp.local.` servers.

## Session Controls & Shortcuts

- **Toolbar:**
  - **Windowed mode:** Docked compact vector-icon bar above the remote desktop (never covers remote Linux/macOS top panels; collapsible with the chevron icon).
  - **Fullscreen mode:** Auto-hiding floating pill revealed when the cursor touches the top `5px` edge (pin/unpin via the pin icon).
- **Keyboard Grab (`Ctrl+Shift+G`):** Automatically grabs `Alt+Tab` / `Win` / `Super` in fullscreen and releases them in windowed mode. Toggle anytime from the toolbar or shortcut.
- **Special Keys Menu:** Send `Ctrl+Alt+Del`, `Alt+Tab`, `Win/Super`, `PrtSc`, `Ctrl+Shift+Esc`, or type clipboard text as keystrokes (useful on login screens where clipboard paste is disabled).
- **Multi-Session & Multi-Monitor:**
  - Open multiple servers as tabs in one window.
  - Click **Detach** on any tab to pop it into an independent OS window (and **Re-attach** anytime).
  - Switch between **All Screens** or individual remote monitors, or open each monitor in its own window (`MultiSurface`).
- **Additional Channels:**
  - **Screen Recorder:** Saves frames to a pure-Rust RIFF/AVI file in your data directory.
  - **File Manager:** Dual-pane local ↔ remote file browser over RFB `FileTransfer (7)`.
  - **Chat:** Real-time session chat over RFB `TextChat (11)`.
  - **Audio:** PCM playback stream over `QEMU Audio (-259)`.
  - **Annotations:** Draw pen, highlighter, arrow, and laser pointers over the viewport.
  - **Remote Power (`XVP`):** Confirmed Shutdown / Reboot / Reset over RFB `xvp (250)`.

## Security, TOFU & Credentials

- **Encryption Policy (`Encryption`):**
  - `AlwaysMaximum` — requires `RA256`, `RA2`, or `VeNCrypt` TLS/X.509.
  - `PreferOn` *(default)* — negotiates strongest encryption; prompts once before falling back to `VncAuth`/`None`.
  - `PreferOff` / `AlwaysOff` — legacy compatibility modes.
- **TOFU Host Verification (`SecVerifier`):** On first connection to an encrypted server, `rustvnc` displays the SHA-256 fingerprint and human-readable word digest. If the host key ever changes, a red MITM warning blocks the connection.
- **Credential Storage:** Saved passwords use the OS Keyring by default (Windows Credential Manager, macOS Keychain, Linux Secret Service). An optional Argon2id + AES-256-GCM Master Password vault is also available.

## Diagnostics Bundle (`P7.6`)

To share troubleshooting logs safely without leaking passwords or tokens:
- **GUI:** Click **Diagnostics Bundle (.zip)** in the Address Book sidebar.
- **CLI:**
  ```bash
  rustvnc diagnostics --output rustvnc-diag.zip
  ```
The archive contains `system_info.json`, `config_summary.toml`, `bookmarks_redacted.json`, and `logs.txt`, with passwords, bearer tokens, API keys, and proxy URL credentials automatically replaced by `[REDACTED]`.

## Process Hardening Opt-Out (`P7.2`)

By default (`RestrictedMode = true`), `rustvnc` enables OS-level process mitigations at startup (Windows `SetProcessMitigationPolicy` for DEP/ASLR/ExtensionPointDisable/ImageLoad; Linux `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`, Landlock, and seccomp-bpf).

If an enterprise AV/EDR hook or legacy graphics overlay conflicts with a mitigation, you can opt out via any of:
1. CLI flag: `rustvnc --no-mitigations`
2. Environment variable: `RUSTVNC_DISABLE_MITIGATIONS=1`
3. Config (`config.toml` or Admin Policy): `RestrictedMode = false`
