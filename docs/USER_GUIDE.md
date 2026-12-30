# RustVNC Viewer — User Guide

`rustvnc` is a cross-platform VNC viewer written in Rust with `winit`, `wgpu`, and `egui`. It connects directly to standard and enterprise VNC servers (`RealVNC Server`, `WayVNC`, `TigerVNC`, `TightVNC`, `x11vnc`, `QEMU`, and `Apple Screen Sharing`).

## Quick Start

### Open the Desktop App
```bash
rustvnc
# or explicitly:
rustvnc gui
```

The field at the top of the window searches your devices and also takes an address. Type part of a name and press `Enter` to open the highlighted device, or type an address such as `192.0.2.10:5900` and press `Enter` to connect. `Ctrl+K` moves to the field. The button at its right end shows the options for this connection: user name, password, encryption, encoding and proxy.

### Direct Connect via CLI
```bash
rustvnc connect 192.0.2.10:5900
rustvnc connect 192.0.2.10:5900 --encryption always-maximum --encoding auto
rustvnc connect --vnc-file office.vnc
# Pass a password without exposing it in process lists:
printf '%s\n' "$SECRET" | rustvnc connect 192.0.2.10:5900 --password-stdin
```
Passwords can be supplied via `--password-stdin` (preferred for scripts; overrides `VNC_PASSWORD`), the `VNC_PASSWORD` environment variable, or `-p`/`--password` (kept for compatibility, prints a warning to stderr because command-line arguments are visible in process lists; cannot be combined with `--password-stdin`). The same options apply to `rustvnc listen` and `rustvnc-server run` (using `RUSTVNC_SERVER_PASSWORD`). `--help` never displays values of `VNC_PASSWORD` or `RUSTVNC_SERVER_PASSWORD`.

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
Or open **Local network** in the sidebar and choose **Start waiting** under **Reverse connection**.

The server then connects to the waiting viewer, which helps when the server cannot be reached from outside: start it under **This device**, enter the address of the viewer under **Reverse connection** and choose **Connect** (default port `5500`). For the standalone server use `rustvnc-server run --connect HOST[:PORT]`. The viewer still has to log in with the password of the server, so enter it before you start waiting. The server does not ask for approval, because the connection starts there.

### Local Network Discovery (mDNS / Bonjour)
```bash
rustvnc discover --timeout-secs 3
```
Or open **Local network** in the sidebar and choose **Scan network** to list `_rfb._tcp.local.` servers.

The built-in server does not announce itself until you turn on **Show on the local network** under **This device**. For the standalone server use `rustvnc-server run --announce`. A server that listens only on `127.0.0.1` is never announced.

### Links and `.vnc` Files

Turn on **Settings -> System -> Open links and .vnc files with RustVNC** to open `rustvnc://` links and `.vnc` files with this program. It applies to your user account and needs no administrator rights; turning it off removes the entries again. The Windows installer already sets this up for all users. If you move a portable copy, turn the switch on again.

On Windows, RustVNC is a desktop program, so the terminal does not wait for its commands and shows the next prompt before their output. In scripts, use `start /wait rustvnc ...` or pipe the output, e.g. `rustvnc info | more`.

## Sharing This Computer

**This device** starts the built-in server. Its settings can be changed while the server is stopped; `rustvnc-server run` has the same options.

- **Password / Remember the password** (`rustvnc-server hash-password`): the password is forgotten when the app closes unless you turn this on. Then only its Argon2id hash is stored, and an empty password field means the saved one. Viewers that support neither `RA256` nor a login with a user name cannot connect with a hash; for those, turn the switch off and enter the password at every start. If a password should be remembered but is missing, the server does not start. The standalone server accepts a hash wherever it accepts a password:
  ```bash
  rustvnc-server hash-password   # asks for the password on standard input
  ```
- **Shared screen** (`--monitor NUMBER|all`): shown when the computer has more than one monitor. On Windows the main screen is shared unless you choose another one or all of them. Viewers can switch between the monitors of a computer that shares all of them. On Wayland you choose the monitor in the dialog of the system instead.
- **File transfer** (`--files FOLDER|off|all`): by default, viewers whose role allows it can reach every file that you can open. Choose a **Shared folder** to limit them to it and what is in it, or switch file transfer off.
- **Videos** (`--h264 hardware|software|off`, Windows only): while a part of the screen shows a video or keeps moving, it is sent as H.264 to viewers that support it, which needs far less data. As soon as it stops, the area is sent again with sharp pixels. The graphics hardware does the work; if it cannot, the server uses the normal encodings. `software` compresses with the processor instead. There is no setting for it in the app.
- **Close idle connections** (`--idle-timeout MINUTES`): disconnects viewers that send no input and transfer no files for that long. Viewers that may only watch stay connected. The viewer does not reconnect by itself after such a timeout.

### Connection history

**Settings -> History** lists finished connections in both directions with user, time, length and encryption. It stays on this computer, keeps the last 500 connections and can be cleared or turned off there. Rejected attempts are only in the log file.

## Session Controls & Shortcuts

- **Toolbar:**
  - Three menus hold the session controls. **View** has scaling, monitors, quality and pointer options. **Keyboard** has key combinations, system shortcuts, view only and clipboard options. **Tools** has files, chat, drawing, recording, audio and power.
  - **Windowed mode:** The toolbar sits above the remote desktop and never covers it. Hide it with the arrow at its right end; **Show toolbar** in the status bar brings it back.
  - **Full screen:** The toolbar appears when the pointer touches the top edge. Use the pin to keep it visible.
- **Status bar:** The line below the remote desktop shows whether the connection is encrypted, whether you are only viewing, the resolution, the frame rate and the delay.
- **Keyboard Grab (`Ctrl+Shift+G`):** Sends system shortcuts (`Alt+Tab`, `Win` / `Super`, `Ctrl+Esc`, `Alt+F4`, `PrtSc`) to the remote desktop instead of the local one. Turned on automatically in fullscreen and off in windowed mode; toggle it anytime with **Keyboard -> Send system shortcuts to remote** or with the shortcut.
  - It only works while the session has the keyboard focus, and not with **View only**. `F8` (session menu), `F11` (full screen) and `Ctrl+Shift+G` stay local so that you can always leave.
  - While it is on, `Ctrl+K`, `Ctrl+W` and `Ctrl+Tab` also go to the remote desktop. While it is off they focus the address field, close the tab and switch tabs.
  - `Ctrl+Alt+Del` always stays with the local system; send it from the **Keyboard** menu.
  - On Linux it needs an X11 desktop or a Wayland compositor that supports `keyboard-shortcuts-inhibit` (GNOME, KDE Plasma, Sway and others). It is not available on macOS.
- **Keyboard Menu:** Send `Ctrl+Alt+Del`, `Alt+Tab`, `Win/Super`, `PrtSc`, `Ctrl+Shift+Esc`, or type clipboard text as keystrokes (useful on login screens where clipboard paste is disabled).
- **Multi-Session & Multi-Monitor:**
  - Open multiple servers as tabs in one window.
  - Choose **Tools -> Open in separate window** to move a session to its own window, and **Move back to main window** to return it.
  - Under **View -> Monitors**, show all monitors or a single one, or open each monitor in its own window.
- **Additional Channels:**
  - **Screen Recorder:** Saves frames to an AVI file in your data directory.
  - **Files:** See [File transfer](#file-transfer).
  - **Chat:** Real-time session chat over RFB `TextChat (11)`.
  - **Audio:** PCM playback stream over `QEMU Audio (-259)`. On Linux it is played with `pw-cat`, `paplay` or `aplay`, whichever is installed and works.
  - **Annotations:** Draw pen, highlighter, arrow, and laser pointers over the viewport.
  - **Remote Power (`XVP`):** Confirmed Shutdown / Reboot / Reset over RFB `xvp (250)`.

### File transfer

**Tools -> Files** shows the folders of both computers next to each other. It works with `rustvnc-server`, UltraVNC and other servers that support the UltraVNC protocol `rfbFileTransfer (7)`.

- **Upload** or **download** files and whole folders with the button in the row, or drop them on the session window to upload. They wait in a queue and are transferred one after another.
- If a file or folder with the same name exists, RustVNC asks before replacing it. A file is only replaced once the new one has arrived completely. Names that could leave the chosen folder are refused.
- If some files of a folder cannot be transferred, the others still are, and the window lists what is missing.
- Single files have to be smaller than 4 GiB. An interrupted transfer starts from the beginning.
- On the remote computer you can also create a folder, and delete files and folders.
- Turn off **Allow file transfer** in the same window to block transfers in this session.

## Security, TOFU & Credentials

- **Encryption Policy (`Encryption`):**
  - `AlwaysMaximum` — requires `RA256`, `RA2`, or `VeNCrypt` TLS/X.509.
  - `PreferOn` *(default)* — negotiates strongest encryption; prompts before falling back to `VncAuth`/`None`.
  - `PreferOff` / `AlwaysOff` — legacy compatibility modes.
- **TOFU Host Verification (`SecVerifier`):** On first connection to an encrypted server, `rustvnc` displays the SHA-256 fingerprint and human-readable word digest. If the host key changes, or if a known server switches between X.509 and RSA identity types, a strong warning prompts you to reject or explicitly trust the new identity.
- **Encryption Downgrade Protection & Known Servers:** If a server previously completed an encrypted connection and later negotiates an unencrypted session, `rustvnc` displays a downgrade warning even if an older unencrypted approval exists; downgrade approvals apply only once and cannot be remembered. Open **Settings -> Servers** to inspect or remove saved identities and unencrypted approvals (removing a server's records also clears its encrypted-session history so you can start over).
- **Standalone Server Auth & Rate Limits (`rustvnc-server`):** When `--username` and `--password` are set, only username/password methods (`X509Plain` and `RA256` with username) are enabled by default. Use `--allow-x509-vnc` to opt in to `X509Vnc` or `--allow-vnc-auth` for legacy unencrypted `VncAuth` (both DES-based, using only the first 8 password bytes). The server enforces handshake timeouts, per-IP pending-handshake caps, and temporary IP blocking after 5 consecutive failed logins.
- **Server Redirects (`ClientRedirect -311`):** Before following a server-requested redirect, `rustvnc` displays the sanitized destination address and closes the prior connection upon acceptance. The current session's password is never sent to the new server; if the new host requires authentication (and you do not already have a saved password for that new host and account), the credentials dialog opens in the same tab.
- **Credential Storage:** Saved passwords are stored per `(host, port, username)` so multiple users on the same server never share or overwrite each other's entry (older `host:port` entries continue to work when unambiguous and are migrated only after a successful login). The native OS Keyring is used by default (Windows Credential Manager, macOS Keychain, Linux Secret Service). See [Master password](#master-password) for the alternative. Set `RememberPasswords = false` in `config.toml` to disable saving passwords. Clearing password buffers and UI input undo history is best-effort and cannot guarantee that copies never linger in OS, GPU, or allocator memory.

### Master password

By default the operating system keeps saved passwords, and you never type a master password. If you do not want that, **Settings -> Passwords** can keep them in a file that is encrypted with a master password (`Argon2id` + `AES-256-GCM`):

1. Create the vault with a master password of at least 8 characters.
2. Switch **Where passwords are kept** to **Master password vault**. You can move the saved passwords at the same time; each one is checked in the new place before it is removed from the old one.

- RustVNC asks for the master password when it needs a saved password while the vault is locked. You can also connect without the saved password.
- The vault locks when RustVNC closes, with **Lock now**, and after the time in **Lock when idle** (15 minutes, or **Never**).
- You can change the master password while the vault is unlocked. **It cannot be recovered.** If you forget it, delete the vault and enter the passwords of your servers again.

## Log Files

RustVNC writes its log to `logs/rustvnc.log` in the data directory shown under **Settings -> System**; `rustvnc-server run` uses `logs/rustvnc-server.log` there, and the Windows service writes `rustvnc-server.log` next to its password file. When a file reaches 2 MB it becomes `rustvnc.1.log` and a new one starts; three older files are kept. `--log-level` sets how much is written. The log contains addresses of computers and user names, but no passwords.

## Diagnostics Bundle

To share troubleshooting logs safely without leaking passwords or tokens:
- **GUI:** Open **Settings -> System** and choose **Export** next to **Diagnostics package**.
- **CLI:**
  ```bash
  rustvnc diagnostics --output rustvnc-diag.zip
  ```
The archive contains `system_info.json`, `config_summary.toml`, `bookmarks_redacted.json`, and `logs.txt` (up to 1 MB of the newest log entries), with passwords, bearer tokens, API keys, and proxy URL credentials automatically replaced by `[REDACTED]`.

## Process Hardening Opt-Out

By default (`RestrictedMode = true`), `rustvnc` enables OS-level process mitigations at startup (Windows `SetProcessMitigationPolicy` for DEP/ASLR/ExtensionPointDisable/ImageLoad; Linux `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`, and seccomp-bpf).

If an enterprise AV/EDR hook or legacy graphics overlay conflicts with a mitigation, you can opt out via any of:
1. CLI flag: `rustvnc --no-mitigations`
2. Environment variable: `RUSTVNC_DISABLE_MITIGATIONS=1`
3. `config.toml`: `RestrictedMode = false`

### Linux filesystem sandbox (optional)

Set `FilesystemSandbox = true` in `config.toml` to limit `rustvnc` with Landlock (kernel 5.13 or newer). It is off by default because it hides your own files from the application:

- Only the application's config, data and cache folders, `/tmp`, `/dev/shm` and `/run/user` are writable. System folders, fonts and the X11 cookie stay readable.
- File transfer and `.vnc` files work only inside those folders.
- Programs started from RustVNC, such as the browser opened for a release page, inherit the limits and may not start.

`rustvnc info` shows whether the sandbox is active.
