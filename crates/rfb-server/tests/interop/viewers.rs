//! Other viewers connect to our server.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use rfb_core::keysym::sym;
use rfb_server::input::keysym_to_unicode;
use rfb_server::{
    AuthConfig, HostClipboard, RecordedInput, RecordingInputInjector, RfbServer, Role,
    ServerConfig, ServerHandle, StaticApprover, UserAccount,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::common::{FakeClipboard, FakeScreen};
use crate::x11::{Display, Program, eventually, free_port};
use crate::{PASSWORD, write_password_file};

const WIDTH: u16 = 403;
const HEIGHT: u16 = 245;

struct Host {
    server: ServerHandle,
    screen: FakeScreen,
    input: RecordingInputInjector,
    clipboard: FakeClipboard,
}

impl Host {
    async fn start(auth: AuthConfig, identity: &Path) -> Self {
        let screen = FakeScreen::new(1, WIDTH, HEIGHT);
        let input = RecordingInputInjector::new();
        let clipboard = FakeClipboard::default();
        let config = ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            identity_path: Some(identity.to_owned()),
            ..ServerConfig::default()
        };
        let server = RfbServer::start_with_clipboard(
            config,
            screen.capturer(),
            Box::new(input.clone()),
            Some(Box::new(clipboard.clone())),
            Arc::new(StaticApprover::allow()),
        )
        .await
        .expect("start server");
        Self {
            server,
            screen,
            input,
            clipboard,
        }
    }

    async fn received_key(&self, down: bool, keysym: u32) {
        eventually(&format!("key {keysym:#x} {down}"), || {
            // Some letters have two key symbols: an old one and the Unicode one.
            let letter = keysym_to_unicode(keysym);
            self.input
                .snapshot()
                .iter()
                .any(|event| {
                    matches!(event, RecordedInput::Key { down: d, keysym: k, .. }
                        if *d == down
                            && (*k == keysym
                                || letter.is_some() && keysym_to_unicode(*k) == letter))
                })
                .then_some(())
        })
        .await;
    }
}

fn password_only() -> AuthConfig {
    AuthConfig {
        vnc_password: Some(Zeroizing::new(PASSWORD.to_owned())),
        allow_unencrypted_vnc_auth: true,
        ..AuthConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs TigerVNC and Xvfb"]
async fn tigervnc_viewer() {
    let files = tempfile::tempdir().expect("folder");
    let identity = files.path().join("identity.pem");
    let password = files.path().join("password");
    write_password_file(&password);
    let mut auth = password_only();
    auth.users
        .push(UserAccount::new("deniz", PASSWORD, Role::Admin));
    auth.allow_none = true;
    let host = Host::start(auth, &identity).await;
    let mut seed = 1;

    for (encoding, security, more) in [
        ("Tight", "VncAuth", &["-CompressLevel=2"][..]),
        ("Tight", "X509Vnc", &["-CompressLevel=9"]),
        ("ZRLE", "X509Plain", &[]),
        ("Hextile", "X509None", &[]),
        ("Raw", "None", &[]),
    ] {
        let display = Display::virtual_screen(700, 500);
        let _viewer = Program::start(
            Command::new("xtigervncviewer")
                .env("HOME", files.path())
                .env("VNC_USERNAME", "deniz")
                .env("VNC_PASSWORD", PASSWORD)
                .args(["-display", &display.name])
                .arg(format!("-SecurityTypes={security}"))
                .arg(format!("-X509CA={}", identity.display()))
                .arg(format!("-PreferredEncoding={encoding}"))
                .args(["-AutoSelect=0", "-FullColor=1", "-NoJPEG=1"])
                .args(["-RemoteResize=0", "-ReconnectOnError=0"])
                .args(more)
                .arg(format!("localhost::{}", host.server.local_addr.port())),
        );
        // The second picture has to arrive as a change of the first one.
        for _ in 0..2 {
            seed += 1;
            let expected = host.screen.show(seed, WIDTH, HEIGHT);
            eventually(&format!("{encoding} {security} picture {seed}"), || {
                display.shows(WIDTH, HEIGHT, &expected).then_some(())
            })
            .await;
        }
        if encoding != "Raw" {
            continue;
        }

        display.focus_window();
        display.move_mouse(200, 120);
        eventually("mouse", || {
            host.input
                .snapshot()
                .iter()
                .any(|event| matches!(event, RecordedInput::Pointer { .. }))
                .then_some(())
        })
        .await;
        for keysym in [sym::TAB, sym::CONTROL_L, u32::from(b'c')] {
            display.key(true, keysym);
            host.received_key(true, keysym).await;
        }
        for keysym in [u32::from(b'c'), sym::CONTROL_L, sym::TAB] {
            display.key(false, keysym);
            host.received_key(false, keysym).await;
        }
        // The screen of the host gets another size while the viewer is connected.
        for (width, height) in [(320, 200), (511, 301)] {
            seed += 1;
            let expected = host.screen.show(seed, width, height);
            eventually(&format!("size {width}x{height}"), || {
                display.shows(width, height, &expected).then_some(())
            })
            .await;
        }
    }
    host.server.shutdown().await;
}

/// Connects, presses keys, sends a clipboard text and reports what the canvas shows.
const PAGE: &str = r"<!DOCTYPE html><meta charset=utf-8><body><script type=module>
import RFB from './core/rfb.js';
const query = new URLSearchParams(location.search);
const report = (path, body) =>
  fetch(`http://127.0.0.1:${query.get('report')}${path}`, {method: 'POST', mode: 'no-cors', body});
const rfb = new RFB(document.body, `ws://${location.host}/websockify`,
  {credentials: {password: query.get('password')}});
rfb.qualityLevel = 9;
rfb.addEventListener('disconnect', event => report('/disconnect'));
rfb.addEventListener('securityfailure', event => report('/securityfailure'));
rfb.addEventListener('connect', async () => {
  const canvas = document.querySelector('canvas');
  const press = (type, key, code) =>
    canvas.dispatchEvent(new KeyboardEvent(type, {key, code, bubbles: true}));
  for (const [key, code] of [['Tab', 'Tab'], ['ğ', 'BracketLeft']]) {
    press('keydown', key, code);
    press('keyup', key, code);
  }
  let pasted = false;
  for (;;) {
    const {width, height} = canvas;
    // At the first size, noVNC may not know yet that the server takes more than Latin-1.
    if (width === 320 && !pasted) {
      pasted = true;
      rfb.clipboardPasteFrom('Çığ düştü €');
    }
    if (width && height) {
      const image = canvas.getContext('2d').getImageData(0, 0, width, height);
      await report(`/${width}x${height}`, image.data);
    }
    await new Promise(done => setTimeout(done, 100));
  }
});
</script>";

/// One report of the page: its path and body.
async fn next_report(listener: &TcpListener) -> std::io::Result<(String, Vec<u8>)> {
    let (stream, _) = listener.accept().await?;
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut length = 0;
    loop {
        line.clear();
        stream.read_line(&mut line).await?;
        let header = line.trim().to_ascii_lowercase();
        if header.is_empty() {
            break;
        }
        if let Some(value) = header.strip_prefix("content-length:") {
            length = value.trim().parse().map_err(std::io::Error::other)?;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await?;
    stream.shutdown().await?;
    Ok((path, body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs noVNC, websockify and Chrome"]
async fn novnc_viewer() {
    let files = tempfile::tempdir().expect("folder");
    let host = Host::start(password_only(), &files.path().join("identity.pem")).await;

    let web = files.path().join("web");
    std::fs::create_dir(&web).expect("folder");
    for part in ["core", "vendor"] {
        std::os::unix::fs::symlink(Path::new("/usr/share/novnc").join(part), web.join(part))
            .expect("noVNC");
    }
    std::fs::write(web.join("test.html"), PAGE).expect("page");
    let port = free_port();
    let _websockify = Program::listening(
        Command::new("websockify")
            .arg("--web")
            .arg(&web)
            .arg(format!("127.0.0.1:{port}"))
            .arg(host.server.local_addr.to_string()),
        port,
    )
    .await;

    let reports = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let report_port = reports.local_addr().expect("address").port();
    let _browser = Program::start(
        Command::new("google-chrome")
            .args(["--headless=new", "--no-sandbox", "--disable-gpu"])
            .args(["--no-first-run", "--disable-background-networking"])
            .arg(format!(
                "--user-data-dir={}",
                files.path().join("chrome").display()
            ))
            .arg(format!(
                "http://127.0.0.1:{port}/test.html?report={report_port}&password={PASSWORD}"
            )),
    );

    for (seed, width, height) in [(1, WIDTH, HEIGHT), (2, WIDTH, HEIGHT), (3, 320, 200)] {
        let expected = host.screen.show(seed, width, height);
        let what = format!("noVNC picture {seed}");
        let mut last = String::new();
        let shown = async {
            loop {
                let (path, body) = next_report(&reports).await.expect("report");
                assert!(!path.contains("ect") && !path.contains("fail"), "{path}");
                if path == format!("/{width}x{height}") {
                    // noVNC always allows JPEG. A wrong picture has a difference of about 60.
                    let total: u64 = body
                        .iter()
                        .zip(&expected)
                        .map(|(a, b)| u64::from(a.abs_diff(*b)))
                        .sum();
                    let mean = total / u64::try_from(expected.len()).expect("length");
                    last = format!("{path} differs by {mean}");
                    if mean < 5 {
                        break;
                    }
                }
            }
        };
        let result = tokio::time::timeout(crate::x11::PATIENCE, shown).await;
        assert!(result.is_ok(), "{what}: {last}");
    }

    for keysym in [sym::TAB, sym::UNICODE_OFFSET | u32::from('ğ')] {
        host.received_key(true, keysym).await;
        host.received_key(false, keysym).await;
    }
    eventually("clipboard", || {
        (host.clipboard.clone().read().as_deref() == Some("Çığ düştü €")).then_some(())
    })
    .await;
    host.server.shutdown().await;
}
