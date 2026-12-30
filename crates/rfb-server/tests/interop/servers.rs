//! Our viewer connects to other servers.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rfb_client::{SessionConfig, SessionEvent, SessionHandle, SessionInput, connect};
use rfb_core::keysym::sym;
use rfb_core::{Encoding, EncodingId, PseudoEncoding, SecurityTypeId, pointer_buttons};
use rfb_crypto::{AutoTofuCallback, InMemoryTrustStore, SecVerifier, SecurityPolicy};
use rfb_decode::QualityMode;
use zeroize::Zeroizing;

use crate::common::picture;
use crate::x11::{Display, PATIENCE, Program, eventually, free_port};
use crate::{PASSWORD, write_password_file};

const WIDTH: u16 = 403;
const HEIGHT: u16 = 245;

/// Settings for a server on this computer that may be unencrypted.
fn viewer(port: u16) -> SessionConfig {
    let mut config = SessionConfig::new(format!("127.0.0.1:{port}"));
    let trust = AutoTofuCallback {
        allow_unencrypted: true,
    };
    config.verifier = SecVerifier::new(Arc::new(InMemoryTrustStore::new()), Arc::new(trust));
    config.password = Some(Zeroizing::new(PASSWORD.to_owned()));
    config
}

/// Offers one encoding, without JPEG, so that every pixel has to be exact.
fn only(encoding: Encoding) -> Vec<EncodingId> {
    let mut list = vec![EncodingId::Encoding(encoding)];
    if encoding == Encoding::CopyRect {
        list.push(EncodingId::Encoding(Encoding::Raw));
    }
    list.push(EncodingId::Pseudo(PseudoEncoding::LastRect));
    list
}

/// Waits until `what` happens, while reading all events of the session.
async fn wait_for<T>(
    session: &mut SessionHandle,
    what: &str,
    mut check: impl FnMut(&SessionHandle, Option<&SessionEvent>) -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if let Some(value) = check(session, None) {
            return value;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        let next = tokio::time::timeout(Duration::from_millis(50), session.event_rx.recv());
        match next.await {
            Ok(Some(SessionEvent::Closed { reason, detail })) => {
                panic!("{what}: session closed, {reason:?} {detail:?}")
            }
            Ok(Some(event)) => {
                if let Some(value) = check(session, Some(&event)) {
                    return value;
                }
            }
            Ok(None) => panic!("{what}: session ended"),
            Err(_) => {}
        }
    }
}

/// Waits until the viewer shows exactly these pixels.
async fn wait_for_picture(session: &mut SessionHandle, what: &str, size: (u16, u16), rgba: &[u8]) {
    wait_for(session, what, |session, _| {
        let (width, height, shown) = session.framebuffer.snapshot_rgba()?;
        ((width, height) == size && same_colours(&shown, rgba)).then_some(())
    })
    .await;
}

fn same_colours(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (a.as_chunks::<4>().0, b.as_chunks::<4>().0);
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a[..3] == b[..3])
}

/// Average difference of all colour values.
fn mean_difference(a: &[u8], b: &[u8]) -> f64 {
    let total: u64 = a
        .iter()
        .zip(b)
        .map(|(a, b)| u64::from(a.abs_diff(*b)))
        .sum();
    #[allow(clippy::cast_precision_loss)]
    let mean = total as f64 / a.len() as f64;
    mean
}

async fn disconnect(session: SessionHandle) {
    let _ = session.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(PATIENCE, session.task).await;
}

/// Draws several pictures and moves a part of the screen, once for each encoding.
async fn check_encodings(display: &Display, port: u16, encodings: &[Encoding]) {
    let mut seed = 0;
    for encoding in encodings {
        display.draw(WIDTH, HEIGHT, &picture(seed, WIDTH, HEIGHT));
        let mut config = viewer(port);
        config.encodings = only(*encoding);
        let mut session = connect(config).await.expect("connect");
        for step in 0..5 {
            match step {
                3 => display.move_area((10, 90), (22, 31), (300, 120)),
                // Servers may send noise in another encoding, but not one colour.
                4 => display.draw(
                    WIDTH,
                    HEIGHT,
                    &vec![90; WIDTH as usize * HEIGHT as usize * 4],
                ),
                _ => {
                    seed += 1;
                    display.draw(WIDTH, HEIGHT, &picture(seed, WIDTH, HEIGHT));
                }
            }
            let (width, height, expected) = display.screenshot();
            let what = format!("{encoding:?} step {step}");
            wait_for_picture(&mut session, &what, (width, height), &expected).await;
        }
        if *encoding != Encoding::CopyRect {
            wait_for(&mut session, &format!("{encoding:?} used"), |_, event| {
                matches!(event, Some(SessionEvent::StatsUpdated(stats))
                    if stats.last_encoding == Some(*encoding))
                .then_some(())
            })
            .await;
        }
        disconnect(session).await;
    }
}

/// The settings a user gets, with JPEG and changing quality.
async fn check_default_settings(display: &Display, port: u16) {
    display.draw(WIDTH, HEIGHT, &picture(70, WIDTH, HEIGHT));
    let mut session = connect(viewer(port)).await.expect("connect");
    for (step, mode) in [
        QualityMode::High,
        QualityMode::Low,
        QualityMode::Medium,
        QualityMode::Low,
        QualityMode::High,
    ]
    .into_iter()
    .enumerate()
    {
        let _ = session.input_tx.send(SessionInput::SetQualityMode(mode));
        let seed = 71 + u32::try_from(step).expect("step");
        display.draw(WIDTH, HEIGHT, &picture(seed, WIDTH, HEIGHT));
        let (_, _, expected) = display.screenshot();
        // A wrong picture has a difference of about 60, even at the lowest quality.
        wait_for(&mut session, &format!("{mode:?}"), |session, _| {
            let (_, _, shown) = session.framebuffer.snapshot_rgba()?;
            (mean_difference(&shown, &expected) < 20.0).then_some(())
        })
        .await;
    }
    disconnect(session).await;
}

struct TigerVnc {
    display: Display,
    port: u16,
    _files: tempfile::TempDir,
}

fn tigervnc(security: &str) -> TigerVnc {
    let files = tempfile::tempdir().expect("folder");
    let path = |name: &str| files.path().join(name);
    write_password_file(&path("password"));
    write_certificates(files.path());
    let mut random = rand::rng();
    let key = rsa::PrivateKey::new(&mut random, 2048).expect("RSA key");
    let pem = rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&key, rsa::pkcs8::LineEnding::LF);
    std::fs::write(path("rsa.pem"), pem.expect("RSA key").as_bytes()).expect("RSA key");

    let port = free_port();
    let display = Display::start(
        Command::new("Xtigervnc")
            .args(["-geometry", &format!("{WIDTH}x{HEIGHT}"), "-depth", "24"])
            .args(["-rfbport", &port.to_string(), "-localhost=1"])
            .args(["-AlwaysShared=1", "-SecurityTypes", security])
            // RA2 with the VNC password instead of an account of this computer.
            .args(["-RequireUsername=0", "-BlacklistThreshold=100"])
            .arg("-PasswordFile")
            .arg(path("password"))
            .arg("-X509Cert")
            .arg(path("server-cert.pem"))
            .arg("-X509Key")
            .arg(path("server-key.pem"))
            .arg("-RSAKey")
            .arg(path("rsa.pem")),
    );
    TigerVnc {
        display,
        port,
        _files: files,
    }
}

/// `ca-cert.pem`, `server-cert.pem` and `server-key.pem`, as QEMU expects them.
fn write_certificates(folder: &Path) {
    let write = |name: &str, content: String| {
        std::fs::write(folder.join(name), content).expect("certificate");
    };
    let ca_key = KeyPair::generate().expect("key");
    let mut ca = CertificateParams::new(Vec::new()).expect("certificate");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    write(
        "ca-cert.pem",
        ca.self_signed(&ca_key).expect("certificate").pem(),
    );
    let key = KeyPair::generate().expect("key");
    let mut server = CertificateParams::new(vec!["localhost".to_owned()]).expect("certificate");
    server.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let signed = server.signed_by(&key, &Issuer::new(ca, ca_key));
    write("server-cert.pem", signed.expect("certificate").pem());
    write("server-key.pem", key.serialize_pem());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs TigerVNC"]
async fn tigervnc_server_encodings() {
    let server = tigervnc("None");
    let encodings = [
        Encoding::Raw,
        Encoding::CopyRect,
        Encoding::Rre,
        Encoding::Hextile,
        Encoding::Zrle,
        Encoding::Tight,
    ];
    check_encodings(&server.display, server.port, &encodings).await;
    check_default_settings(&server.display, server.port).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs TigerVNC"]
async fn tigervnc_server_security_types() {
    for (name, expected, encrypted) in [
        ("VncAuth", SecurityTypeId::VncAuth, false),
        ("X509None", SecurityTypeId::VeNCrypt, true),
        ("X509Vnc", SecurityTypeId::VeNCrypt, true),
        ("RA2", SecurityTypeId::Ra2, true),
        ("RA2_256", SecurityTypeId::Ra256, true),
        ("RA2ne", SecurityTypeId::Ra2ne, false),
        ("RA2ne_256", SecurityTypeId::Ra2ne256, false),
    ] {
        let server = tigervnc(name);
        server
            .display
            .draw(WIDTH, HEIGHT, &picture(5, WIDTH, HEIGHT));
        let config = || {
            let mut config = viewer(server.port);
            config.encodings = only(Encoding::Zrle);
            config.security_policy = SecurityPolicy {
                explicit_order: Some(vec![expected]),
                ..SecurityPolicy::default()
            };
            config
        };
        let mut session = connect(config())
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(session.info.security_type, expected, "{name}");
        assert_eq!(session.info.encrypted, encrypted, "{name}");
        let (width, height, screen) = server.display.screenshot();
        wait_for_picture(&mut session, name, (width, height), &screen).await;
        disconnect(session).await;

        if name != "X509None" {
            let mut wrong = config();
            wrong.password = Some(Zeroizing::new("falsch".to_owned()));
            assert!(
                connect(wrong).await.is_err(),
                "{name} with a wrong password"
            );
        }
    }
}

/// Copies a text in each direction.
async fn check_clipboard(session: &mut SessionHandle, display: &Display) {
    let text = "Çığ düştü €";
    let copied = SessionInput::SetClipboardText(text.to_owned());
    session.input_tx.send(copied).expect("send");
    eventually("clipboard of the server", || {
        let output = Command::new("xclip")
            .args(["-display", &display.name, "-selection", "clipboard", "-o"])
            .output()
            .expect("xclip");
        (output.stdout == text.as_bytes()).then_some(())
    })
    .await;
    let mut xclip = Command::new("xclip")
        .args(["-display", &display.name, "-selection", "clipboard", "-i"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("xclip");
    let mut stdin = xclip.stdin.take().expect("stdin");
    stdin.write_all("Şimdi geri".as_bytes()).expect("text");
    drop(stdin);
    let _ = xclip.wait();
    wait_for(session, "clipboard of the viewer", |_, event| {
        matches!(event, Some(SessionEvent::ClipboardText(text)) if text == "Şimdi geri")
            .then_some(())
    })
    .await;
}

/// Keys, mouse, clipboard and a change of the screen size.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs TigerVNC and xclip"]
async fn tigervnc_server_input_and_resize() {
    let server = tigervnc("None");
    let display = &server.display;
    display.watch_keys();
    let mut config = viewer(server.port);
    config.encodings = [only(Encoding::Zrle), rfb_client::default_pseudo_encodings()].concat();
    let mut session = connect(config).await.expect("connect");
    let input = session.input_tx.clone();
    let send = |event| input.send(event).expect("send");
    wait_for(&mut session, "extensions", |_, event| match event {
        Some(SessionEvent::StatsUpdated(stats)) => {
            (stats.qemu_extended_keys && stats.extended_desktop_size && stats.extended_clipboard)
                .then_some(())
        }
        _ => None,
    })
    .await;

    // With a key code as the keyboard sends it, and without one like text from another layout.
    let letter = |ch: char| rfb_core::keysym::char_to_keysym(ch).expect("letter");
    let keys = [
        (true, false, sym::TAB, Some(0x0F)),
        (false, false, sym::TAB, Some(0x0F)),
        (true, false, sym::CONTROL_L, Some(0x1D)),
        (true, true, letter('c'), Some(0x2E)),
        (false, true, letter('c'), Some(0x2E)),
        (false, true, sym::CONTROL_L, Some(0x1D)),
        (true, false, letter('ğ'), None),
        (false, false, letter('ğ'), None),
        (true, false, letter('ı'), None),
        (false, false, letter('ı'), None),
        (true, false, letter('€'), None),
        (false, false, letter('€'), None),
    ];
    for (down, ctrl, keysym, keycode) in keys {
        send(SessionInput::ExtendedKeyEvent {
            down,
            keysym,
            keycode,
        });
        let what = format!("key {keysym:#x} {down}");
        // The server may press Shift or AltGr itself to reach a symbol.
        eventually(&what, || {
            std::iter::from_fn(|| display.next_key()).find(|(found, with_ctrl, symbols)| {
                *found == down && *with_ctrl == ctrl && symbols.contains(&keysym)
            })
        })
        .await;
    }

    for (mask, pressed, x, y) in [
        (0, [false, false, false], 17, 33),
        (pointer_buttons::LEFT, [true, false, false], 17, 33),
        (pointer_buttons::LEFT, [true, false, false], 400, 244),
        (0, [false, false, false], 400, 244),
        (pointer_buttons::RIGHT, [false, false, true], 0, 0),
        (0, [false, false, false], 0, 0),
    ] {
        send(SessionInput::PointerEvent {
            button_mask: mask,
            x,
            y,
        });
        let expected = (
            i16::try_from(x).expect("x"),
            i16::try_from(y).expect("y"),
            pressed,
        );
        eventually(&format!("mouse {expected:?}"), || {
            (display.pointer() == expected).then_some(())
        })
        .await;
    }

    check_clipboard(&mut session, display).await;

    for (width, height) in [(640, 480), (333, 222), (800, 600)] {
        send(SessionInput::RequestDesktopSize { width, height });
        eventually("new screen size", || {
            let (now_width, now_height, _) = display.screenshot();
            ((now_width, now_height) == (width, height)).then_some(())
        })
        .await;
        display.draw(width, height, &picture(u32::from(width), width, height));
        let (_, _, screen) = display.screenshot();
        wait_for_picture(&mut session, "resized", (width, height), &screen).await;
    }
    disconnect(session).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs x11vnc and Xvfb"]
async fn x11vnc_server() {
    let display = Display::virtual_screen(WIDTH, HEIGHT);
    let files = tempfile::tempdir().expect("folder");
    let password = files.path().join("password");
    write_password_file(&password);
    let port = free_port();
    let _server = Program::listening(
        Command::new("x11vnc")
            .args(["-display", &display.name, "-rfbport", &port.to_string()])
            .args(["-localhost", "-no6", "-forever", "-shared", "-quiet"])
            .args(["-nocursor", "-wait", "10", "-defer", "10", "-rfbauth"])
            .arg(&password),
        port,
    )
    .await;
    let encodings = [
        Encoding::Raw,
        Encoding::CopyRect,
        Encoding::Rre,
        Encoding::CoRre,
        Encoding::Hextile,
        Encoding::Zlib,
        Encoding::Zrle,
        Encoding::Tight,
    ];
    check_encodings(&display, port, &encodings).await;
    check_default_settings(&display, port).await;
}

/// Fills the 320x200 screen with a pattern that depends on the last key, and waits for a key.
const BOOT_CODE: [u8; 34] = [
    0xB8, 0x13, 0x00, // mov ax, 0x13
    0xCD, 0x10, // int 0x10: 256 colours
    0x68, 0x00, 0xA0, // push 0xA000
    0x07, // pop es
    0x30, 0xDB, // xor bl, bl
    0x31, 0xFF, // draw: xor di, di
    0xB9, 0x00, 0xFA, // mov cx, 64000
    0x89, 0xF8, // next: mov ax, di
    0x00, 0xE0, // add al, ah
    0x00, 0xD8, // add al, bl
    0xAA, // stosb
    0xE2, 0xF7, // loop next
    0x30, 0xE4, // xor ah, ah
    0xCD, 0x16, // int 0x16: key code in ah
    0x88, 0xE3, // mov bl, ah
    0xEB, 0xEA, // jmp draw
    0x00,
];

/// The command line of QEMU itself.
struct Monitor(UnixStream);

impl Monitor {
    fn run(&mut self, command: &str) -> String {
        writeln!(self.0, "{command}").expect("command");
        self.answer()
    }

    fn answer(&mut self) -> String {
        let mut answer = Vec::new();
        while !answer.ends_with(b"(qemu) ") {
            let mut byte = [0];
            self.0.read_exact(&mut byte).expect("answer");
            answer.extend(byte);
        }
        String::from_utf8_lossy(&answer).into_owned()
    }

    fn screenshot(&mut self, file: &Path) -> Option<(u16, u16, Vec<u8>)> {
        self.run(&format!("screendump {}", file.display()));
        let ppm = std::fs::read(file).ok()?;
        // "P6\n<width> <height>\n255\n" and three bytes per pixel.
        let mut parts = ppm.splitn(4, |byte| *byte == b'\n');
        let _ = parts.next()?;
        let size = std::str::from_utf8(parts.next()?).ok()?;
        let _ = parts.next()?;
        let (width, height) = size.split_once(' ')?;
        let rgb = parts.next()?.as_chunks::<3>().0;
        let rgba = rgb.iter().flat_map(|[r, g, b]| [*r, *g, *b, 255]).collect();
        Some((width.parse().ok()?, height.parse().ok()?, rgba))
    }
}

/// Starts a machine whose disk, certificates and monitor socket are in `folder`.
async fn start_qemu(folder: &Path, port: u16, security: &str) -> Program {
    Program::listening(
        Command::new("qemu-system-x86_64")
            .args(["-display", "none", "-nodefaults", "-vga", "std", "-m", "64"])
            .args(["-accel", "tcg"])
            .args(["-object", &format!("secret,id=pw,data={PASSWORD}")])
            .arg("-object")
            .arg(format!(
                "tls-creds-x509,id=tls,endpoint=server,verify-peer=off,dir={}",
                folder.display()
            ))
            .arg("-drive")
            .arg(format!(
                "if=floppy,format=raw,file={}",
                folder.join("disk").display()
            ))
            .arg("-monitor")
            .arg(format!(
                "unix:{},server=on,wait=off",
                folder.join("monitor").display()
            ))
            .arg("-vnc")
            .arg(format!("127.0.0.1:{}{security}", port - 5900)),
        port,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs QEMU"]
async fn qemu_server() {
    let files = tempfile::tempdir().expect("folder");
    let path = |name: &str| files.path().join(name);
    write_certificates(files.path());
    let mut disk = vec![0; 512];
    disk[..BOOT_CODE.len()].copy_from_slice(&BOOT_CODE);
    disk[510..].copy_from_slice(&[0x55, 0xAA]);
    disk.resize(1_474_560, 0);
    std::fs::write(path("disk"), disk).expect("disk");

    for (security, expected, encrypted) in [
        ("", SecurityTypeId::None, false),
        (",password-secret=pw", SecurityTypeId::VncAuth, false),
        (",tls-creds=tls", SecurityTypeId::VeNCrypt, true),
        (
            ",tls-creds=tls,password-secret=pw",
            SecurityTypeId::VeNCrypt,
            true,
        ),
    ] {
        let port = free_port();
        let _ = std::fs::remove_file(path("monitor"));
        let _qemu = start_qemu(files.path(), port, security).await;
        let stream = UnixStream::connect(path("monitor")).expect("monitor");
        stream.set_read_timeout(Some(PATIENCE)).expect("timeout");
        let mut monitor = Monitor(stream);
        monitor.answer();
        // The first pixel is the key code, so 0 means that the first picture is complete.
        let last_pixel = |monitor: &mut Monitor| monitor.run("xp /1xb 0xaf9ff");
        // 0xf9ff: 0xff + 0xf9 = 0xf8.
        eventually("QEMU starts", || {
            last_pixel(&mut monitor).contains("0xf8").then_some(())
        })
        .await;

        for (encoding, keycode, keysym) in [
            (Encoding::Raw, 0x1E, u32::from(b'a')),
            (Encoding::Hextile, 0x0F, sym::TAB),
            (Encoding::Zlib, 0x2E, u32::from(b'c')),
            (Encoding::Zrle, 0x1A, 0x0100_011F),
            (Encoding::Tight, 0x39, u32::from(b' ')),
        ] {
            let mut config = viewer(port);
            config.encodings = [
                only(encoding),
                vec![EncodingId::Pseudo(PseudoEncoding::QemuExtendedKeyEvent)],
                vec![EncodingId::Pseudo(PseudoEncoding::DesktopSize)],
            ]
            .concat();
            let what = format!("{encoding:?} {security}");
            let mut session = connect(config)
                .await
                .unwrap_or_else(|err| panic!("{what}: {err}"));
            assert_eq!(session.info.security_type, expected);
            assert_eq!(session.info.encrypted, encrypted);
            wait_for(&mut session, &what, |_, event| match event {
                Some(SessionEvent::StatsUpdated(stats)) => stats.qemu_extended_keys.then_some(()),
                _ => None,
            })
            .await;
            for down in [true, false] {
                let _ = session.input_tx.send(SessionInput::ExtendedKeyEvent {
                    down,
                    keysym,
                    keycode: Some(keycode),
                });
            }
            let after = (0xF8 + keycode) & 0xFF;
            eventually(&format!("{what} key"), || {
                last_pixel(&mut monitor)
                    .contains(&format!("0x{after:02x}"))
                    .then_some(())
            })
            .await;
            wait_for(&mut session, &what, |session, _| {
                let (width, height, screen) = monitor.screenshot(&path("screen"))?;
                let (now_width, now_height, shown) = session.framebuffer.snapshot_rgba()?;
                ((now_width, now_height) == (width, height) && same_colours(&shown, &screen))
                    .then_some(())
            })
            .await;
            disconnect(session).await;
        }
    }
}
