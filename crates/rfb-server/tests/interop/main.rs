//! Compatibility with other VNC software: our viewer connects to `TigerVNC`, x11vnc and QEMU,
//! and the viewers `TigerVNC` and noVNC connect to our server. Every picture is compared with what
//! the other side really shows, and every key with what really arrived there.
//!
//! Needs Linux and the packages listed in `.github/workflows/interop.yml`:
//!
//! ```sh
//! cargo test -p rfb-server --test interop -- --ignored
//! ```
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]

#[path = "../common/mod.rs"]
mod common;
mod servers;
mod viewers;
mod x11;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Password used by all tests. DES based methods only look at eight characters.
const PASSWORD: &str = "geheim12";

/// Writes `PASSWORD` the way `vncpasswd` stores it.
fn write_password_file(path: &Path) {
    let file = std::fs::File::create(path).expect("password file");
    let mut child = Command::new("tigervncpasswd")
        .arg("-f")
        .stdin(Stdio::piped())
        .stdout(file)
        .spawn()
        .expect("tigervncpasswd");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{PASSWORD}").expect("password");
    drop(stdin);
    assert!(child.wait().expect("tigervncpasswd").success());
}
