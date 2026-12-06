//! Optional live VNC server interop smoke test profile.
//!
//! Run manually against a local or LAN VNC server (`RealVNC` Server, `TigerVNC`, `x11vnc`, etc.):
//! ```powershell
//! $env:VNC_TEST_HOST = "127.0.0.1:5900"
//! cargo test -p rfb-client --test live_interop -- --ignored --nocapture
//! ```

use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[tokio::test]
#[ignore = "requires a reachable live VNC server configured via VNC_TEST_HOST"]
async fn live_server_reads_rfb_version_banner() -> std::io::Result<()> {
    let host = std::env::var("VNC_TEST_HOST").map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "set VNC_TEST_HOST (e.g. 127.0.0.1:5900) to run live interop tests",
        )
    })?;

    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&host))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP connect timed out")
        })??;

    let mut banner = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut banner))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "banner read timed out")
        })??;

    let banner_str = std::str::from_utf8(&banner)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    println!("Live VNC server {host} banner: {banner_str:?}");
    assert!(
        banner_str.starts_with("RFB ") && banner_str.ends_with('\n'),
        "unexpected RFB banner: {banner_str:?}"
    );
    Ok(())
}
