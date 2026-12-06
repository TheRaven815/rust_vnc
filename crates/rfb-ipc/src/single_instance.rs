//! Pure-Rust single-instance local IPC wakeup server & client (P4.1.5).
//!
//! Uses a localhost-only ephemeral TCP listener (`127.0.0.1:0`) paired with a random 256-bit
//! session token stored in `<data_dir>/instance.json`. When a second process is launched by
//! double-clicking a `.vnc` file or clicking a `rustvnc://` link, it authenticates over
//! loopback, forwards the target payload to the already-running desktop window, and exits.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// On-disk descriptor pointing secondary instances to the active primary instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstanceDescriptor {
    port: u16,
    token: String,
    pid: u32,
}

/// Wire message exchanged between a secondary launcher and the primary instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WakeupEnvelope {
    token: String,
    target: String,
}

/// Running primary-instance IPC listener handle (removes descriptor file on drop).
#[derive(Debug)]
pub struct SingleInstanceGuard {
    descriptor_path: PathBuf,
    port: u16,
}

impl SingleInstanceGuard {
    /// Returns the bound loopback port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.descriptor_path);
    }
}

/// Attempts to forward `target` (e.g., `rustvnc://...` or path to `.vnc`) to an already-running
/// primary instance described by `descriptor_path`.
///
/// Returns `Ok(true)` if an active instance accepted the handoff, or `Ok(false)` if no live
/// instance is reachable (so the caller should start as primary).
pub async fn try_forward_to_primary(descriptor_path: &Path, target: &str) -> std::io::Result<bool> {
    let Ok(raw) = std::fs::read_to_string(descriptor_path) else {
        return Ok(false);
    };
    let Ok(desc) = serde_json::from_str::<InstanceDescriptor>(&raw) else {
        return Ok(false);
    };

    let addr = format!("127.0.0.1:{}", desc.port);
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(&addr)).await
    else {
        return Ok(false);
    };

    let envelope = WakeupEnvelope {
        token: desc.token,
        target: target.to_owned(),
    };
    let mut line = serde_json::to_string(&envelope)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    if stream.write_all(line.as_bytes()).await.is_err() {
        return Ok(false);
    }
    let _ = stream.flush().await;

    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    match tokio::time::timeout(Duration::from_millis(500), reader.read_line(&mut reply)).await {
        Ok(Ok(n)) if n > 0 && reply.trim() == "OK" => Ok(true),
        _ => Ok(false),
    }
}

/// Starts the primary-instance loopback IPC listener on `127.0.0.1:0`, writes `descriptor_path`,
/// and returns `(SingleInstanceGuard, mpsc::Receiver<String>)` delivering forwarded targets.
pub async fn start_primary_instance(
    descriptor_path: PathBuf,
) -> std::io::Result<(SingleInstanceGuard, mpsc::Receiver<String>)> {
    if let Some(parent) = descriptor_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);

    let desc = InstanceDescriptor {
        port,
        token: token.clone(),
        pid: std::process::id(),
    };
    let json = serde_json::to_string(&desc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&descriptor_path, json)?;

    let (tx, rx) = mpsc::channel::<String>(32);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let expected_token = token.clone();
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                handle_wakeup_client(stream, &expected_token, &tx_clone).await;
            });
        }
    });

    Ok((
        SingleInstanceGuard {
            descriptor_path,
            port,
        },
        rx,
    ))
}

async fn handle_wakeup_client(stream: TcpStream, expected_token: &str, tx: &mpsc::Sender<String>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await
    else {
        return;
    };
    if n == 0 || line.len() > 16_384 {
        return;
    }
    let Ok(env) = serde_json::from_str::<WakeupEnvelope>(line.trim()) else {
        return;
    };
    if env.token != expected_token {
        return;
    }
    if tx.send(env.target).await.is_ok() {
        let mut inner = reader.into_inner();
        let _ = inner.write_all(b"OK\n").await;
        let _ = inner.flush().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn single_instance_forwards_uri_to_primary() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("rustvnc_ipc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let desc = dir.join("instance.json");

        // No primary yet
        assert!(!try_forward_to_primary(&desc, "rustvnc://192.0.2.11").await?);

        // Start primary
        let (guard, mut rx) = start_primary_instance(desc.clone()).await?;
        assert!(guard.port() > 0);

        // Secondary forwards URI
        assert!(try_forward_to_primary(&desc, "rustvnc://192.0.2.10:5900").await?);
        let received = rx.recv().await;
        assert_eq!(received.as_deref(), Some("rustvnc://192.0.2.10:5900"));

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
