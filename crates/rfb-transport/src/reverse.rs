//! Reverse VNC (Listening Viewer) TCP listener (`ListenMode`, default port `5500`).

use std::net::SocketAddr;

use rfb_core::{RfbError, branding};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::stream::BoxedStream;
use crate::tcp::TcpConfig;

/// Configuration for the Reverse VNC listening socket.
#[derive(Debug, Clone)]
pub struct ReverseListenerConfig {
    /// Local bind address (e.g. `"0.0.0.0:5500"` or `"[::]:5500"`).
    pub bind_addr: String,
    /// Socket tuning applied to accepted inbound connections.
    pub tcp: TcpConfig,
}

impl Default for ReverseListenerConfig {
    fn default() -> Self {
        Self {
            bind_addr: format!("0.0.0.0:{}", branding::DEFAULT_REVERSE_PORT),
            tcp: TcpConfig::default(),
        }
    }
}

/// An accepted inbound Reverse VNC connection initiated by a remote VNC server.
#[derive(Debug)]
pub struct InboundConnection {
    /// Accepted TCP transport stream ready for RFB client handshake.
    pub stream: BoxedStream,
    /// Remote VNC server socket address.
    pub peer_addr: SocketAddr,
}

/// Async Reverse VNC TCP listener that accepts incoming VNC server connections.
#[derive(Debug)]
pub struct ReverseListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    tcp: TcpConfig,
}

impl ReverseListener {
    /// Binds a listening TCP socket on `config.bind_addr`.
    pub async fn bind(config: ReverseListenerConfig) -> Result<Self, RfbError> {
        let listener = TcpListener::bind(&config.bind_addr)
            .await
            .map_err(RfbError::Io)?;
        let local_addr = listener.local_addr().map_err(RfbError::Io)?;
        tracing::info!(
            target: "ReverseVnc",
            %local_addr,
            "Listening for inbound Reverse VNC connections"
        );
        Ok(Self {
            listener,
            local_addr,
            tcp: config.tcp,
        })
    }

    /// Returns the actual bound local socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Waits for the next incoming VNC server connection or returns `RfbError::ProtocolViolation`
    /// / cancellation when `cancel` is triggered.
    pub async fn accept(&self, cancel: &CancellationToken) -> Result<InboundConnection, RfbError> {
        let (stream, peer_addr) = tokio::select! {
            () = cancel.cancelled() => {
                return Err(RfbError::SecurityRejected {
                    reason: "Reverse VNC listener cancelled".to_owned(),
                });
            }
            res = self.listener.accept() => res.map_err(RfbError::Io)?,
        };

        tune_accepted_socket(&stream, &self.tcp)?;
        tracing::info!(
            target: "ReverseVnc",
            %peer_addr,
            local = %self.local_addr,
            "Accepted inbound Reverse VNC connection"
        );

        Ok(InboundConnection {
            stream: BoxedStream::new(stream, "reverse-tcp"),
            peer_addr,
        })
    }
}

fn tune_accepted_socket(stream: &TcpStream, config: &TcpConfig) -> Result<(), RfbError> {
    stream.set_nodelay(config.nodelay)?;
    if let Some(keepalive_time) = config.keepalive_time {
        let mut ka = TcpKeepalive::new().with_time(keepalive_time);
        if let Some(interval) = config.keepalive_interval {
            ka = ka.with_interval(interval);
        }
        let sock_ref = SockRef::from(stream);
        sock_ref.set_tcp_keepalive(&ka)?;
    }
    Ok(())
}
