//! Async network transport abstractions (TCP, buffered framed I/O, HTTP/SOCKS5 proxies,
//! Reverse VNC listener, and local mDNS discovery).

#![forbid(unsafe_code)]

pub mod buffered;
#[cfg(feature = "mdns")]
pub mod mdns;
pub mod proxy;
pub mod reverse;
pub mod stream;
pub mod tcp;

pub use buffered::{BufferedStream, DEFAULT_IO_BUFFER_SIZE};
#[cfg(feature = "mdns")]
pub use mdns::{DiscoveredServer, RFB_MDNS_SERVICE_TYPE, ServerAnnouncement, discover_vnc_servers};
pub use proxy::{
    ProxyAuth, ProxyConfig, connect_via_proxy, matches_winhttp_bypass, parse_winhttp_proxy_list,
};
pub use reverse::{InboundConnection, ReverseListener, ReverseListenerConfig};
pub use stream::{BoxedStream, IoStream};
pub use tcp::{TcpConfig, configure_socket, connect_tcp, parse_target};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rfb_core::RfbError;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn parse_target_supports_default_display_explicit_and_ipv6() -> Result<(), RfbError> {
        assert_eq!(
            parse_target("192.0.2.11", 5900)?,
            ("192.0.2.11".to_owned(), 5900)
        );
        assert_eq!(
            parse_target("myhost:5905", 5900)?,
            ("myhost".to_owned(), 5905)
        );
        assert_eq!(parse_target("myhost:2", 5900)?, ("myhost".to_owned(), 5902));
        assert_eq!(parse_target("myhost::59", 5900)?, ("myhost".to_owned(), 59));
        assert_eq!(parse_target("[::1]:5901", 5900)?, ("::1".to_owned(), 5901));
        assert_eq!(parse_target("[::1]", 5900)?, ("::1".to_owned(), 5900));
        assert_eq!(parse_target("::1", 5900)?, ("::1".to_owned(), 5900));
        assert!(parse_target("", 5900).is_err());
        assert!(parse_target(":5900", 5900).is_err());
        Ok(())
    }

    #[test]
    fn proxy_setting_parser_handles_direct_system_http_and_socks5() -> Result<(), RfbError> {
        assert!(matches!(
            ProxyConfig::parse_setting("")?,
            ProxyConfig::Direct
        ));
        assert!(matches!(
            ProxyConfig::parse_setting("none")?,
            ProxyConfig::Direct
        ));
        assert!(matches!(
            ProxyConfig::parse_setting("system")?,
            ProxyConfig::System
        ));

        let http = ProxyConfig::parse_setting("http://alice:p%40w%21@proxy.local:3128")?;
        assert!(matches!(
            http,
            ProxyConfig::HttpConnect { ref host, port: 3128, auth: Some(ref a), tls: false }
                if host == "proxy.local" && a.username == "alice" && a.password.as_str() == "p@w!"
        ));

        let https = ProxyConfig::parse_setting("https://proxy.local")?;
        assert!(matches!(
            https,
            ProxyConfig::HttpConnect { ref host, port: 443, auth: None, tls: true }
                if host == "proxy.local"
        ));

        let socks = ProxyConfig::parse_setting("socks5://127.0.0.1:1080")?;
        assert!(matches!(
            socks,
            ProxyConfig::Socks5 { ref host, port: 1080, auth: None } if host == "127.0.0.1"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn buffered_stream_enforces_size_limit_and_roundtrips() -> Result<(), RfbError> {
        let (a, mut b) = tokio::io::duplex(1024);
        let mut client = BufferedStream::new(BoxedStream::new(a, "duplex"))
            .with_timeouts(Some(Duration::from_secs(2)), Some(Duration::from_secs(2)));

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            let _ = b.read_exact(&mut buf).await;
            let _ = b.write_all(&5u32.to_be_bytes()).await;
            let _ = b.write_all(&buf).await;
            let _ = b.flush().await;
        });

        client.write_and_flush(b"hello").await?;
        let text = client.read_reason_string(64, "test").await?;
        assert_eq!(text, "hello");

        let oversized = client.read_vec_bounded(1024, 64, "oversized").await;
        assert!(matches!(oversized, Err(RfbError::LimitExceeded { .. })));

        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_connect_loopback_sets_nodelay_and_exchanges_bytes() -> Result<(), RfbError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let accept_task = tokio::spawn(async move {
            let Ok((mut srv, _)) = listener.accept().await else {
                return;
            };
            let _ = srv.write_all(b"RFB 003.008\n").await;
        });

        let (stream, connected_addr) =
            connect_tcp(&addr.ip().to_string(), addr.port(), &TcpConfig::default()).await?;
        assert_eq!(connected_addr, addr);
        let mut buffered = BufferedStream::new(stream);
        let mut banner = [0u8; 12];
        buffered.read_exact(&mut banner).await?;
        assert_eq!(&banner, b"RFB 003.008\n");

        let _ = accept_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn http_connect_proxy_establishes_tunnel_with_basic_auth() -> Result<(), RfbError> {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;

        let proxy_task = tokio::spawn(async move {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                return String::new();
            };
            let mut req_buf = vec![0u8; 512];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nRFB 003.008\n")
                .await;
            let _ = sock.flush().await;
            req
        });

        let proxy = ProxyConfig::HttpConnect {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            auth: Some(ProxyAuth {
                username: "u".to_owned(),
                password: Zeroizing::new("p".to_owned()),
            }),
            tls: false,
        };
        let (stream, _) =
            connect_via_proxy("192.0.2.10", 5900, &TcpConfig::default(), &proxy).await?;
        let mut buffered = BufferedStream::new(stream);
        let mut banner = [0u8; 12];
        buffered.read_exact(&mut banner).await?;
        assert_eq!(&banner, b"RFB 003.008\n");

        let req = proxy_task
            .await
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
        assert!(req.starts_with("CONNECT 192.0.2.10:5900 HTTP/1.1"));
        assert!(req.contains("Proxy-Authorization: Basic dTpw"));
        Ok(())
    }

    #[tokio::test]
    async fn socks5_proxy_establishes_tunnel_with_userpass_auth() -> Result<(), RfbError> {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;

        let proxy_task = tokio::spawn(async move {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                return;
            };
            // Greeting: 05 02 00 02
            let mut greet = [0u8; 4];
            let _ = sock.read_exact(&mut greet).await;
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            let _ = sock.write_all(&[0x05, 0x02]).await;

            // RFC 1929 auth: 01 03 usr 03 pwd
            let mut auth_hdr = [0u8; 2];
            let _ = sock.read_exact(&mut auth_hdr).await;
            let mut u = vec![0u8; usize::from(auth_hdr[1])];
            let _ = sock.read_exact(&mut u).await;
            let mut plen = [0u8; 1];
            let _ = sock.read_exact(&mut plen).await;
            let mut p = vec![0u8; usize::from(plen[0])];
            let _ = sock.read_exact(&mut p).await;
            assert_eq!(&u, b"usr");
            assert_eq!(&p, b"pwd");
            let _ = sock.write_all(&[0x01, 0x00]).await;

            // CONNECT request (IPv4 192.0.2.10:5900 -> 10 bytes)
            let mut conn = [0u8; 10];
            let _ = sock.read_exact(&mut conn).await;
            assert_eq!(conn[0..4], [0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&conn[4..8], &[192, 0, 2, 10]);
            assert_eq!(u16::from_be_bytes([conn[8], conn[9]]), 5900);

            // Reply OK + pipelined RFB banner
            let _ = sock
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x17, 0x0C])
                .await;
            let _ = sock.write_all(b"RFB 003.008\n").await;
            let _ = sock.flush().await;
        });

        let proxy = ProxyConfig::Socks5 {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            auth: Some(ProxyAuth {
                username: "usr".to_owned(),
                password: Zeroizing::new("pwd".to_owned()),
            }),
        };
        let (stream, _) =
            connect_via_proxy("192.0.2.10", 5900, &TcpConfig::default(), &proxy).await?;
        let mut buffered = BufferedStream::new(stream);
        let mut banner = [0u8; 12];
        buffered.read_exact(&mut banner).await?;
        assert_eq!(&banner, b"RFB 003.008\n");
        let _ = proxy_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn reverse_vnc_listener_accepts_inbound_server() -> Result<(), RfbError> {
        let listener = ReverseListener::bind(ReverseListenerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            tcp: TcpConfig::default(),
        })
        .await?;
        let addr = listener.local_addr();

        let srv_task = tokio::spawn(async move {
            if let Ok(mut sock) = TcpStream::connect(addr).await {
                let _ = sock.write_all(b"RFB 003.008\n").await;
                let _ = sock.flush().await;
            }
        });

        let cancel = CancellationToken::new();
        let inbound = listener.accept(&cancel).await?;
        let mut buffered = BufferedStream::new(inbound.stream);
        let mut banner = [0u8; 12];
        buffered.read_exact(&mut banner).await?;
        assert_eq!(&banner, b"RFB 003.008\n");
        let _ = srv_task.await;
        Ok(())
    }

    #[test]
    fn winhttp_proxy_list_and_bypass_parser_cover_ie_and_pac_formats() {
        // WinINET per-scheme syntax prefers https > socks > http
        let parsed =
            parse_winhttp_proxy_list("http=a.corp:8080;https=sec.corp:8443;socks=s.corp:1080");
        assert!(matches!(
            parsed,
            Some(ProxyConfig::HttpConnect { ref host, port: 8443, .. }) if host == "sec.corp"
        ));

        // PAC directive syntax
        let pac_socks = parse_winhttp_proxy_list("DIRECT; SOCKS5 10.0.0.2:1080");
        assert!(matches!(
            pac_socks,
            Some(ProxyConfig::Socks5 { ref host, port: 1080, .. }) if host == "10.0.0.2"
        ));

        let pac_proxy = parse_winhttp_proxy_list("PROXY proxy.local:3128");
        assert!(matches!(
            pac_proxy,
            Some(ProxyConfig::HttpConnect { ref host, port: 3128, .. }) if host == "proxy.local"
        ));

        // Bypass rules
        assert!(matches_winhttp_bypass("intranet", "*.corp.local;<local>"));
        assert!(matches_winhttp_bypass(
            "app.corp.local",
            "*.corp.local;<local>"
        ));
        assert!(!matches_winhttp_bypass(
            "vnc.example.com",
            "*.corp.local;<local>"
        ));
    }
}
