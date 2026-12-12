use byedpi_core::config::{BypassMode, Config, DohProvider, IspProfile};
use byedpi_core::start_engine;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let name = sni.as_bytes();
    let list_len = (3 + name.len()) as u16;
    let ext_len = (2 + list_len) as u16;
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
    exts.extend_from_slice(name);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hlen = body.len();
    hs.push(((hlen >> 16) & 0xff) as u8);
    hs.push(((hlen >> 8) & 0xff) as u8);
    hs.push((hlen & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Simulates a Turkish ISP DPI middlebox in front of a TLS server:
/// - If the very first TCP read contains the intact SNI `"blocked.example"`, immediately closes
///   the connection (simulating DPI RST/drop).
/// - If the SNI was split across RFC-compliant TLS records, reassembles the handshake and
///   responds with a valid TLS ServerHello + echoes subsequent application data!
async fn spawn_mock_dpi_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut first = [0u8; 4096];
                let Ok(n) = sock.read(&mut first).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                // Simulate DPI: block if full "blocked.example" appears intact in first read!
                if first[..n]
                    .windows(b"blocked.example".len())
                    .any(|w| w == b"blocked.example")
                {
                    drop(sock);
                    return;
                }

                // Read any remaining split TLS record(s) briefly
                let mut total = first[..n].to_vec();
                if total.len() < 120 {
                    let mut more = [0u8; 4096];
                    if let Ok(Ok(m)) =
                        tokio::time::timeout(Duration::from_millis(200), sock.read(&mut more)).await
                    {
                        total.extend_from_slice(&more[..m]);
                    }
                }

                // Send synthetic TLS ServerHello header + marker payload
                let server_hello = [0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0xAA, 0xBB];
                let _ = sock.write_all(&server_hello).await;
                let _ = sock.flush().await;

                // Echo subsequent bytes to verify bidirectional fast-path streaming
                let mut buf = [0u8; 4096];
                while let Ok(r) = sock.read(&mut buf).await {
                    if r == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..r]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    addr
}

#[tokio::test]
async fn smart_auto_rescues_dpi_blocked_sni_over_http_connect_and_caches() {
    let origin_addr = spawn_mock_dpi_server().await;

    // Pick a free local port for the proxy
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let mut cfg = Config::default();
    cfg.listen_addr = proxy_addr;
    cfg.profile = IspProfile::Auto;
    cfg.mode = BypassMode::SmartAuto;
    cfg.doh_provider = DohProvider::System;
    // Allow testing against loopback by clearing exempt_domains? Note: is_local_or_private_host
    // checks target_host/SNI! Because our ClientHello SNI is "blocked.example" (not loopback!),
    // effective_host is "blocked.example", which is NOT exempt!
    let handle = start_engine(cfg);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Connect via HTTP CONNECT to origin_addr, sending TLS ClientHello with SNI="blocked.example"
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    client.write_all(connect_req.as_bytes()).await.unwrap();

    let mut hdr = [0u8; 128];
    let n = client.read(&mut hdr).await.unwrap();
    assert!(
        std::str::from_utf8(&hdr[..n])
            .unwrap()
            .contains("200 Connection Established"),
        "expected HTTP 200 Connection Established"
    );

    // Send intact ClientHello -> Direct gets dropped by mock DPI -> SmartAuto transparently rescues!
    let ch = build_client_hello("blocked.example");
    client.write_all(&ch).await.unwrap();

    let mut resp = [0u8; 64];
    let rn = tokio::time::timeout(Duration::from_secs(3), client.read(&mut resp))
        .await
        .expect("proxy should rescue blocked SNI")
        .unwrap();
    assert!(rn >= 6);
    assert_eq!(&resp[..6], &[0x16, 0x03, 0x03, 0x00, 0x06, 0x02]);

    // Verify fast-path bidirectional streaming works seamlessly after handshake
    client.write_all(b"css-asset-body-ok").await.unwrap();
    let mut echo = [0u8; 64];
    let en = client.read(&mut echo).await.unwrap();
    assert_eq!(&echo[..en], b"css-asset-body-ok");
    drop(client);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let stats = handle.stats();
    assert_eq!(stats.auto_rescued_connections, 1);
    assert_eq!(stats.bypassed_connections, 1);

    let learned = handle.learned_domains();
    assert!(
        learned.iter().any(|(d, _, _)| d == "blocked.example"),
        "blocked.example should be cached after auto-rescue"
    );

    // 2. Test SOCKS5 CONNECT for a clean/unblocked SNI ("clean.example") -> stays Direct!
    let mut s5 = TcpStream::connect(proxy_addr).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut s5_auth = [0u8; 2];
    s5.read_exact(&mut s5_auth).await.unwrap();
    assert_eq!(s5_auth, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&origin_addr.port().to_be_bytes());
    s5.write_all(&req).await.unwrap();
    let mut s5_rep = [0u8; 10];
    s5.read_exact(&mut s5_rep).await.unwrap();
    assert_eq!(s5_rep[1], 0x00);

    let clean_ch = build_client_hello("clean.example");
    s5.write_all(&clean_ch).await.unwrap();
    let mut s5_resp = [0u8; 64];
    let s5_n = s5.read(&mut s5_resp).await.unwrap();
    assert!(s5_n >= 6);
    assert_eq!(&s5_resp[..6], &[0x16, 0x03, 0x03, 0x00, 0x06, 0x02]);
    drop(s5);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats2 = handle.stats();
    assert_eq!(stats2.direct_connections, 1);

    handle.stop().await.unwrap();
}

/// Simulates modern Chrome's ~2,000-byte Post-Quantum (ML-KEM-768) TLS ClientHello where the
/// key_share padding pushes the SNI past byte 1,400 AND arrives in two separate TCP chunks.
#[tokio::test]
async fn handles_large_fragmented_chrome_mlkem_client_hello() {
    let origin_addr = spawn_mock_dpi_server().await;

    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let mut cfg = Config::default();
    cfg.listen_addr = proxy_addr;
    cfg.profile = IspProfile::Auto;
    cfg.mode = BypassMode::SmartAuto;
    cfg.doh_provider = DohProvider::System;
    let handle = start_engine(cfg);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Build a ~1,900-byte ClientHello with a 1,500-byte dummy extension BEFORE SNI
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut exts = Vec::new();
    // Large ML-KEM-like key_share extension (1500 bytes) BEFORE SNI
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(&(1500u16).to_be_bytes());
    exts.extend_from_slice(&vec![0x77; 1500]);

    // SNI extension for "blocked.example" after byte 1500
    let name = b"blocked.example";
    let list_len = (3 + name.len()) as u16;
    let ext_len = (2 + list_len) as u16;
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
    exts.extend_from_slice(name);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hlen = body.len();
    hs.push(((hlen >> 16) & 0xff) as u8);
    hs.push(((hlen >> 8) & 0xff) as u8);
    hs.push((hlen & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut large_ch = Vec::new();
    large_ch.push(0x16);
    large_ch.extend_from_slice(&[0x03, 0x01]);
    large_ch.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    large_ch.extend_from_slice(&hs);
    assert!(large_ch.len() > 1550);

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    client.write_all(connect_req.as_bytes()).await.unwrap();
    let mut hdr = [0u8; 128];
    let _ = client.read(&mut hdr).await.unwrap();

    // Send the ~1,600-byte ClientHello in 2 fragmented chunks like Chrome over TCP MSS!
    client.write_all(&large_ch[..1200]).await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    client.write_all(&large_ch[1200..]).await.unwrap();
    client.flush().await.unwrap();

    let mut resp = [0u8; 64];
    let rn = tokio::time::timeout(Duration::from_secs(3), client.read(&mut resp))
        .await
        .expect("proxy should reassemble and rescue Chrome ML-KEM ClientHello")
        .unwrap();
    assert!(rn >= 6);
    assert_eq!(&resp[..6], &[0x16, 0x03, 0x03, 0x00, 0x06, 0x02]);

    handle.stop().await.unwrap();
}
