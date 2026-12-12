//! Unified SOCKS5 (TCP + UDP ASSOCIATE) and HTTP/HTTPS CONNECT proxy with
//! transparent DPI auto-rescue and zero-overhead post-handshake bidirectional streaming.

use crate::auto::AutoEngine;
use crate::config::{Config, DesyncStrategy};
use crate::desync::{tune_tcp_socket, write_with_strategy};
use crate::dns::DnsResolver;
use crate::http_parser::{is_isp_block_response, is_plain_http_request, parse_http_host};
use crate::stats::Stats;
use crate::tls::{
    expected_tls_record_len, is_tls_client_hello, is_tls_server_hello, parse_client_hello,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{copy_bidirectional_with_sizes, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, info, warn};

const MAX_FIRST_PACKET: usize = 16 * 1024;
const HTTP_HEADER_LIMIT: usize = 16 * 1024;

struct ConnectionGuard(Arc<Stats>);

impl ConnectionGuard {
    fn new(stats: Arc<Stats>) -> Self {
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct ProxyServer {
    config: Config,
    dns: Arc<DnsResolver>,
    auto: Arc<AutoEngine>,
    stats: Arc<Stats>,
}

impl ProxyServer {
    pub fn new(
        config: Config,
        dns: Arc<DnsResolver>,
        auto: Arc<AutoEngine>,
        stats: Arc<Stats>,
    ) -> Self {
        Self {
            config,
            dns,
            auto,
            stats,
        }
    }

    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
        let listener = TcpListener::bind(self.config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        info!(
            addr = %local_addr,
            profile = %self.config.profile,
            mode = ?self.config.mode,
            "ByeDPI unified SOCKS5 + HTTP(S) proxy listening"
        );

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("Proxy server shutting down cleanly");
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            warn!(error = %e, "Accept failed");
                            continue;
                        }
                    };
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _guard = ConnectionGuard::new(Arc::clone(&server.stats));
                        if let Err(e) = server.handle_client(stream).await {
                            server.stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                            debug!(peer = %peer, error = %e, "Client session ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_client(&self, mut client: TcpStream) -> io::Result<()> {
        tune_tcp_socket(&client);

        let mut first_byte = [0u8; 1];
        let n = timeout(Duration::from_secs(10), client.read(&mut first_byte))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Client handshake timeout"))??;
        if n == 0 {
            return Ok(());
        }

        if first_byte[0] == 0x05 {
            self.handle_socks5(client).await
        } else {
            self.handle_http_proxy(client, first_byte[0]).await
        }
    }

    // -------------------------------------------------------------------------
    // SOCKS5 (RFC 1928: CONNECT + UDP ASSOCIATE)
    // -------------------------------------------------------------------------
    async fn handle_socks5(&self, mut client: TcpStream) -> io::Result<()> {
        // Greeting: VER(already read=0x05) | NMETHODS | METHODS...
        let nmethods = client.read_u8().await? as usize;
        let mut methods = vec![0u8; nmethods];
        client.read_exact(&mut methods).await?;

        if !methods.contains(&0x00) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 client requires unsupported auth method",
            ));
        }
        // Accept NO AUTH (0x00)
        client.write_all(&[0x05, 0x00]).await?;

        // Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
        let mut header = [0u8; 4];
        client.read_exact(&mut header).await?;
        if header[0] != 0x05 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid SOCKS5 request version",
            ));
        }

        let cmd = header[1];
        let atyp = header[3];
        let (target_host, target_port) = read_socks5_addr(&mut client, atyp).await?;

        match cmd {
            0x01 => {
                // CONNECT
                let ips = match self.dns.resolve(&target_host).await {
                    Ok(ips) => ips,
                    Err(e) => {
                        // Reply: Host unreachable (0x04)
                        let _ = client
                            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return Err(e);
                    }
                };

                // Reply SUCCEEDED so client immediately sends ClientHello/HTTP request
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                client.flush().await?;

                self.tunnel_with_smart_desync(client, target_host, target_port, ips, None)
                    .await
            }
            0x03 => {
                // UDP ASSOCIATE
                self.handle_socks5_udp_associate(client).await
            }
            _ => {
                // Command not supported (0x07)
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("Unsupported SOCKS5 command: {cmd}"),
                ))
            }
        }
    }

    async fn handle_socks5_udp_associate(&self, mut tcp_ctrl: TcpStream) -> io::Result<()> {
        let bind_ip = self.config.listen_addr.ip();
        let client_udp = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
        let bound = client_udp.local_addr()?;

        let mut reply = Vec::with_capacity(22);
        reply.extend_from_slice(&[0x05, 0x00, 0x00]);
        match bound.ip() {
            IpAddr::V4(v4) => {
                reply.push(0x01);
                reply.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                reply.push(0x04);
                reply.extend_from_slice(&v6.octets());
            }
        }
        reply.extend_from_slice(&bound.port().to_be_bytes());
        tcp_ctrl.write_all(&reply).await?;
        tcp_ctrl.flush().await?;

        let remote_udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        let mut client_peer: Option<SocketAddr> = None;
        let mut c2r_buf = vec![0u8; 65535];
        let mut r2c_buf = vec![0u8; 65535];
        let mut ctrl_buf = [0u8; 16];

        loop {
            tokio::select! {
                // When TCP control channel closes, UDP association terminates (RFC 1928)
                res = tcp_ctrl.read(&mut ctrl_buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                res = client_udp.recv_from(&mut c2r_buf) => {
                    let (len, src) = match res {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    client_peer = Some(src);
                    if let Some((dst_host, dst_port, payload)) = parse_socks5_udp_packet(&c2r_buf[..len]) {
                        // Drop QUIC (UDP/443) if configured so browsers fall back to TCP/TLS cleanly
                        if self.config.block_quic && dst_port == 443 && !self.config.is_exempt(&dst_host) {
                            self.stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if let Ok(ips) = self.dns.resolve(&dst_host).await {
                            if let Some(&ip) = ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()) {
                                let _ = remote_udp.send_to(payload, SocketAddr::new(ip, dst_port)).await;
                            }
                        }
                    }
                }
                res = remote_udp.recv_from(&mut r2c_buf) => {
                    let (len, from) = match res {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    if let Some(peer) = client_peer {
                        let pkt = build_socks5_udp_packet(from, &r2c_buf[..len]);
                        let _ = client_udp.send_to(&pkt, peer).await;
                    }
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // HTTP / HTTPS CONNECT Proxy
    // -------------------------------------------------------------------------
    async fn handle_http_proxy(&self, mut client: TcpStream, first_byte: u8) -> io::Result<()> {
        let mut req_buf = Vec::with_capacity(2048);
        req_buf.push(first_byte);

        let mut tmp = [0u8; 2048];
        let header_end = loop {
            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if req_buf.len() >= HTTP_HEADER_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP proxy header too large",
                ));
            }
            let n = timeout(Duration::from_secs(10), client.read(&mut tmp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP header read timeout"))??;
            if n == 0 {
                return Ok(());
            }
            req_buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes = &req_buf[..header_end];
        let header_str = String::from_utf8_lossy(header_bytes);
        let first_line = header_str
            .lines()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Empty HTTP request"))?;

        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("HTTP/1.1");

        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_host_port(target, 443)?;
            let ips = match self.dns.resolve(&host).await {
                Ok(ips) => ips,
                Err(e) => {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Err(e);
                }
            };

            let established = format!("{version} 200 Connection Established\r\n\r\n");
            client.write_all(established.as_bytes()).await?;
            client.flush().await?;

            // Preserve any pipelined bytes sent right after CONNECT headers
            let leftover = if req_buf.len() > header_end {
                Some(req_buf[header_end..].to_vec())
            } else {
                None
            };

            self.tunnel_with_smart_desync(client, host, port, ips, leftover)
                .await
        } else {
            // Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
            let (host, port, origin_req) = rewrite_plain_http_proxy_request(&req_buf, header_end)?;
            let ips = match self.dns.resolve(&host).await {
                Ok(ips) => ips,
                Err(e) => {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Err(e);
                }
            };

            self.tunnel_with_smart_desync(client, host, port, ips, Some(origin_req))
                .await
        }
    }

    // -------------------------------------------------------------------------
    // Core SmartAuto Desync + Zero-Overhead Relay (generic over TCP or TUN stream)
    // -------------------------------------------------------------------------
    pub async fn tunnel_with_smart_desync<S>(
        &self,
        mut client: S,
        target_host: String,
        target_port: u16,
        ips: Vec<IpAddr>,
        prefetched: Option<Vec<u8>>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // 1. Capture the COMPLETE initial client payload (including Chrome's ~1.8KB+
        // Post-Quantum ML-KEM-768 TLS ClientHello which often spans multiple TCP reads!).
        let first_packet = match prefetched {
            Some(buf) => complete_initial_payload(&mut client, buf).await?,
            None => match read_initial_client_payload(&mut client, target_port).await? {
                Some(buf) => buf,
                None => return Ok(()), // Client closed cleanly before sending data
            },
        };

        // 2. Inspect initial packet (strict read-only; never mutates valid traffic)
        let is_tls = is_tls_client_hello(&first_packet);
        let is_http = !is_tls && is_plain_http_request(&first_packet);

        let effective_host = if is_tls {
            parse_client_hello(&first_packet)
                .and_then(|info| info.sni)
                .unwrap_or_else(|| target_host.clone())
        } else if is_http {
            parse_http_host(&first_packet)
                .map(|info| info.host)
                .unwrap_or_else(|| target_host.clone())
        } else {
            target_host.clone()
        };

        let plan = self.auto.plan_for(&effective_host, is_tls, is_http);

        // 3. Fast path: strictly Direct only (e.g. exempt/local/non-TLS/ListOnly non-match)
        if plan.strategies.len() == 1 && plan.strategies[0] == DesyncStrategy::Direct {
            let mut remote = self.connect_any(&ips, target_port).await?;
            if !first_packet.is_empty() {
                write_with_strategy(&mut remote, &first_packet, DesyncStrategy::Direct).await?;
            }
            self.stats.direct_connections.fetch_add(1, Ordering::Relaxed);
            return self.relay_fast_path(client, remote).await;
        }

        // 4. SmartAuto / Strategy-Chain transparent execution & DPI auto-rescue
        let probe_dur = Duration::from_millis(self.config.probe_timeout_ms);
        let mut last_err: Option<io::Error> = None;

        for (attempt_idx, &strategy) in plan.strategies.iter().enumerate() {
            let mut remote = match self.connect_any(&ips, target_port).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            if let Err(e) = write_with_strategy(&mut remote, &first_packet, strategy).await {
                debug!(host = %effective_host, strategy = %strategy, error = %e, "Write failed");
                last_err = Some(e);
                continue;
            }

            // Wait for the server's first response bytes to verify DPI did not RST/drop/block it
            let mut resp_buf = [0u8; 4096];
            match timeout(probe_dur, remote.read(&mut resp_buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    let sample = &resp_buf[..n];

                    // Detect injected ISP block page redirects / 5651 HTML notices
                    if is_isp_block_response(sample) {
                        debug!(
                            host = %effective_host,
                            strategy = %strategy,
                            "ISP block page detected, trying next bypass strategy"
                        );
                        last_err = Some(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "ISP block page detected",
                        ));
                        continue;
                    }

                    // On TLS connections, reject forged TLS Alerts (0x15) or non-TLS DPI responses
                    if is_tls && !is_tls_server_hello(sample) {
                        debug!(
                            host = %effective_host,
                            strategy = %strategy,
                            first_byte = sample[0],
                            len = n,
                            "Non-ServerHello response on TLS port (possible DPI alert/injection), trying next strategy"
                        );
                        last_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("Non-ServerHello TLS response (0x{:02x}, {n} bytes)", sample[0]),
                        ));
                        continue;
                    }

                    // Success! Record the winning strategy in our domain cache
                    self.auto.record_success(&effective_host, strategy);

                    if strategy == DesyncStrategy::Direct {
                        self.stats.direct_connections.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.stats.bypassed_connections.fetch_add(1, Ordering::Relaxed);
                        if attempt_idx > 0 {
                            self.stats
                                .auto_rescued_connections
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Forward server's initial response bytes to client
                    client.write_all(sample).await?;
                    client.flush().await?;
                    self.stats.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);

                    // Hand off to zero-overhead bidirectional streaming!
                    return self.relay_fast_path(client, remote).await;
                }
                Ok(Ok(_)) => {
                    // Clean EOF right after ClientHello = classic DPI FIN/RST drop
                    debug!(host = %effective_host, strategy = %strategy, "Immediate EOF after first packet (DPI drop)");
                    last_err = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Immediate EOF after ClientHello",
                    ));
                }
                Ok(Err(e)) => {
                    // ECONNRESET / ConnectionAborted = classic Turkish ISP DPI RST injection
                    debug!(host = %effective_host, strategy = %strategy, error = %e, "Connection reset by DPI");
                    last_err = Some(e);
                }
                Err(_) => {
                    // Timeout = DPI silently blackholed the ClientHello
                    debug!(host = %effective_host, strategy = %strategy, "Handshake probe timed out (DPI blackhole)");
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Handshake probe timed out",
                    ));
                }
            }

            // If cached strategy failed, invalidate it so future connections re-learn cleanly
            if attempt_idx == 0 && plan.from_cache {
                self.auto.invalidate(&effective_host);
            }
        }

        let err = last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "All bypass strategies failed")
        });
        debug!(
            host = %effective_host,
            port = target_port,
            error = %err,
            "Connection failed across all strategies"
        );
        Err(err)
    }

    async fn connect_any(&self, ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
        let connect_dur = Duration::from_millis(self.config.connect_timeout_ms);
        let mut last_err = None;
        for &ip in ips.iter().take(3) {
            let addr = SocketAddr::new(ip, port);
            match timeout(connect_dur, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    tune_tcp_socket(&stream);
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("TCP connect timed out to {addr}"),
                    ))
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "No reachable target IPs")
        }))
    }

    /// Zero-overhead post-handshake bidirectional streaming with 64KB buffers.
    async fn relay_fast_path<S>(&self, mut client: S, mut remote: TcpStream) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let buf_sz = self.config.relay_buffer_size.max(16 * 1024);
        let (tx, rx) = copy_bidirectional_with_sizes(&mut client, &mut remote, buf_sz, buf_sz).await?;
        self.stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        self.stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// SOCKS5 & HTTP Protocol Helpers
// -----------------------------------------------------------------------------

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        0x03 => {
            let len = stream.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 SOCKS5 domain")
            })?
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported SOCKS5 address type: {atyp}"),
            ));
        }
    };
    let port = stream.read_u16().await?;
    Ok((host, port))
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(String, u16, &[u8])> {
    if pkt.len() < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None; // Fragmented UDP (FRAG != 0) is dropped cleanly
    }
    let atyp = pkt[3];
    let (host, port_pos) = match atyp {
        0x01 if pkt.len() >= 10 => (
            Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]).to_string(),
            8usize,
        ),
        0x03 if pkt.len() >= 7 => {
            let len = pkt[4] as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&pkt[5..5 + len]).ok()?.to_string();
            (domain, 5 + len)
        }
        0x04 if pkt.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            (Ipv6Addr::from(octets).to_string(), 20usize)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([pkt[port_pos], pkt[port_pos + 1]]);
    Some((host, port, &pkt[port_pos + 2..]))
}

fn build_socks5_udp_packet(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(22 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
    match from.ip() {
        IpAddr::V4(v4) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&v6.octets());
        }
    }
    pkt.extend_from_slice(&from.port().to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn parse_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Invalid IPv6 port")
                })?
            } else {
                default_port
            };
            return Ok((ip.to_string(), port));
        }
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    if authority.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Empty target host",
        ));
    }
    Ok((authority.to_string(), default_port))
}

/// Converts a plain HTTP proxy request (`GET http://example.com/foo HTTP/1.1`) into an
/// origin-server request (`GET /foo HTTP/1.1`) while preserving all headers cleanly.
fn rewrite_plain_http_proxy_request(
    full_buf: &[u8],
    header_end: usize,
) -> io::Result<(String, u16, Vec<u8>)> {
    let header_str = String::from_utf8_lossy(&full_buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP request line"))?;

    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let uri = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let (host, port, origin_path) = if let Some(without_scheme) = uri.strip_prefix("http://") {
        let (authority, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/"),
        };
        let (h, p) = parse_host_port(authority, 80)?;
        (h, p, path.to_string())
    } else {
        // Fall back to Host header
        let host_hdr = parse_http_host(full_buf)
            .map(|i| i.host)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing Host header"))?;
        let (h, p) = parse_host_port(&host_hdr, 80)?;
        (h, p, uri.to_string())
    };

    let mut rebuilt = Vec::with_capacity(full_buf.len());
    rebuilt.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    for line in lines {
        if line.is_empty() {
            break;
        }
        // Strip Proxy-Connection header; convert to normal Connection if needed
        if line.len() >= 17 && line[..17].eq_ignore_ascii_case("proxy-connection:") {
            continue;
        }
        rebuilt.extend_from_slice(line.as_bytes());
        rebuilt.extend_from_slice(b"\r\n");
    }
    rebuilt.extend_from_slice(b"\r\n");
    if full_buf.len() > header_end {
        rebuilt.extend_from_slice(&full_buf[header_end..]);
    }

    Ok((host, port, rebuilt))
}

/// Reads the initial client payload, returning `Ok(None)` on clean EOF, `Ok(Some(vec![]))`
/// on timeout (server-speaks-first protocols), or the complete first TLS record / HTTP header.
async fn read_initial_client_payload<S>(
    client: &mut S,
    target_port: u16,
) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut first = vec![0u8; 4096];
    let initial_wait = if matches!(target_port, 443 | 80 | 8443 | 8080) {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(250)
    };

    let n = match timeout(initial_wait, client.read(&mut first)).await {
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(Some(Vec::new())),
    };
    first.truncate(n);
    complete_initial_payload(client, first).await.map(Some)
}

/// Ensures a TLS Handshake record (e.g. Chrome's ~1.8KB–2.2KB ML-KEM-768 ClientHello) is
/// completely read from `client` before SNI parsing, record splitting, or transparent retry.
async fn complete_initial_payload<S>(client: &mut S, mut buf: Vec<u8>) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    // If we got fewer than 5 bytes of a TLS handshake record, read until we have the 5-byte header
    if !buf.is_empty() && buf[0] == 0x16 && buf.len() < 5 {
        let mut tmp = [0u8; 5];
        let deadline = Duration::from_millis(500);
        while buf.len() < 5 {
            match timeout(deadline, client.read(&mut tmp[..5 - buf.len()])).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(e),
            }
        }
    }

    if let Some(expected_total) = expected_tls_record_len(&buf) {
        let target_len = expected_total.min(MAX_FIRST_PACKET);
        if buf.len() < target_len {
            buf.reserve(target_len - buf.len());
            let mut tmp = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
            while buf.len() < target_len {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let want = (target_len - buf.len()).min(tmp.len());
                match timeout(rem, client.read(&mut tmp[..want])).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                    Ok(Err(e)) => return Err(e),
                }
            }
        }
    }

    Ok(buf)
}
