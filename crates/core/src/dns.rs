//! Pure-Rust encrypted DNS-over-HTTPS (DoH) resolver with TTL caching, provider fallback,
//! and optional local UDP DNS forwarder. Defeats ISP UDP/53 DNS poisoning on Windows,
//! Linux, and Android without external C/OpenSSL dependencies.

use crate::config::DohProvider;
use crate::stats::Stats;
use crate::tls::{parse_client_hello, split_tls_records};
use dashmap::DashMap;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Notify};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

const MIN_CACHE_TTL_SECS: u64 = 60;
const MAX_CACHE_TTL_SECS: u64 = 3600;
const DOH_TIMEOUT: Duration = Duration::from_millis(3500);

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Encrypted DNS resolver with lock-free TTL cache and singleflight in-flight deduplication.
pub struct DnsResolver {
    provider: DohProvider,
    tls_connector: TlsConnector,
    cache: DashMap<String, CacheEntry>,
    inflight: DashMap<String, Arc<Notify>>,
    stats: Arc<Stats>,
}

impl DnsResolver {
    pub fn new(provider: DohProvider, stats: Arc<Stats>) -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        #[allow(deprecated)]
        let provider_crypto = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider_crypto)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Self {
            provider,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            cache: DashMap::new(),
            inflight: DashMap::new(),
            stats,
        }
    }

    /// Resolves `host` to one or more IP addresses, prioritizing IPv4 first for broad
    /// Turkish ISP compatibility, with TTL caching and singleflight deduplication so
    /// 20 simultaneous browser connections only trigger 1 DoH query.
    pub async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let key = clean.trim_end_matches('.').to_ascii_lowercase();
        if key == "localhost" {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }

        // Fast-path cache lookup
        if let Some(ips) = self.get_cached(&key) {
            return Ok(ips);
        }

        // Singleflight: if another task is already resolving `key`, wait for it to populate cache
        if let Some(existing_notify) = self.inflight.get(&key).map(|r| Arc::clone(r.value())) {
            let _ = timeout(DOH_TIMEOUT, existing_notify.notified()).await;
            if let Some(ips) = self.get_cached(&key) {
                return Ok(ips);
            }
        }

        let notify = Arc::new(Notify::new());
        self.inflight.insert(key.clone(), Arc::clone(&notify));
        let res = self.resolve_uncached(&key).await;
        self.inflight.remove(&key);
        notify.notify_waiters();
        res
    }

    fn get_cached(&self, key: &str) -> Option<Vec<IpAddr>> {
        if let Some(entry) = self.cache.get(key) {
            if Instant::now() < entry.expires_at && !entry.ips.is_empty() {
                self.stats.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(entry.ips.clone());
            }
        }
        None
    }

    async fn resolve_uncached(&self, key: &str) -> io::Result<Vec<IpAddr>> {
        // System DNS mode
        if self.provider == DohProvider::System {
            return self.resolve_system(key).await;
        }

        // Try primary DoH provider, then resilient secondary/alternate IPs (defeats Superonline 1.1.1.1 blocks)
        let mut candidates = vec![self.provider.clone()];
        for fallback in [
            DohProvider::Cloudflare,
            DohProvider::Custom {
                ip: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
                port: 443,
                host: "cloudflare-dns.com".into(),
                path: "/dns-query".into(),
            },
            DohProvider::Quad9,
            DohProvider::Custom {
                ip: IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)),
                port: 443,
                host: "dns.quad9.net".into(),
                path: "/dns-query".into(),
            },
            DohProvider::AdGuard,
            DohProvider::Custom {
                ip: IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15)),
                port: 443,
                host: "dns.adguard-dns.com".into(),
                path: "/dns-query".into(),
            },
            DohProvider::Google,
        ] {
            if !candidates.contains(&fallback) {
                candidates.push(fallback);
            }
        }

        let mut last_err = None;
        for provider in &candidates {
            if let Some((ip, port, sni, path)) = provider.endpoint() {
                match self.query_doh_records(key, ip, port, sni, path).await {
                    Ok((ips, ttl)) if !ips.is_empty() => {
                        let clamped_ttl = ttl.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
                        self.cache.insert(
                            key.to_string(),
                            CacheEntry {
                                ips: ips.clone(),
                                expires_at: Instant::now() + Duration::from_secs(clamped_ttl),
                            },
                        );
                        return Ok(ips);
                    }
                    Ok(_) => {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("DoH returned no A/AAAA records for {key}"),
                        ));
                    }
                    Err(e) => {
                        debug!(provider = ?provider, host = %key, error = %e, "DoH provider failed, trying next");
                        last_err = Some(e);
                    }
                }
            }
        }

        // Last-resort fallback to system DNS if all DoH endpoints are unreachable
        warn!(host = %key, "All DoH providers failed; falling back to system DNS");
        self.resolve_system(key)
            .await
            .or_else(|sys_err| Err(last_err.unwrap_or(sys_err)))
    }

    /// Sends a raw RFC 1035 DNS wire packet over DoH and returns the raw RFC 1035 response.
    /// Used both internally and by the optional local UDP DNS forwarder / Android & iOS TUN VPN.
    pub async fn exchange_raw_doh(&self, raw_query: &[u8]) -> io::Result<Vec<u8>> {
        let mut candidates = vec![self.provider.clone()];
        for fallback in [
            DohProvider::Cloudflare,
            DohProvider::Custom {
                ip: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
                port: 443,
                host: "cloudflare-dns.com".into(),
                path: "/dns-query".into(),
            },
            DohProvider::Quad9,
            DohProvider::AdGuard,
            DohProvider::Google,
        ] {
            if !candidates.contains(&fallback) {
                candidates.push(fallback);
            }
        }

        let mut last_err = None;
        for provider in &candidates {
            if let Some((ip, port, sni, path)) = provider.endpoint() {
                match self.post_doh_wire(ip, port, sni, path, raw_query).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => last_err = Some(e),
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "No DoH provider available")
        }))
    }

    async fn resolve_system(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
            .await?
            .map(|sa| sa.ip())
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("No DNS records for {host}"),
            ));
        }
        self.cache.insert(
            host.to_string(),
            CacheEntry {
                ips: addrs.clone(),
                expires_at: Instant::now() + Duration::from_secs(MIN_CACHE_TTL_SECS),
            },
        );
        Ok(addrs)
    }

    async fn query_doh_records(
        &self,
        domain: &str,
        ip: IpAddr,
        port: u16,
        sni: &str,
        path: &str,
    ) -> io::Result<(Vec<IpAddr>, u64)> {
        self.stats.doh_queries.fetch_add(1, Ordering::Relaxed);
        let query_a = build_dns_query(domain, 1)?; // Type A (IPv4)
        let resp_a = self.post_doh_wire(ip, port, sni, path, &query_a).await?;
        let (mut ips, mut min_ttl) = parse_dns_response(&resp_a)?;

        // Only query AAAA if A returned nothing (avoids unnecessary IPv6 blackholes on TR ISPs)
        if ips.is_empty() {
            let query_aaaa = build_dns_query(domain, 28)?; // Type AAAA (IPv6)
            if let Ok(resp_aaaa) = self.post_doh_wire(ip, port, sni, path, &query_aaaa).await {
                if let Ok((v6_ips, ttl6)) = parse_dns_response(&resp_aaaa) {
                    ips.extend(v6_ips);
                    min_ttl = min_ttl.min(ttl6);
                }
            }
        }

        Ok((ips, min_ttl))
    }

    async fn post_doh_wire(
        &self,
        ip: IpAddr,
        port: u16,
        sni: &str,
        path: &str,
        dns_wire: &[u8],
    ) -> io::Result<Vec<u8>> {
        // Fast path: direct TLS DoH first; if ISP DPI blocks the DoH SNI (e.g. Superonline
        // blocking cloudflare-dns.com), automatically retry with TLS-Record-Split DoH!
        match self
            .post_doh_wire_once(ip, port, sni, path, dns_wire, false)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(first_err) => {
                debug!(ip = %ip, sni = %sni, error = %first_err, "Direct DoH failed; retrying with TLS-split DoH");
                self.post_doh_wire_once(ip, port, sni, path, dns_wire, true)
                    .await
                    .map_err(|_| first_err)
            }
        }
    }

    async fn post_doh_wire_once(
        &self,
        ip: IpAddr,
        port: u16,
        sni: &str,
        path: &str,
        dns_wire: &[u8],
        split_doh_tls: bool,
    ) -> io::Result<Vec<u8>> {
        let fut = async {
            let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await?;
            let _ = tcp.set_nodelay(true);

            let server_name = ServerName::try_from(sni.to_string()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid DoH SNI: {sni}"))
            })?;

            let req_header = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: {sni}\r\n\
                 Accept: application/dns-message\r\n\
                 Content-Type: application/dns-message\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                dns_wire.len()
            );

            let mut raw = Vec::with_capacity(1024);
            if split_doh_tls {
                let wrapped = TlsSplitFirstWriteStream::new(tcp);
                let mut tls = self.tls_connector.connect(server_name, wrapped).await?;
                tls.write_all(req_header.as_bytes()).await?;
                tls.write_all(dns_wire).await?;
                tls.flush().await?;
                tls.read_to_end(&mut raw).await?;
            } else {
                let mut tls = self.tls_connector.connect(server_name, tcp).await?;
                tls.write_all(req_header.as_bytes()).await?;
                tls.write_all(dns_wire).await?;
                tls.flush().await?;
                tls.read_to_end(&mut raw).await?;
            }

            extract_http_body(&raw)
        };

        timeout(DOH_TIMEOUT, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoH query timed out"))?
    }
}

/// Wraps a `TcpStream` so that the very first TLS `ClientHello` write (from `tokio-rustls`
/// connecting to a DoH server) is split into 2 RFC-compliant TLSPlaintext records across the
/// SNI midpoint. Defeats ISP DPI that blocks `cloudflare-dns.com` / `dns.google` DoH handshakes.
struct TlsSplitFirstWriteStream {
    inner: TcpStream,
    did_first_write: bool,
    pending_chunks: VecDeque<Vec<u8>>,
}

impl TlsSplitFirstWriteStream {
    fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            did_first_write: false,
            pending_chunks: VecDeque::new(),
        }
    }

    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.pending_chunks.front_mut() {
            match Pin::new(&mut self.inner).poll_write(cx, front) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "DoH split write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    if n >= front.len() {
                        self.pending_chunks.pop_front();
                    } else {
                        front.drain(..n);
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TlsSplitFirstWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsSplitFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.pending_chunks.is_empty() {
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        if !self.did_first_write {
            self.did_first_write = true;
            if let Some(info) = parse_client_hello(buf) {
                let cut = if let Some((s, e)) = info.sni_range {
                    s + (e - s) / 2
                } else {
                    5 + (info.record_total_len.saturating_sub(5) / 2)
                };
                let recs = split_tls_records(buf, &[cut]);
                if recs.len() >= 2 {
                    for r in recs {
                        self.pending_chunks.push_back(r);
                    }
                    // Attempt immediate write of the first split record
                    let _ = self.flush_pending(cx);
                    return Poll::Ready(Ok(buf.len()));
                }
            }
        }

        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

/// Starts a lightweight local UDP DNS forwarder backed by our encrypted DoH resolver.
pub async fn run_udp_dns_forwarder(
    bind_addr: SocketAddr,
    resolver: Arc<DnsResolver>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    info!(addr = %bind_addr, "Local DoH-backed UDP DNS forwarder listening");

    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let (len, peer) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "UDP DNS recv error");
                        continue;
                    }
                };
                if len < 12 {
                    continue;
                }
                let query = buf[..len].to_vec();
                let sock = Arc::clone(&socket);
                let res = Arc::clone(&resolver);
                tokio::spawn(async move {
                    if let Ok(resp) = res.exchange_raw_doh(&query).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
    Ok(())
}

/// Extracts the HTTP response body (supporting both Content-Length and chunked transfer encoding).
fn extract_http_body(raw: &[u8]) -> io::Result<Vec<u8>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Malformed HTTP DoH response"))?;

    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let status_line = header_str.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("DoH HTTP error: {status_line}"),
        ));
    }

    let body = &raw[sep + 4..];
    let is_chunked = header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    if !is_chunked {
        return Ok(body.to_vec());
    }

    // Decode HTTP/1.1 chunked encoding
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&body[pos..pos + crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16).unwrap_or(0);
        pos += crlf + 2;
        if chunk_len == 0 || pos + chunk_len > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len + 2; // skip trailing \r\n
    }
    Ok(out)
}

/// Builds a standard RFC 1035 DNS query wire message for `domain` and `qtype` (1 = A, 28 = AAAA).
pub fn build_dns_query(domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    // Header (12 bytes): ID=0x0000 (recommended by RFC 8484), RD=1, QDCOUNT=1
    pkt.extend_from_slice(&[
        0x00, 0x00, // ID
        0x01, 0x00, // Flags: standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ]);

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid DNS label in domain: {domain}"),
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

/// Parses an RFC 1035 DNS wire response, returning all `A` and `AAAA` IP addresses and the
/// minimum TTL found across answer records.
pub fn parse_dns_response(pkt: &[u8]) -> io::Result<(Vec<IpAddr>, u64)> {
    if pkt.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response shorter than 12 bytes",
        ));
    }

    let rcode = pkt[3] & 0x0f;
    if rcode != 0 {
        return Ok((Vec::new(), MIN_CACHE_TTL_SECS));
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Truncated DNS question",
            ));
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl = MAX_CACHE_TTL_SECS;

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]) as u64;
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlen > pkt.len() {
            break;
        }

        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                ips.push(IpAddr::V4(ip));
                min_ttl = min_ttl.min(ttl.max(1));
            } else if rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = min_ttl.min(ttl.max(1));
            }
        }
        pos += rdlen;
    }

    Ok((ips, min_ttl))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> io::Result<usize> {
    let mut hops = 0usize;
    while pos < pkt.len() {
        hops += 1;
        if hops > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS name pointer loop",
            ));
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            // Compression pointer occupies 2 bytes in-place
            if pos + 2 > pkt.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Truncated DNS compression pointer",
                ));
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Unterminated DNS name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_a_record() {
        let q = build_dns_query("discord.com", 1).unwrap();
        assert_eq!(&q[12..25], b"\x07discord\x03com\x00");

        // Synthesize a valid DNS response with a compression pointer (0xC0 0x0C) and A=162.159.135.232
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[
            0xc0, 0x0c, // Name pointer to offset 12
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2c, // TTL = 300s
            0x00, 0x04, // RDLENGTH = 4
            162, 159, 135, 232,
        ]);

        let (ips, ttl) = parse_dns_response(&resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232))]);
        assert_eq!(ttl, 300);
    }
}
