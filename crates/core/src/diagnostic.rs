//! Built-in ISP / DPI diagnostic tester (`byedpi --test`).
//!
//! Tests DoH DNS resolution vs system DNS and probes each RFC-safe desync strategy against
//! target domains so users can verify in seconds that DPI bypass works on their ISP and
//! discover the fastest profile.

use crate::config::{Config, DesyncStrategy, IspProfile};
use crate::desync::write_with_strategy;
use crate::dns::DnsResolver;
use crate::stats::Stats;
use crate::tls::is_tls_server_hello;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize)]
pub struct StrategyProbeResult {
    pub strategy: DesyncStrategy,
    pub success: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainDiagnostic {
    pub domain: String,
    pub doh_ips: Vec<String>,
    pub probes: Vec<StrategyProbeResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticReport {
    pub doh_working: bool,
    pub results: Vec<DomainDiagnostic>,
    pub recommended_profile: IspProfile,
}

/// Runs live non-intrusive TLS handshake probes against the given domains.
pub async fn run_diagnostics(config: &Config, domains: &[String]) -> DiagnosticReport {
    let stats = Arc::new(Stats::default());
    let resolver = DnsResolver::new(config.doh_provider.clone(), stats);

    let mut doh_working = false;
    let mut results = Vec::new();

    let strategies = [
        DesyncStrategy::Direct,
        DesyncStrategy::TlsRecordSplitSni,
        DesyncStrategy::TlsRecordOobSni,
        DesyncStrategy::OobSni,
        DesyncStrategy::TlsDualOobSni,
        DesyncStrategy::TlsLegacyVerSplitSni,
        DesyncStrategy::OobPos1,
        DesyncStrategy::TlsHeadAndSniSplit,
        DesyncStrategy::TlsChunkedSni,
    ];

    for domain in domains {
        let ips = match resolver.resolve(domain).await {
            Ok(ips) if !ips.is_empty() => {
                doh_working = true;
                ips
            }
            Ok(_) | Err(_) => Vec::new(),
        };

        let mut probes = Vec::new();
        if let Some(&target_ip) = ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()) {
            let client_hello = build_probe_client_hello(domain);
            for strategy in strategies {
                let res = probe_once(target_ip, 443, &client_hello, strategy).await;
                probes.push(res);
            }
        }

        results.push(DomainDiagnostic {
            domain: domain.clone(),
            doh_ips: ips.iter().map(|ip| ip.to_string()).collect(),
            probes,
        });
    }

    let recommended_profile = pick_recommended_profile(&results);

    DiagnosticReport {
        doh_working,
        results,
        recommended_profile,
    }
}

async fn probe_once(
    ip: std::net::IpAddr,
    port: u16,
    client_hello: &[u8],
    strategy: DesyncStrategy,
) -> StrategyProbeResult {
    let started = Instant::now();
    let addr = SocketAddr::new(ip, port);

    let mut stream = match timeout(Duration::from_millis(3000), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return StrategyProbeResult {
                strategy,
                success: false,
                latency_ms: started.elapsed().as_millis() as u64,
                detail: format!("TCP bağlanamadı: {e}"),
            };
        }
        Err(_) => {
            return StrategyProbeResult {
                strategy,
                success: false,
                latency_ms: started.elapsed().as_millis() as u64,
                detail: "TCP zaman aşımı".into(),
            };
        }
    };

    if let Err(e) = write_with_strategy(&mut stream, client_hello, strategy).await {
        return StrategyProbeResult {
            strategy,
            success: false,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: format!("Gönderim hatası: {e}"),
        };
    }

    let mut buf = [0u8; 512];
    match timeout(Duration::from_millis(2200), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 && is_tls_server_hello(&buf[..n]) => StrategyProbeResult {
            strategy,
            success: true,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: "TLS ServerHello alındı".into(),
        },
        Ok(Ok(n)) if n > 0 => StrategyProbeResult {
            strategy,
            success: false,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: format!("Beklenmeyen yanıt ({n} bayt, olası DPI müdahalesi)"),
        },
        Ok(Ok(_)) => StrategyProbeResult {
            strategy,
            success: false,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: "DPI tarafından kapatıldı (EOF)".into(),
        },
        Ok(Err(e)) => StrategyProbeResult {
            strategy,
            success: false,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: format!("DPI RST/kesinti: {e}"),
        },
        Err(_) => StrategyProbeResult {
            strategy,
            success: false,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: "Zaman aşımı (DPI drop)".into(),
        },
    }
}

fn pick_recommended_profile(results: &[DomainDiagnostic]) -> IspProfile {
    let mut split_sni_ok = 0usize;
    let mut oob_ok = 0usize;
    let mut direct_blocked = false;

    for r in results {
        let direct_ok = r
            .probes
            .iter()
            .any(|p| p.strategy == DesyncStrategy::Direct && p.success);
        if !direct_ok && !r.probes.is_empty() {
            direct_blocked = true;
        }
        if r.probes
            .iter()
            .any(|p| p.strategy == DesyncStrategy::TlsRecordSplitSni && p.success)
        {
            split_sni_ok += 1;
        }
        if r.probes.iter().any(|p| {
            matches!(
                p.strategy,
                DesyncStrategy::OobSni
                    | DesyncStrategy::TlsRecordOobSni
                    | DesyncStrategy::TlsDualOobSni
                    | DesyncStrategy::OobPos1
            ) && p.success
        }) {
            oob_ok += 1;
        }
    }

    if !direct_blocked {
        return IspProfile::Auto;
    }
    // If standard TLS record split is blocked (classic Superonline stateful DPI) but OOB works -> Superonline!
    if split_sni_ok == 0 && oob_ok > 0 {
        IspProfile::Superonline
    } else {
        IspProfile::Auto
    }
}

/// Builds a realistic TLS 1.2/1.3 ClientHello with SNI, supported_versions, ec_point_formats,
/// supported_groups, and signature_algorithms so real HTTPS servers return a valid ServerHello.
fn build_probe_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    // Legacy client version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[
        0x52, 0x75, 0x73, 0x74, 0x42, 0x79, 0x65, 0x44, 0x50, 0x49, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
        0x27, 0x28,
    ]);
    // Session ID len = 0
    body.push(0x00);
    // Cipher suites (modern TLS 1.3 + TLS 1.2 suites accepted by every CDN/server)
    let ciphers: &[u8] = &[
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    ];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    // Compression methods: 1 (null)
    body.extend_from_slice(&[0x01, 0x00]);

    let mut exts = Vec::new();
    // 1. SNI (0x0000)
    let name_bytes = sni.as_bytes();
    let list_len = (3 + name_bytes.len()) as u16;
    let ext_len = (2 + list_len) as u16;
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(name_bytes);

    // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 3. ec_point_formats (0x000b): uncompressed
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 4. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
    ]);

    // 5. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 6. key_share (0x0033): valid 32-byte X25519 ephemeral key (required by RFC 8446 for TLS 1.3)
    exts.extend_from_slice(&[
        0x00, 0x33, // extension_type = key_share
        0x00, 0x26, // extension_len = 38
        0x00, 0x24, // client_shares len = 36
        0x00, 0x1d, // group = x25519
        0x00, 0x20, // key_exchange len = 32
        0x35, 0x80, 0x72, 0xd6, 0x36, 0x58, 0x80, 0xd1,
        0xae, 0xea, 0x32, 0x9a, 0xdf, 0x91, 0x21, 0x38,
        0x38, 0x51, 0xed, 0x21, 0xa2, 0x8e, 0x3b, 0x75,
        0xe9, 0x65, 0xd0, 0xd2, 0xcd, 0x16, 0x62, 0x54,
    ]);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let hlen = body.len();
    handshake.push(((hlen >> 16) & 0xff) as u8);
    handshake.push(((hlen >> 8) & 0xff) as u8);
    handshake.push((hlen & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // TLS Plaintext Record header
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}
