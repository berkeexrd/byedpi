use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Pre-tuned DPI bypass profiles tailored for Turkish ISPs and general usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IspProfile {
    /// Smart adaptive profile: probes clean direct connection first, automatically
    /// falls back through RFC-safe strategies only for blocked/throttled domains.
    #[default]
    Auto,
    /// Tuned for Türk Telekom (TTNet): TLS Record Split at SNI + Chunked SNI fallback.
    TurkTelekom,
    /// Tuned for Turkcell Superonline: Aggressive RFC-safe multi-record SNI split + pacing.
    Superonline,
    /// Tuned for TurkNet: Lightweight TLS Record Split at SNI.
    TurkNet,
    /// Tuned for Kablonet (Türksat): TLS Record Split + TCP Byte Split fallback.
    Kablonet,
    /// Tuned for Vodafone TR: TLS Record Split + Chunked SNI fallback.
    Vodafone,
    /// Maximum compatibility: only 2-part RFC-compliant TLS Record Split.
    Safe,
}

impl std::fmt::Display for IspProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Auto => "auto",
            Self::TurkTelekom => "turk-telekom",
            Self::Superonline => "superonline",
            Self::TurkNet => "turknet",
            Self::Kablonet => "kablonet",
            Self::Vodafone => "vodafone",
            Self::Safe => "safe",
        };
        f.write_str(s)
    }
}

/// How the engine decides whether to apply DPI desync to a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BypassMode {
    /// Automatically detects DPI blocks (RST/EOF/timeout/ISP redirect), applies bypass
    /// only to affected domains, and caches the winning strategy per domain.
    #[default]
    SmartAuto,
    /// Applies the primary RFC-safe desync strategy to all non-exempt HTTPS/HTTP traffic.
    AlwaysDesync,
    /// Only applies desync to domains explicitly listed in `force_bypass_domains`.
    ListOnly,
}

/// RFC-safe, TCP-stream-safe DPI desynchronization strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesyncStrategy {
    /// Untouched direct connection (fastest, 100% native).
    Direct,
    /// Splits TLS ClientHello into 2 RFC-compliant TLSPlaintext records right across the SNI midpoint.
    TlsRecordSplitSni,
    /// Splits TLS ClientHello into 3 RFC-compliant TLS records: tiny 2-byte lead record + SNI split.
    TlsHeadAndSniSplit,
    /// Injects a 1-byte TCP Out-Of-Band (`MSG_OOB`) urgent marker right inside the SNI hostname
    /// (defeats stateful DPI reassembly such as Turkcell Superonline; standard TLS servers ignore OOB).
    OobSni,
    /// Combines TLS record split at SNI with a 1-byte TCP `MSG_OOB` marker (for strict Superonline DPI).
    TlsRecordOobSni,
    /// 3-part TLS record split (2-byte lead + SNI split) with TCP `MSG_OOB` on the SNI boundary
    /// (defeats DPI boxes inspecting both Record #1 headers and TCP stream reassembly).
    TlsDualOobSni,
    /// Splits ClientHello into 2 RFC-valid TLS records at SNI using legacy record header `0x03 0x00`
    /// (ignored by TLS 1.2/1.3 transcript hash, evades strict `16 03 01` DPI signatures).
    TlsLegacyVerSplitSni,
    /// Injects a 1-byte TCP `MSG_OOB` urgent byte right after the first ClientHello byte (`-o 1`).
    OobPos1,
    /// Splits the SNI across multiple small (2-byte) RFC-compliant TLSPlaintext records with 1ms pacing.
    TlsChunkedSni,
    /// Splits the raw TCP stream at byte 1, SNI start+1, and SNI midpoint with TCP_NODELAY and 2ms pacing.
    TcpByteSplit,
    /// Combines 2-part TLS record split at SNI with a 1-byte TCP lead write and 3ms pacing.
    TlsRecordPlusTcpSplit,
    /// For plain HTTP: splits the TCP stream inside the `Host` header value without mutating any byte.
    HttpCleanSplit,
}

impl std::fmt::Display for DesyncStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Direct => "direct",
            Self::TlsRecordSplitSni => "tls-record-split-sni",
            Self::TlsHeadAndSniSplit => "tls-head-and-sni-split",
            Self::OobSni => "oob-sni",
            Self::TlsRecordOobSni => "tls-record-oob-sni",
            Self::TlsDualOobSni => "tls-dual-oob-sni",
            Self::TlsLegacyVerSplitSni => "tls-legacy-ver-split-sni",
            Self::OobPos1 => "oob-pos1",
            Self::TlsChunkedSni => "tls-chunked-sni",
            Self::TcpByteSplit => "tcp-byte-split",
            Self::TlsRecordPlusTcpSplit => "tls-record-plus-tcp-split",
            Self::HttpCleanSplit => "http-clean-split",
        };
        f.write_str(s)
    }
}

/// Encrypted DNS-over-HTTPS provider to defeat ISP DNS poisoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DohProvider {
    /// Cloudflare 1.1.1.1 (fast, reliable in Turkey)
    #[default]
    Cloudflare,
    /// Quad9 9.9.9.9 (security-focused, DoH)
    Quad9,
    /// Google Public DNS 8.8.8.8
    Google,
    /// AdGuard DNS 94.140.14.14
    AdGuard,
    /// Use OS system DNS (not recommended if ISP poisons DNS)
    System,
    /// Custom DoH endpoint by direct IP (no bootstrap DNS required)
    Custom {
        ip: IpAddr,
        port: u16,
        host: String,
        path: String,
    },
}

impl DohProvider {
    /// Returns `(connect_ip, port, tls_sni_host, http_path)` for DoH providers,
    /// or `None` if `System` DNS is selected.
    pub fn endpoint(&self) -> Option<(IpAddr, u16, &str, &str)> {
        match self {
            Self::Cloudflare => Some((
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
                "cloudflare-dns.com",
                "/dns-query",
            )),
            Self::Quad9 => Some((
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                443,
                "dns.quad9.net",
                "/dns-query",
            )),
            Self::Google => Some((
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                443,
                "dns.google",
                "/dns-query",
            )),
            Self::AdGuard => Some((
                IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)),
                443,
                "dns.adguard-dns.com",
                "/dns-query",
            )),
            Self::Custom {
                ip,
                port,
                host,
                path,
            } => Some((*ip, *port, host.as_str(), path.as_str())),
            Self::System => None,
        }
    }
}

/// Complete runtime configuration for `byedpi-core`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Local address to bind the unified SOCKS5 + HTTP(S) proxy.
    pub listen_addr: SocketAddr,
    /// Optional local UDP DNS forwarder address (e.g. `127.0.0.1:5353`) powered by built-in DoH.
    pub dns_listen_addr: Option<SocketAddr>,
    /// Selected ISP preset profile.
    pub profile: IspProfile,
    /// Bypass decision mode.
    pub mode: BypassMode,
    /// Encrypted DNS provider used internally for resolving proxy targets.
    pub doh_provider: DohProvider,
    /// Drop UDP/443 (QUIC) packets in SOCKS5 UDP relay so browsers fall back to TCP/TLS cleanly.
    pub block_quic: bool,
    /// Timeout in milliseconds when probing whether a domain is blocked by DPI in `SmartAuto` mode.
    pub probe_timeout_ms: u64,
    /// TCP connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// How long (seconds) a learned per-domain strategy stays in memory cache.
    pub domain_cache_ttl_secs: u64,
    /// Buffer size (bytes) for zero-overhead post-handshake bidirectional streaming.
    pub relay_buffer_size: usize,
    /// Domains that immediately use the profile's bypass strategy (skipping the direct probe).
    pub force_bypass_domains: Vec<String>,
    /// Domains that are NEVER modified (always direct, e.g. local, banking, e-devlet).
    pub exempt_domains: Vec<String>,
    /// Desktop GUI preference: automatically enable OS system proxy when protection starts.
    pub auto_system_proxy: bool,
    /// Desktop GUI preference: hide application from the bottom taskbar (tray-only mode).
    pub hide_from_taskbar: bool,
    /// Desktop GUI preference: minimize to tray when clicking close while active.
    pub minimize_to_tray: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            dns_listen_addr: None,
            profile: IspProfile::Auto,
            mode: BypassMode::SmartAuto,
            doh_provider: DohProvider::Cloudflare,
            block_quic: true,
            probe_timeout_ms: 1200,
            connect_timeout_ms: 5000,
            domain_cache_ttl_secs: 3600,
            relay_buffer_size: 128 * 1024,
            force_bypass_domains: default_tr_known_blocked(),
            exempt_domains: default_exempt_domains(),
            auto_system_proxy: true,
            hide_from_taskbar: false,
            minimize_to_tray: true,
        }
    }
}

impl Config {
    /// Returns the ordered list of TLS desync strategies to attempt for this profile.
    pub fn strategy_chain(&self) -> Vec<DesyncStrategy> {
        match self.profile {
            IspProfile::Auto => vec![
                DesyncStrategy::TlsRecordSplitSni,
                DesyncStrategy::TlsRecordOobSni,
                DesyncStrategy::OobSni,
                DesyncStrategy::TlsDualOobSni,
                DesyncStrategy::TlsLegacyVerSplitSni,
                DesyncStrategy::TlsHeadAndSniSplit,
                DesyncStrategy::OobPos1,
                DesyncStrategy::TlsChunkedSni,
            ],
            IspProfile::TurkTelekom => vec![
                DesyncStrategy::TlsRecordSplitSni,
                DesyncStrategy::TlsRecordOobSni,
                DesyncStrategy::TlsHeadAndSniSplit,
                DesyncStrategy::TlsLegacyVerSplitSni,
                DesyncStrategy::OobSni,
            ],
            IspProfile::Superonline => vec![
                DesyncStrategy::TlsRecordOobSni,
                DesyncStrategy::OobSni,
                DesyncStrategy::TlsDualOobSni,
                DesyncStrategy::OobPos1,
                DesyncStrategy::TlsLegacyVerSplitSni,
                DesyncStrategy::TlsHeadAndSniSplit,
                DesyncStrategy::TlsChunkedSni,
                DesyncStrategy::TlsRecordSplitSni,
            ],
            IspProfile::TurkNet => vec![
                DesyncStrategy::TlsRecordSplitSni,
                DesyncStrategy::TlsRecordOobSni,
                DesyncStrategy::TlsHeadAndSniSplit,
                DesyncStrategy::OobSni,
            ],
            IspProfile::Kablonet | IspProfile::Vodafone => vec![
                DesyncStrategy::TlsRecordSplitSni,
                DesyncStrategy::TlsRecordOobSni,
                DesyncStrategy::OobSni,
                DesyncStrategy::TlsDualOobSni,
                DesyncStrategy::TlsLegacyVerSplitSni,
                DesyncStrategy::TlsHeadAndSniSplit,
            ],
            IspProfile::Safe => vec![
                DesyncStrategy::TlsRecordSplitSni,
                DesyncStrategy::TlsHeadAndSniSplit,
            ],
        }
    }

    /// Checks whether a domain matches any rule in `exempt_domains`.
    pub fn is_exempt(&self, host: &str) -> bool {
        if is_local_or_private_host(host) {
            return true;
        }
        matches_domain_list(host, &self.exempt_domains)
    }

    /// Checks whether a domain matches any rule in `force_bypass_domains`.
    pub fn is_force_bypass(&self, host: &str) -> bool {
        matches_domain_list(host, &self.force_bypass_domains)
    }
}

/// Commonly DPI-affected domains in Turkey (skips the 1.8s probe delay on first visit;
/// other blocked sites are still discovered automatically by SmartAuto!).
pub fn default_tr_known_blocked() -> Vec<String> {
    vec![
        "discord.com".into(),
        "discord.gg".into(),
        "discordapp.com".into(),
        "discordapp.net".into(),
        "discord.media".into(),
        "roblox.com".into(),
        "rbxcdn.com".into(),
        "wattpad.com".into(),
        "pastebin.com".into(),
        "imgur.com".into(),
    ]
}

/// Domains that should always stay untouched (direct).
pub fn default_exempt_domains() -> Vec<String> {
    vec![
        "localhost".into(),
        "local".into(),
        "lan".into(),
        "turkiye.gov.tr".into(),
        "edevlet.gov.tr".into(),
        "gov.tr".into(),
    ]
}

/// Matches `host` against a list of domain rules (case-insensitive exact or subdomain suffix).
/// Rules like `"discord.com"`, `".discord.com"`, or `"*.discord.com"` match both
/// `discord.com` and `cdn.discord.com`, without matching `notdiscord.com`.
pub fn matches_domain_list(host: &str, rules: &[String]) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for raw_rule in rules {
        let rule = raw_rule
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if host == rule {
            return true;
        }
        if host.len() > rule.len()
            && host.ends_with(&rule)
            && host.as_bytes()[host.len() - rule.len() - 1] == b'.'
        {
            return true;
        }
    }
    false
}

/// Returns true if `host` is a loopback, link-local, or RFC1918/ULA private address.
pub fn is_local_or_private_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
            }
        };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_matching_works_strictly() {
        let rules = vec!["*.discord.com".to_string(), "roblox.com".to_string()];
        assert!(matches_domain_list("discord.com", &rules));
        assert!(matches_domain_list("cdn.discord.com", &rules));
        assert!(matches_domain_list("API.DISCORD.COM.", &rules));
        assert!(!matches_domain_list("fakediscord.com", &rules));
        assert!(matches_domain_list("www.roblox.com", &rules));
    }

    #[test]
    fn private_ips_are_exempt() {
        assert!(is_local_or_private_host("127.0.0.1"));
        assert!(is_local_or_private_host("192.168.1.1"));
        assert!(is_local_or_private_host("10.0.0.5"));
        assert!(is_local_or_private_host("::1"));
        assert!(is_local_or_private_host("localhost"));
        assert!(!is_local_or_private_host("1.1.1.1"));
        assert!(!is_local_or_private_host("discord.com"));
    }
}
