import Foundation

struct AppConfig: Codable, Equatable {
    var profile: String = "auto"
    var mode: String = "smart-auto"
    var doh: String = "cloudflare"
    var blockQuic: Bool = true
    var forceDomains: [String] = AppConfig.defaultForceDomains
    var exemptDomains: [String] = AppConfig.defaultExemptDomains

    static let defaultForceDomains: [String] = [
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "roblox.com",
        "rbxcdn.com",
        "wattpad.com",
        "pastebin.com",
        "imgur.com",
    ]

    static let defaultExemptDomains: [String] = [
        "localhost",
        "local",
        "lan",
        "turkiye.gov.tr",
        "edevlet.gov.tr",
        "gov.tr",
    ]

    func toCoreConfigJson() -> String {
        let payload: [String: Any] = [
            "listen_addr": "127.0.0.1:1080",
            "profile": profile,
            "mode": mode,
            "doh_provider": doh,
            "block_quic": blockQuic,
            "probe_timeout_ms": 1800,
            "connect_timeout_ms": 5000,
            "force_bypass_domains": forceDomains,
            "exempt_domains": exemptDomains,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let str = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return str
    }
}

enum ConfigStore {
    private static let key = "byedpi_ios_config_v1"

    static func load() -> AppConfig {
        guard let data = UserDefaults.standard.data(forKey: key),
              let cfg = try? JSONDecoder().decode(AppConfig.self, from: data)
        else {
            return AppConfig()
        }
        return cfg
    }

    static func save(_ cfg: AppConfig) {
        if let data = try? JSONEncoder().encode(cfg) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }
}

struct StatsSnapshot: Codable {
    var active_connections: UInt64 = 0
    var total_connections: UInt64 = 0
    var direct_connections: UInt64 = 0
    var bypassed_connections: UInt64 = 0
    var auto_rescued_connections: UInt64 = 0
    var failed_connections: UInt64 = 0
    var doh_queries: UInt64 = 0
    var dns_cache_hits: UInt64 = 0
    var quic_blocked: UInt64 = 0
    var bytes_tx: UInt64 = 0
    var bytes_rx: UInt64 = 0
}

struct StrategyProbeResult: Codable, Identifiable {
    var id: String { strategy }
    let strategy: String
    let success: Bool
    let latency_ms: UInt64
    let detail: String
}

struct DomainDiagnostic: Codable, Identifiable {
    var id: String { domain }
    let domain: String
    let doh_ips: [String]
    let probes: [StrategyProbeResult]
}

struct DiagnosticReport: Codable {
    let doh_working: Bool
    let results: [DomainDiagnostic]
    let recommended_profile: String
}

func formatBytes(_ bytes: UInt64) -> String {
    let b = Double(bytes)
    if b >= 1_073_741_824 {
        return String(format: "%.2f GB", b / 1_073_741_824)
    } else if b >= 1_048_576 {
        return String(format: "%.1f MB", b / 1_048_576)
    } else if b >= 1024 {
        return String(format: "%.0f KB", b / 1024)
    }
    return "\(bytes) B"
}

func formatUptime(_ secs: Int) -> String {
    let h = secs / 3600
    let m = (secs % 3600) / 60
    let s = secs % 60
    return String(format: "%02d:%02d:%02d", h, m, s)
}

func profileLabel(_ id: String) -> String {
    switch id {
    case "auto": return "Otomatik"
    case "turk-telekom": return "Türk Telekom"
    case "superonline": return "Superonline"
    case "turknet": return "TurkNet"
    case "kablonet": return "Kablonet"
    case "vodafone": return "Vodafone"
    case "safe": return "Güvenli"
    default: return id
    }
}

func dohLabel(_ id: String) -> String {
    switch id {
    case "cloudflare": return "Cloudflare"
    case "quad9": return "Quad9"
    case "google": return "Google"
    case "ad-guard": return "AdGuard"
    default: return "Sistem"
    }
}
