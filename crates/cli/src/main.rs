use byedpi_core::config::{BypassMode, Config, DohProvider, IspProfile};
use byedpi_core::diagnostic::run_diagnostics;
use byedpi_core::storage::{load_saved_config, set_autostart};
use byedpi_core::sysproxy::{recover_stale_proxy, SystemProxyGuard};
use byedpi_core::start_engine;
use clap::{Parser, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    Auto,
    TurkTelekom,
    Superonline,
    Turknet,
    Kablonet,
    Vodafone,
    Safe,
}

impl From<CliProfile> for IspProfile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Auto => IspProfile::Auto,
            CliProfile::TurkTelekom => IspProfile::TurkTelekom,
            CliProfile::Superonline => IspProfile::Superonline,
            CliProfile::Turknet => IspProfile::TurkNet,
            CliProfile::Kablonet => IspProfile::Kablonet,
            CliProfile::Vodafone => IspProfile::Vodafone,
            CliProfile::Safe => IspProfile::Safe,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMode {
    SmartAuto,
    AlwaysDesync,
    ListOnly,
}

impl From<CliMode> for BypassMode {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::SmartAuto => BypassMode::SmartAuto,
            CliMode::AlwaysDesync => BypassMode::AlwaysDesync,
            CliMode::ListOnly => BypassMode::ListOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliDoh {
    Cloudflare,
    Quad9,
    Google,
    Adguard,
    System,
}

impl From<CliDoh> for DohProvider {
    fn from(value: CliDoh) -> Self {
        match value {
            CliDoh::Cloudflare => DohProvider::Cloudflare,
            CliDoh::Quad9 => DohProvider::Quad9,
            CliDoh::Google => DohProvider::Google,
            CliDoh::Adguard => DohProvider::AdGuard,
            CliDoh::System => DohProvider::System,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ToggleArg {
    On,
    Off,
}

#[derive(Debug, Parser)]
#[command(
    name = "byedpi",
    version,
    about = "Hızlı, RFC-uyumlu, CSS bozmayan çapraz platform (Windows/Linux/Android) Rust DPI Bypass"
)]
struct Args {
    /// TOML yapılandırma dosyası yolu (belirtilmezse kayıtlı ayarlar kullanılır)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Yerel SOCKS5 + HTTP(S) proxy dinleme adresi
    #[arg(short, long)]
    listen: Option<SocketAddr>,

    /// Opsiyonel yerel DoH destekli UDP DNS sunucusu (ör. 127.0.0.1:5353)
    #[arg(long)]
    dns_listen: Option<SocketAddr>,

    /// Türkiye ISS profili
    #[arg(short, long, value_enum)]
    profile: Option<CliProfile>,

    /// Çalışma modu (smart-auto: normal sitelere dokunmaz, engellileri otomatik kurtarır)
    #[arg(short, long, value_enum)]
    mode: Option<CliMode>,

    /// Dahili şifreli DNS (DoH) sağlayıcısı
    #[arg(long, value_enum)]
    doh: Option<CliDoh>,

    /// İşletim sistemi proxy ayarını otomatik yap ve çıkarken/X ile kapatınca geri yükle
    #[arg(long)]
    system_proxy: bool,

    /// QUIC (UDP/443) engellemesini kapat
    #[arg(long)]
    allow_quic: bool,

    /// Önceki çökmeden kalan bozuk sistem proxy ayarını acil geri yükle ve çık
    #[arg(long)]
    restore_proxy: bool,

    /// İşletim sistemi başlangıcında otomatik başlatmayı aç/kapat
    #[arg(long, value_enum)]
    autostart: Option<ToggleArg>,

    /// Canlı ISS DPI & DoH tanı testi çalıştır ve en uygun profili öner
    #[arg(long)]
    test: bool,

    /// --test çıktısını JSON formatında yazdır
    #[arg(long)]
    json: bool,

    /// --test modunda test edilecek ek domainler (virgülle ayrılmış)
    #[arg(long, value_delimiter = ',')]
    test_domains: Vec<String>,

    /// İstatistik özetini kaç saniyede bir yazdıracağı (0 = kapalı)
    #[arg(long, default_value_t = 0)]
    stats_interval: u64,

    /// Ayrıntılı debug loglarını aç
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let log_level = if args.verbose { "debug" } else { "error" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level)),
        )
        .with_target(false)
        .compact()
        .init();

    if args.restore_proxy {
        if recover_stale_proxy() {
            println!("Sistem proxy ayarları yedekten başarıyla geri yüklendi.");
        } else {
            println!("Geri yüklenecek bekleyen sistem proxy yedeği bulunamadı.");
        }
        return;
    }

    if let Some(toggle) = args.autostart {
        let enabled = matches!(toggle, ToggleArg::On);
        match std::env::current_exe() {
            Ok(exe) => match set_autostart(enabled, &exe, "--system-proxy") {
                Ok(()) => println!(
                    "Otomatik başlatma {} hale getirildi.",
                    if enabled { "AKTİF" } else { "KAPALI" }
                ),
                Err(e) => {
                    error!(error = %e, "Otomatik başlatma ayarlanamadı");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                error!(error = %e, "Çalıştırılabilir dosya yolu alınamadı");
                std::process::exit(1);
            }
        }
        return;
    }

    // Automatically recover if a previous session crashed uncleanly
    let _ = recover_stale_proxy();

    let mut config = if let Some(path) = &args.config {
        match std::fs::read_to_string(path) {
            Ok(text) => match toml::from_str::<Config>(&text) {
                Ok(cfg) => cfg,
                Err(e) => {
                    error!(path = %path.display(), error = %e, "Yapılandırma dosyası okunamadı");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                error!(path = %path.display(), error = %e, "Yapılandırma dosyası açılamadı");
                std::process::exit(1);
            }
        }
    } else {
        load_saved_config()
    };

    if let Some(addr) = args.listen {
        config.listen_addr = addr;
    }
    if let Some(dns_addr) = args.dns_listen {
        config.dns_listen_addr = Some(dns_addr);
    }
    if let Some(p) = args.profile {
        config.profile = p.into();
    }
    if let Some(m) = args.mode {
        config.mode = m.into();
    }
    if let Some(d) = args.doh {
        config.doh_provider = d.into();
    }
    if args.allow_quic {
        config.block_quic = false;
    }

    if args.test {
        run_cli_diagnostics(&config, &args.test_domains, args.json).await;
        return;
    }

    println!("============================================================");
    println!(
        "  ByeDPI Rust v{} — Hızlı & RFC-Güvenli DPI Bypass",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Proxy (SOCKS5 + HTTP) : {}", config.listen_addr);
    if let Some(dns) = config.dns_listen_addr {
        println!("  Yerel DoH DNS (UDP)   : {}", dns);
    }
    println!("  ISS Profili           : {}", config.profile);
    println!("  Çalışma Modu          : {:?}", config.mode);
    println!("  Şifreli DNS (DoH)     : {:?}", config.doh_provider);
    println!(
        "  QUIC->TCP Koruma      : {}",
        if config.block_quic { "Açık" } else { "Kapalı" }
    );
    println!("============================================================");

    let mut _sysproxy_guard: Option<SystemProxyGuard> = None;
    if args.system_proxy {
        match SystemProxyGuard::enable(config.listen_addr) {
            Ok(guard) => _sysproxy_guard = Some(guard),
            Err(e) => {
                warn!(error = %e, "Sistem proxy ayarlanamadı; proxy yine de çalışmaya devam ediyor")
            }
        }
    }

    let handle = start_engine(config);

    if args.stats_interval > 0 {
        let interval = Duration::from_secs(args.stats_interval);
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Kapatma sinyali (Ctrl+C) alındı...");
                    break;
                }
                _ = tokio::time::sleep(interval) => {
                    let s = handle.stats();
                    info!(
                        aktif = s.active_connections,
                        toplam = s.total_connections,
                        direkt = s.direct_connections,
                        bypass = s.bypassed_connections,
                        oto_kurtarma = s.auto_rescued_connections,
                        dns_cache = s.dns_cache_hits,
                        tx_kb = s.bytes_tx / 1024,
                        rx_kb = s.bytes_rx / 1024,
                        "Durum özeti"
                    );
                }
            }
        }
    } else if let Err(e) = tokio::signal::ctrl_c().await {
        warn!(error = %e, "Ctrl+C dinlenemedi");
    }

    if let Some(mut guard) = _sysproxy_guard {
        guard.restore();
    }

    let final_stats = handle.stats();
    let learned = handle.learned_domains();
    if let Err(e) = handle.stop().await {
        error!(error = %e, "Motor durdurulurken hata oluştu");
    }

    println!(
        "\nOturum özeti: toplam={} | direkt={} | bypass={} | oto-kurtarılan={} | DNS cache={}",
        final_stats.total_connections,
        final_stats.direct_connections,
        final_stats.bypassed_connections,
        final_stats.auto_rescued_connections,
        final_stats.dns_cache_hits
    );
    if !learned.is_empty() {
        println!("Otomatik tespit edilip bypass edilen domainler:");
        for (domain, strat, hits) in learned {
            println!("  - {domain} -> {strat} ({hits} bağlantı)");
        }
    }
}

async fn run_cli_diagnostics(config: &Config, extra_domains: &[String], as_json: bool) {
    let domains = if extra_domains.is_empty() {
        vec![
            "cloudflare.com".to_string(),
            "discord.com".to_string(),
            "roblox.com".to_string(),
        ]
    } else {
        extra_domains.to_vec()
    };

    if !as_json {
        println!("ISS DPI & DoH Tanı Testi başlatılıyor...\n");
    }
    let report = run_diagnostics(config, &domains).await;

    if as_json {
        if let Ok(text) = serde_json::to_string_pretty(&report) {
            println!("{text}");
        }
        return;
    }

    println!(
        "Şifreli DNS (DoH) Durumu: {}",
        if report.doh_working {
            "ÇALIŞIYOR (DNS zehirlenmesine karşı korumalı)"
        } else {
            "ULAŞILAMADI (Farklı --doh sağlayıcısı deneyin)"
        }
    );
    println!();

    for d in &report.results {
        println!("Domain: {} (DoH IP: {})", d.domain, d.doh_ips.join(", "));
        if d.probes.is_empty() {
            println!("  [HATA] IP çözümlenemedi");
            continue;
        }
        for p in &d.probes {
            let status = if p.success { "BAŞARILI" } else { "ENGEL/HATA" };
            println!(
                "  [{status:<10}] {:<24} {:>4}ms  {}",
                p.strategy.to_string(),
                p.latency_ms,
                p.detail
            );
        }
        println!();
    }

    println!("Önerilen Profil: --profile {}", report.recommended_profile);
    println!(
        "Örnek başlatma : byedpi --profile {} --system-proxy",
        report.recommended_profile
    );
}
