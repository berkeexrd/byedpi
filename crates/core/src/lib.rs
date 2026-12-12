//! `byedpi-core`: Cross-platform, RFC-safe, zero-overhead DPI bypass engine in pure Rust.
//!
//! Designed to run identically on Windows, Linux, and Android without kernel drivers,
//! zero log files, and minimal memory footprint.

pub mod auto;
pub mod config;
pub mod desync;
pub mod diagnostic;
pub mod dns;
pub mod http_parser;
pub mod proxy;
pub mod stats;
pub mod storage;
pub mod sysproxy;
pub mod tls;
#[cfg(unix)]
pub mod tun_vpn;

use auto::AutoEngine;
use config::Config;
use dns::{run_udp_dns_forwarder, DnsResolver};
use proxy::ProxyServer;
use stats::{Stats, StatsSnapshot};
use std::io;
use std::sync::Arc;
use tokio::sync::watch;

/// Handle to a running `ByeDpiEngine` instance for lifecycle control and lightweight telemetry.
pub struct EngineHandle {
    shutdown_tx: watch::Sender<bool>,
    stats: Arc<Stats>,
    auto: Arc<AutoEngine>,
    join_handle: tokio::task::JoinHandle<io::Result<()>>,
}

impl EngineHandle {
    /// Returns a lock-free snapshot of live runtime statistics.
    pub fn stats(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// Returns domains automatically detected as DPI-blocked in the current session (in-memory only).
    pub fn learned_domains(&self) -> Vec<(String, config::DesyncStrategy, u64)> {
        self.auto.learned_bypassed_domains()
    }

    /// Clears the in-memory learned domain strategy cache.
    pub fn clear_learned_cache(&self) {
        self.auto.clear();
    }

    /// Requests graceful shutdown of the proxy (and optional DNS forwarder).
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits full task termination.
    pub async fn stop(self) -> io::Result<()> {
        let _ = self.shutdown_tx.send(true);
        self.join_handle.await.unwrap_or(Ok(()))
    }

    /// Awaits until the engine exits on its own or due to an error.
    pub async fn wait(self) -> io::Result<()> {
        self.join_handle.await.unwrap_or(Ok(()))
    }
}

/// Starts the unified SOCKS5/HTTP(S) DPI bypass proxy (and optional local DoH UDP DNS forwarder)
/// on the current Tokio runtime. Purely in-memory: leaves zero log or cache files on disk.
pub fn start_engine(config: Config) -> EngineHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stats = Arc::new(Stats::default());
    let dns = Arc::new(DnsResolver::new(config.doh_provider.clone(), Arc::clone(&stats)));
    let auto = Arc::new(AutoEngine::new(config.clone()));

    let proxy = Arc::new(ProxyServer::new(
        config.clone(),
        Arc::clone(&dns),
        Arc::clone(&auto),
        Arc::clone(&stats),
    ));

    let dns_bind = config.dns_listen_addr;
    let dns_shutdown = shutdown_rx.clone();
    if let Some(addr) = dns_bind {
        let dns_clone = Arc::clone(&dns);
        tokio::spawn(async move {
            let _ = run_udp_dns_forwarder(addr, dns_clone, dns_shutdown).await;
        });
    }

    let join_handle = tokio::spawn(async move { proxy.run(shutdown_rx).await });

    EngineHandle {
        shutdown_tx,
        stats,
        auto,
        join_handle,
    }
}

/// Starts the full pure-Rust TUN VPN engine on a Unix/Android `VpnService` TUN file descriptor.
/// Routes ALL device TCP traffic through SmartAuto RFC-safe DPI bypass, intercepts UDP/53 DNS
/// via encrypted DoH, drops QUIC (UDP/443), and NAT-relays all other UDP flows.
#[cfg(unix)]
pub fn start_tun_vpn(tun_fd: std::os::fd::RawFd, config: Config) -> EngineHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stats = Arc::new(Stats::default());
    let dns = Arc::new(DnsResolver::new(config.doh_provider.clone(), Arc::clone(&stats)));
    let auto = Arc::new(AutoEngine::new(config.clone()));

    let proxy = Arc::new(ProxyServer::new(
        config.clone(),
        Arc::clone(&dns),
        Arc::clone(&auto),
        Arc::clone(&stats),
    ));

    let stats_for_tun = Arc::clone(&stats);
    let join_handle = tokio::spawn(async move {
        tun_vpn::run_tun_vpn(tun_fd, config, dns, proxy, stats_for_tun, shutdown_rx).await
    });

    EngineHandle {
        shutdown_tx,
        stats,
        auto,
        join_handle,
    }
}

/// Starts the low-memory packet-channel TUN VPN engine for iOS `NEPacketTunnelProvider`.
/// Returns `(EngineHandle, packet_sender)` where Swift feeds IP packets from `packetFlow.readPackets`
/// into `packet_sender` and receives outgoing IP packets via `on_outgoing`.
#[cfg(unix)]
pub fn start_packet_channel_vpn(
    mut config: Config,
    on_outgoing: Arc<dyn Fn(&[u8]) + Send + Sync>,
) -> (EngineHandle, tokio::sync::mpsc::Sender<Vec<u8>>) {
    // Keep per-connection stream buffers compact to stay far below iOS's 50 MB extension limit.
    config.relay_buffer_size = config.relay_buffer_size.min(16 * 1024);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let stats = Arc::new(Stats::default());
    let dns = Arc::new(DnsResolver::new(config.doh_provider.clone(), Arc::clone(&stats)));
    let auto = Arc::new(AutoEngine::new(config.clone()));

    let proxy = Arc::new(ProxyServer::new(
        config.clone(),
        Arc::clone(&dns),
        Arc::clone(&auto),
        Arc::clone(&stats),
    ));

    let stats_for_tun = Arc::clone(&stats);
    let join_handle = tokio::spawn(async move {
        tun_vpn::run_packet_channel_vpn(
            in_rx,
            on_outgoing,
            config,
            dns,
            proxy,
            stats_for_tun,
            shutdown_rx,
            true,
        )
        .await
    });

    (
        EngineHandle {
            shutdown_tx,
            stats,
            auto,
            join_handle,
        },
        in_tx,
    )
}
