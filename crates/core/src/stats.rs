//! Lock-free runtime statistics for monitoring proxy health, bypass rate, and DNS cache.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Stats {
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub direct_connections: AtomicU64,
    pub bypassed_connections: AtomicU64,
    pub auto_rescued_connections: AtomicU64,
    pub failed_connections: AtomicU64,
    pub doh_queries: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub quic_blocked: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub active_connections: u64,
    pub total_connections: u64,
    pub direct_connections: u64,
    pub bypassed_connections: u64,
    pub auto_rescued_connections: u64,
    pub failed_connections: u64,
    pub doh_queries: u64,
    pub dns_cache_hits: u64,
    pub quic_blocked: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            direct_connections: self.direct_connections.load(Ordering::Relaxed),
            bypassed_connections: self.bypassed_connections.load(Ordering::Relaxed),
            auto_rescued_connections: self.auto_rescued_connections.load(Ordering::Relaxed),
            failed_connections: self.failed_connections.load(Ordering::Relaxed),
            doh_queries: self.doh_queries.load(Ordering::Relaxed),
            dns_cache_hits: self.dns_cache_hits.load(Ordering::Relaxed),
            quic_blocked: self.quic_blocked.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}
