//! Smart Auto-Desync engine and per-domain strategy cache.
//!
//! Ensures normal websites, CDNs, CSS/JS assets, and banking/local services stay on
//! untouched `Direct` connections while automatically discovering and caching the cleanest
//! RFC-safe DPI bypass strategy for any blocked or throttled domain.

use crate::config::{BypassMode, Config, DesyncStrategy};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct LearnedEntry {
    strategy: DesyncStrategy,
    learned_at: Instant,
    hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEntry {
    domain: String,
    strategy: DesyncStrategy,
    hits: u64,
}

/// Ordered plan of strategies to try for a single connection.
#[derive(Debug, Clone)]
pub struct StrategyPlan {
    pub strategies: Vec<DesyncStrategy>,
    pub from_cache: bool,
}

pub struct AutoEngine {
    config: Config,
    cache: DashMap<String, LearnedEntry>,
    /// Session-wide fastest winning TLS bypass strategy learned live on the user's ISP
    /// (e.g. promotes `OobSni`/`TlsRecordOobSni` automatically on Superonline without manual switching).
    preferred_tls: RwLock<Option<DesyncStrategy>>,
}

impl AutoEngine {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            cache: DashMap::new(),
            preferred_tls: RwLock::new(None),
        }
    }

    fn adaptive_chain(&self) -> Vec<DesyncStrategy> {
        let base = self.config.strategy_chain();
        if let Ok(guard) = self.preferred_tls.read() {
            if let Some(best) = *guard {
                if base.first() != Some(&best) {
                    let mut reordered = Vec::with_capacity(base.len() + 1);
                    reordered.push(best);
                    for s in base {
                        push_unique(&mut reordered, s);
                    }
                    return reordered;
                }
            }
        }
        base
    }

    /// Computes the ordered list of strategies to attempt for `host`.
    pub fn plan_for(&self, host: &str, is_tls: bool, is_plain_http: bool) -> StrategyPlan {
        let key = normalize_host(host);

        // 1. Always keep exempt / private / local hosts completely untouched.
        if self.config.is_exempt(&key) {
            return StrategyPlan {
                strategies: vec![DesyncStrategy::Direct],
                from_cache: false,
            };
        }

        // Plain HTTP only uses HttpCleanSplit (never mutates headers) or Direct.
        if is_plain_http && !is_tls {
            return self.plan_plain_http(&key);
        }

        // Non-TLS, non-HTTP raw protocols (SSH, game TCP, etc.) go Direct untouched.
        if !is_tls {
            return StrategyPlan {
                strategies: vec![DesyncStrategy::Direct],
                from_cache: false,
            };
        }

        let chain = self.adaptive_chain();

        match self.config.mode {
            BypassMode::ListOnly => {
                if self.config.is_force_bypass(&key) {
                    let mut strategies = chain;
                    push_unique(&mut strategies, DesyncStrategy::Direct);
                    StrategyPlan {
                        strategies,
                        from_cache: false,
                    }
                } else {
                    StrategyPlan {
                        strategies: vec![DesyncStrategy::Direct],
                        from_cache: false,
                    }
                }
            }
            BypassMode::AlwaysDesync => {
                let mut strategies = Vec::with_capacity(chain.len() + 1);
                let mut from_cache = false;
                if let Some(cached) = self.get_cached(&key) {
                    if cached != DesyncStrategy::Direct {
                        strategies.push(cached);
                        from_cache = true;
                    }
                }
                for s in chain {
                    push_unique(&mut strategies, s);
                }
                push_unique(&mut strategies, DesyncStrategy::Direct);
                StrategyPlan {
                    strategies,
                    from_cache,
                }
            }
            BypassMode::SmartAuto => {
                // If we already learned the optimal strategy for this domain, use it first!
                if let Some(cached) = self.get_cached(&key) {
                    let mut strategies = vec![cached];
                    for s in chain {
                        push_unique(&mut strategies, s);
                    }
                    push_unique(&mut strategies, DesyncStrategy::Direct);
                    return StrategyPlan {
                        strategies,
                        from_cache: true,
                    };
                }

                // Known blocked domains skip the direct probe for 0ms latency!
                if self.config.is_force_bypass(&key) {
                    let mut strategies = chain;
                    push_unique(&mut strategies, DesyncStrategy::Direct);
                    return StrategyPlan {
                        strategies,
                        from_cache: false,
                    };
                }

                // Unknown domain: probe Direct first (0% risk of breaking normal sites/CSS),
                // then transparently rescue through the ISP strategy chain if DPI intervenes!
                let mut strategies = Vec::with_capacity(chain.len() + 1);
                strategies.push(DesyncStrategy::Direct);
                for s in chain {
                    push_unique(&mut strategies, s);
                }
                StrategyPlan {
                    strategies,
                    from_cache: false,
                }
            }
        }
    }

    fn plan_plain_http(&self, key: &str) -> StrategyPlan {
        match self.config.mode {
            BypassMode::ListOnly => {
                if self.config.is_force_bypass(key) {
                    StrategyPlan {
                        strategies: vec![DesyncStrategy::HttpCleanSplit, DesyncStrategy::Direct],
                        from_cache: false,
                    }
                } else {
                    StrategyPlan {
                        strategies: vec![DesyncStrategy::Direct],
                        from_cache: false,
                    }
                }
            }
            BypassMode::AlwaysDesync => StrategyPlan {
                strategies: vec![DesyncStrategy::HttpCleanSplit, DesyncStrategy::Direct],
                from_cache: false,
            },
            BypassMode::SmartAuto => {
                if let Some(cached) = self.get_cached(key) {
                    let mut strategies = vec![cached];
                    push_unique(&mut strategies, DesyncStrategy::HttpCleanSplit);
                    push_unique(&mut strategies, DesyncStrategy::Direct);
                    return StrategyPlan {
                        strategies,
                        from_cache: true,
                    };
                }
                if self.config.is_force_bypass(key) {
                    StrategyPlan {
                        strategies: vec![DesyncStrategy::HttpCleanSplit, DesyncStrategy::Direct],
                        from_cache: false,
                    }
                } else {
                    StrategyPlan {
                        strategies: vec![DesyncStrategy::Direct, DesyncStrategy::HttpCleanSplit],
                        from_cache: false,
                    }
                }
            }
        }
    }

    /// Records the strategy that produced a clean handshake/response for `host` and promotes
    /// winning non-direct TLS strategies as the session's preferred ISP strategy.
    pub fn record_success(&self, host: &str, strategy: DesyncStrategy) {
        let key = normalize_host(host);
        if key.is_empty() || self.config.is_exempt(&key) {
            return;
        }
        if !matches!(strategy, DesyncStrategy::Direct | DesyncStrategy::HttpCleanSplit) {
            if let Ok(mut pref) = self.preferred_tls.write() {
                *pref = Some(strategy);
            }
        }
        self.cache
            .entry(key)
            .and_modify(|e| {
                e.strategy = strategy;
                e.learned_at = Instant::now();
                e.hits += 1;
            })
            .or_insert(LearnedEntry {
                strategy,
                learned_at: Instant::now(),
                hits: 1,
            });
    }

    /// Invalidates a cached strategy if it stops working (e.g., ISP changed DPI rules mid-session).
    pub fn invalidate(&self, host: &str) {
        let key = normalize_host(host);
        self.cache.remove(&key);
    }

    /// Clears all learned domain entries from memory.
    pub fn clear(&self) {
        self.cache.clear();
    }

    /// Loads previously learned non-direct domain strategies from a JSON file so
    /// blocked domains bypass with 0ms probe delay immediately on startup.
    pub fn load_from_file(&self, path: &Path) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else {
            return 0;
        };
        let Ok(entries) = serde_json::from_str::<Vec<PersistedEntry>>(&text) else {
            return 0;
        };
        let mut loaded = 0usize;
        for entry in entries {
            if entry.strategy != DesyncStrategy::Direct && !self.config.is_exempt(&entry.domain) {
                self.cache.insert(
                    normalize_host(&entry.domain),
                    LearnedEntry {
                        strategy: entry.strategy,
                        learned_at: Instant::now(),
                        hits: entry.hits,
                    },
                );
                loaded += 1;
            }
        }
        loaded
    }

    /// Saves currently learned non-direct domain strategies to a JSON file atomically.
    pub fn save_to_file(&self, path: &Path) -> std::io::Result<usize> {
        let entries: Vec<PersistedEntry> = self
            .learned_bypassed_domains()
            .into_iter()
            .map(|(domain, strategy, hits)| PersistedEntry {
                domain,
                strategy,
                hits,
            })
            .collect();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&entries)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path)?;
        Ok(entries.len())
    }

    /// Returns all currently learned non-direct domain overrides for status/UI reporting.
    pub fn learned_bypassed_domains(&self) -> Vec<(String, DesyncStrategy, u64)> {
        let ttl = Duration::from_secs(self.config.domain_cache_ttl_secs);
        let now = Instant::now();
        self.cache
            .iter()
            .filter(|e| {
                e.strategy != DesyncStrategy::Direct && now.duration_since(e.learned_at) < ttl
            })
            .map(|e| (e.key().clone(), e.strategy, e.hits))
            .collect()
    }

    fn get_cached(&self, key: &str) -> Option<DesyncStrategy> {
        let ttl = Duration::from_secs(self.config.domain_cache_ttl_secs);
        if let Some(entry) = self.cache.get(key) {
            if entry.learned_at.elapsed() < ttl {
                return Some(entry.strategy);
            }
        }
        None
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn push_unique(list: &mut Vec<DesyncStrategy>, item: DesyncStrategy) {
    if !list.contains(&item) {
        list.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_auto_probes_direct_for_unknown_and_caches_bypass() {
        let engine = AutoEngine::new(Config::default());

        // Unknown site tries Direct first so CSS/CDNs stay native
        let plan = engine.plan_for("example.org", true, false);
        assert_eq!(plan.strategies[0], DesyncStrategy::Direct);
        assert!(plan.strategies.contains(&DesyncStrategy::TlsRecordSplitSni));

        // After auto-rescue succeeds with TlsRecordSplitSni, cache promotes it to #1
        engine.record_success("example.org", DesyncStrategy::TlsRecordSplitSni);
        let plan2 = engine.plan_for("example.org", true, false);
        assert!(plan2.from_cache);
        assert_eq!(plan2.strategies[0], DesyncStrategy::TlsRecordSplitSni);
    }

    #[test]
    fn exempt_and_known_blocked_behave_correctly() {
        let engine = AutoEngine::new(Config::default());

        // Exempt domain always goes Direct only
        let gov = engine.plan_for("www.turkiye.gov.tr", true, false);
        assert_eq!(gov.strategies, vec![DesyncStrategy::Direct]);

        // Known blocked domain skips direct probe for instant latency
        let dc = engine.plan_for("gateway.discord.gg", true, false);
        assert_eq!(dc.strategies[0], DesyncStrategy::TlsRecordSplitSni);
    }

    #[test]
    fn learned_cache_persists_and_reloads_cleanly() {
        let tmp = std::env::temp_dir().join("byedpi_test_cache.json");
        let _ = std::fs::remove_file(&tmp);

        let engine1 = AutoEngine::new(Config::default());
        engine1.record_success("rescued.example", DesyncStrategy::TlsHeadAndSniSplit);
        engine1.record_success("clean.example", DesyncStrategy::Direct);
        let saved = engine1.save_to_file(&tmp).unwrap();
        assert_eq!(saved, 1);

        let engine2 = AutoEngine::new(Config::default());
        let loaded = engine2.load_from_file(&tmp);
        assert_eq!(loaded, 1);

        let plan = engine2.plan_for("rescued.example", true, false);
        assert!(plan.from_cache);
        assert_eq!(plan.strategies[0], DesyncStrategy::TlsHeadAndSniSplit);

        let _ = std::fs::remove_file(&tmp);
    }
}
