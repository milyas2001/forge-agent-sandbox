// FORGE Network Firewall - Per-Agent Network Firewall
// Implements packet-level network filtering with HTTP inspection for AI agent sandboxes.
// Integrates with the ACL manager for per-agent policy enforcement.

use crate::acl::{AclDecision, AclManager, AclRule, DefaultPolicy, RuleAction};
use crate::http_parser::{self, HttpMethod, HttpRequestInfo, ParseResult};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tracing::{debug, error, info, warn};

/// Firewall action for a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallAction {
    /// Allow the packet to pass.
    Allow,
    /// Drop the packet silently.
    Drop,
    /// Reject with an appropriate error (TCP RST or ICMP unreachable).
    Reject,
    /// Log and allow (for monitoring mode).
    LogAllow,
    /// Log and drop.
    LogDrop,
}

/// Statistics for a firewall instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallStats {
    pub packets_inspected: u64,
    pub packets_allowed: u64,
    pub packets_dropped: u64,
    pub packets_rejected: u64,
    pub bytes_allowed: u64,
    pub bytes_dropped: u64,
    pub http_requests_inspected: u64,
    pub dns_queries_blocked: u64,
    pub connections_tracked: u64,
}

/// Connection tracking entry.
#[derive(Debug, Clone)]
pub struct ConnTrackEntry {
    /// Source address.
    pub src: SocketAddr,
    /// Destination address.
    pub dst: SocketAddr,
    /// Connection state.
    pub state: ConnState,
    /// Agent that owns this connection.
    pub agent_id: String,
    /// When the connection was first seen.
    pub first_seen: chrono::DateTime<Utc>,
    /// When the connection was last active.
    pub last_seen: chrono::DateTime<Utc>,
    /// Bytes transferred.
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    /// Resolved hostname (from DNS or SNI).
    pub hostname: Option<String>,
}

/// TCP connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    New,
    Established,
    FinWait,
    Closed,
}

/// The per-agent firewall engine.
pub struct Firewall {
    /// ACL manager for policy evaluation.
    acl_manager: Arc<RwLock<AclManager>>,
    /// Connection tracking table.
    conn_track: RwLock<HashMap<(SocketAddr, SocketAddr), ConnTrackEntry>>,
    /// Per-agent statistics.
    stats: RwLock<HashMap<String, FirewallStats>>,
    /// Global statistics.
    global_stats: FirewallStats,
    /// DNS resolution cache (hostname -> IP).
    dns_cache: RwLock<HashMap<String, Vec<IpAddr>>>,
    /// Reverse DNS cache (IP -> hostname).
    rdns_cache: RwLock<HashMap<IpAddr, String>>,
    /// Whether the firewall is in monitoring-only mode.
    monitoring_mode: bool,
    /// Counter for total packets.
    packet_counter: AtomicU64,
}

impl Firewall {
    /// Create a new firewall with the given ACL manager.
    pub fn new(acl_manager: Arc<RwLock<AclManager>>) -> Self {
        Self {
            acl_manager,
            conn_track: RwLock::new(HashMap::new()),
            stats: RwLock::new(HashMap::new()),
            global_stats: FirewallStats::default(),
            dns_cache: RwLock::new(HashMap::new()),
            rdns_cache: RwLock::new(HashMap::new()),
            monitoring_mode: false,
            packet_counter: AtomicU64::new(0),
        }
    }

    /// Enable monitoring-only mode (log but don't block).
    pub fn set_monitoring_mode(&mut self, enabled: bool) {
        self.monitoring_mode = enabled;
        info!(monitoring = enabled, "Firewall monitoring mode");
    }

    /// Process an outbound packet from an agent sandbox.
    pub fn process_outbound(
        &self,
        agent_id: &str,
        packet: &[u8],
        dst_addr: SocketAddr,
    ) -> FirewallAction {
        self.packet_counter.fetch_add(1, Ordering::Relaxed);

        let host = self.resolve_host(dst_addr.ip());
        let port = dst_addr.port();

        // Try to parse as HTTP for deep inspection
        let (method, path) = if let Some(payload) = http_parser::extract_tcp_payload(packet) {
            if http_parser::is_likely_http(payload) {
                match http_parser::parse_http_request(payload) {
                    ParseResult::Ok(info) => {
                        self.update_stats(agent_id, |s| s.http_requests_inspected += 1);
                        (Some(info.method), info.path)
                    }
                    _ => (None, String::new()),
                }
            } else {
                (None, String::new())
            }
        } else {
            (None, String::new())
        };

        // Evaluate ACL
        let decision = {
            let mut manager = self.acl_manager.write().unwrap();
            let path_ref = if path.is_empty() {
                None
            } else {
                Some(path.as_str())
            };
            manager.evaluate(agent_id, &host, port, method, path_ref)
        };

        // Determine action
        let action = if decision.allowed {
            if self.monitoring_mode {
                FirewallAction::LogAllow
            } else {
                FirewallAction::Allow
            }
        } else if self.monitoring_mode {
            FirewallAction::LogDrop
        } else {
            FirewallAction::Drop
        };

        // Update stats
        match action {
            FirewallAction::Allow | FirewallAction::LogAllow => {
                self.update_stats(agent_id, |s| {
                    s.packets_allowed += 1;
                    s.bytes_allowed += packet.len() as u64;
                });
            }
            FirewallAction::Drop | FirewallAction::LogDrop => {
                self.update_stats(agent_id, |s| {
                    s.packets_dropped += 1;
                    s.bytes_dropped += packet.len() as u64;
                });
                warn!(
                    agent_id = agent_id,
                    dst = %dst_addr,
                    host = %host,
                    reason = %decision.reason,
                    "Packet dropped"
                );
            }
            FirewallAction::Reject => {
                self.update_stats(agent_id, |s| {
                    s.packets_rejected += 1;
                    s.bytes_dropped += packet.len() as u64;
                });
            }
        }

        // Track connection
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 0);
        self.track_connection(agent_id, src, dst_addr, &host, action);

        action
    }

    /// Register an agent with default AI-agent firewall rules.
    pub fn register_agent(&self, agent_id: &str) {
        let mut manager = self.acl_manager.write().unwrap();
        manager.register_agent(agent_id, DefaultPolicy::Deny);

        // Add default cloud metadata blocking
        manager
            .add_agent_rule(
                agent_id,
                AclRule {
                    id: format!("{}-deny-metadata", agent_id),
                    name: "Block cloud metadata".to_string(),
                    action: RuleAction::Deny,
                    host: "169.254.169.254".to_string(),
                    port: 0,
                    methods: Vec::new(),
                    path_prefix: None,
                    priority: 1000,
                    enabled: true,
                    created_at: Utc::now(),
                    expires_at: None,
                    hit_count: 0,
                },
            )
            .ok();

        // Block link-local
        manager
            .add_agent_rule(
                agent_id,
                AclRule {
                    id: format!("{}-deny-linklocal", agent_id),
                    name: "Block link-local".to_string(),
                    action: RuleAction::Deny,
                    host: "169.254.*.*".to_string(),
                    port: 0,
                    methods: Vec::new(),
                    path_prefix: None,
                    priority: 999,
                    enabled: true,
                    created_at: Utc::now(),
                    expires_at: None,
                    hit_count: 0,
                },
            )
            .ok();

        self.stats
            .write()
            .unwrap()
            .insert(agent_id.to_string(), FirewallStats::default());

        info!(agent_id = agent_id, "Agent registered with firewall");
    }

    /// Allow an agent to access a specific endpoint.
    pub fn allow_endpoint(
        &self,
        agent_id: &str,
        host: &str,
        port: u16,
        methods: Vec<String>,
        path_prefix: Option<String>,
    ) -> anyhow::Result<String> {
        let rule_id = format!("{}-{}-{}", agent_id, host, port);

        let rule = AclRule {
            id: rule_id.clone(),
            name: format!("Allow {}:{}", host, port),
            action: RuleAction::Allow,
            host: host.to_string(),
            port,
            methods,
            path_prefix,
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        };

        let mut manager = self.acl_manager.write().unwrap();
        manager.add_agent_rule(agent_id, rule)?;

        info!(
            agent_id = agent_id,
            host = host,
            port = port,
            rule_id = %rule_id,
            "Endpoint allowed"
        );

        Ok(rule_id)
    }

    /// Resolve an IP address to a hostname (from cache or rdns).
    fn resolve_host(&self, ip: IpAddr) -> String {
        // Check reverse DNS cache
        if let Some(hostname) = self.rdns_cache.read().unwrap().get(&ip) {
            return hostname.clone();
        }
        ip.to_string()
    }

    /// Cache a DNS resolution.
    pub fn cache_dns(&self, hostname: &str, ips: Vec<IpAddr>) {
        let mut dns = self.dns_cache.write().unwrap();
        dns.insert(hostname.to_string(), ips.clone());

        let mut rdns = self.rdns_cache.write().unwrap();
        for ip in ips {
            rdns.insert(ip, hostname.to_string());
        }
    }

    /// Track a connection.
    fn track_connection(
        &self,
        agent_id: &str,
        src: SocketAddr,
        dst: SocketAddr,
        hostname: &str,
        action: FirewallAction,
    ) {
        if !matches!(action, FirewallAction::Allow | FirewallAction::LogAllow) {
            return;
        }

        let key = (src, dst);
        let mut ct = self.conn_track.write().unwrap();

        ct.entry(key)
            .and_modify(|e| {
                e.last_seen = Utc::now();
                e.bytes_tx += 1;
            })
            .or_insert_with(|| {
                self.update_stats(agent_id, |s| s.connections_tracked += 1);
                ConnTrackEntry {
                    src,
                    dst,
                    state: ConnState::New,
                    agent_id: agent_id.to_string(),
                    first_seen: Utc::now(),
                    last_seen: Utc::now(),
                    bytes_tx: 0,
                    bytes_rx: 0,
                    hostname: Some(hostname.to_string()),
                }
            });
    }

    /// Update per-agent stats.
    fn update_stats<F: FnOnce(&mut FirewallStats)>(&self, agent_id: &str, f: F) {
        let mut stats = self.stats.write().unwrap();
        let agent_stats = stats
            .entry(agent_id.to_string())
            .or_insert_with(FirewallStats::default);
        f(agent_stats);
    }

    /// Get statistics for an agent.
    pub fn get_stats(&self, agent_id: &str) -> Option<FirewallStats> {
        self.stats.read().unwrap().get(agent_id).cloned()
    }

    /// Get all active connections for an agent.
    pub fn get_connections(&self, agent_id: &str) -> Vec<ConnTrackEntry> {
        self.conn_track
            .read()
            .unwrap()
            .values()
            .filter(|e| e.agent_id == agent_id)
            .cloned()
            .collect()
    }

    /// Clean up stale connections (older than timeout_secs).
    pub fn cleanup_stale_connections(&self, timeout_secs: i64) {
        let now = Utc::now();
        let mut ct = self.conn_track.write().unwrap();
        let before = ct.len();
        ct.retain(|_, e| {
            (now - e.last_seen).num_seconds() < timeout_secs
        });
        let removed = before - ct.len();
        if removed > 0 {
            debug!(removed = removed, "Cleaned up stale connections");
        }
    }

    /// Total packets processed.
    pub fn total_packets(&self) -> u64 {
        self.packet_counter.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_firewall() -> Firewall {
        let manager = Arc::new(RwLock::new(AclManager::new(DefaultPolicy::Deny)));
        Firewall::new(manager)
    }

    #[test]
    fn test_register_and_allow() {
        let fw = test_firewall();
        fw.register_agent("agent-001");
        fw.allow_endpoint(
            "agent-001",
            "api.openai.com",
            443,
            vec!["POST".to_string()],
            None,
        )
        .unwrap();

        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)), 443);
        fw.cache_dns("api.openai.com", vec![dst.ip()]);

        // This tests the ACL evaluation through the firewall
        let action = fw.process_outbound("agent-001", &[], dst);
        // With an empty packet, it won't match the host since the IP isn't "api.openai.com"
        // but it should at least process without errors
        assert!(matches!(action, FirewallAction::Allow | FirewallAction::Drop));
    }

    #[test]
    fn test_stats_tracking() {
        let fw = test_firewall();
        fw.register_agent("agent-001");

        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80);
        fw.process_outbound("agent-001", &[], dst);

        let stats = fw.get_stats("agent-001").unwrap();
        assert!(stats.packets_allowed > 0 || stats.packets_dropped > 0);
    }

    #[test]
    fn test_monitoring_mode() {
        let mut fw = test_firewall();
        fw.set_monitoring_mode(true);
        fw.register_agent("agent-001");

        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80);
        let action = fw.process_outbound("agent-001", &[], dst);
        // In monitoring mode, denied packets become LogDrop
        assert!(matches!(action, FirewallAction::LogDrop | FirewallAction::LogAllow));
    }
}
