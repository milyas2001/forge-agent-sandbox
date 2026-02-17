// FORGE Network Firewall - API ACL Management
// Manages per-agent access control lists for network endpoints.
// Rules specify host, port, HTTP method, and path prefix constraints.

use crate::http_parser::HttpMethod;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use tracing::{debug, info, warn};

/// The default policy when no matching rule is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultPolicy {
    Allow,
    Deny,
}

/// A single ACL rule for network access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    /// Unique rule identifier.
    pub id: String,
    /// Rule name for human readability.
    pub name: String,
    /// Action: allow or deny.
    pub action: RuleAction,
    /// Target host (domain name or IP).
    pub host: String,
    /// Target port (0 = any port).
    pub port: u16,
    /// Allowed HTTP methods (empty = all methods).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Path prefix filter (empty = all paths).
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Rule priority (higher = evaluated first).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Whether the rule is enabled.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Rule creation time.
    pub created_at: DateTime<Utc>,
    /// Optional expiry time.
    pub expires_at: Option<DateTime<Utc>>,
    /// Hit count for monitoring.
    #[serde(default)]
    pub hit_count: u64,
}

/// Rule action: allow or deny traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Deny,
}

/// Result of an ACL evaluation.
#[derive(Debug, Clone)]
pub struct AclDecision {
    pub allowed: bool,
    pub matched_rule: Option<String>,
    pub reason: String,
}

/// Per-agent ACL that manages network access rules.
#[derive(Debug)]
pub struct AgentAcl {
    /// Agent identifier.
    pub agent_id: String,
    /// Ordered list of ACL rules (evaluated by priority, then order).
    pub rules: Vec<AclRule>,
    /// Default policy when no rule matches.
    pub default_policy: DefaultPolicy,
    /// Rate limit: max connections per minute.
    pub rate_limit: Option<u32>,
    /// Current connection count in the window.
    connection_count: u32,
    /// Rate limit window start.
    window_start: DateTime<Utc>,
    /// Maximum total bandwidth in bytes/sec.
    pub bandwidth_limit: Option<u64>,
}

/// The ACL manager holds ACLs for all agents.
pub struct AclManager {
    /// Per-agent ACLs.
    acls: HashMap<String, AgentAcl>,
    /// Global rules applied to all agents.
    global_rules: Vec<AclRule>,
    /// Global default policy.
    pub global_default: DefaultPolicy,
}

impl AgentAcl {
    /// Create a new agent ACL with the given default policy.
    pub fn new(agent_id: &str, default_policy: DefaultPolicy) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            rules: Vec::new(),
            default_policy,
            rate_limit: None,
            connection_count: 0,
            window_start: Utc::now(),
            bandwidth_limit: None,
        }
    }

    /// Add a rule to this ACL.
    pub fn add_rule(&mut self, rule: AclRule) {
        info!(
            agent_id = %self.agent_id,
            rule_id = %rule.id,
            host = %rule.host,
            action = ?rule.action,
            "Added ACL rule"
        );
        self.rules.push(rule);
        // Sort by priority (highest first)
        self.rules.sort_by(|a, b| b.priority.cmp(&a.priority));
    }

    /// Remove a rule by ID.
    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        let len_before = self.rules.len();
        self.rules.retain(|r| r.id != rule_id);
        let removed = self.rules.len() < len_before;
        if removed {
            info!(
                agent_id = %self.agent_id,
                rule_id = rule_id,
                "Removed ACL rule"
            );
        }
        removed
    }

    /// Evaluate a connection request against this ACL.
    pub fn evaluate(
        &mut self,
        host: &str,
        port: u16,
        method: Option<HttpMethod>,
        path: Option<&str>,
    ) -> AclDecision {
        // Check rate limit
        if let Some(limit) = self.rate_limit {
            let now = Utc::now();
            let elapsed = (now - self.window_start).num_seconds();
            if elapsed >= 60 {
                // Reset window
                self.connection_count = 0;
                self.window_start = now;
            }
            self.connection_count += 1;
            if self.connection_count > limit {
                return AclDecision {
                    allowed: false,
                    matched_rule: None,
                    reason: format!(
                        "Rate limit exceeded: {}/{} connections/min for agent '{}'",
                        self.connection_count, limit, self.agent_id
                    ),
                };
            }
        }

        // Evaluate rules in priority order
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }

            // Check expiry
            if let Some(expires) = rule.expires_at {
                if Utc::now() > expires {
                    continue;
                }
            }

            // Match host
            if !Self::host_matches(host, &rule.host) {
                continue;
            }

            // Match port
            if rule.port != 0 && rule.port != port {
                continue;
            }

            // Match HTTP method
            if let Some(ref method) = method {
                if !rule.methods.is_empty() {
                    let method_str = method.as_str().to_uppercase();
                    if !rule.methods.iter().any(|m| m.to_uppercase() == method_str) {
                        continue;
                    }
                }
            }

            // Match path prefix
            if let Some(ref prefix) = rule.path_prefix {
                if let Some(req_path) = path {
                    if !req_path.starts_with(prefix.as_str()) {
                        continue;
                    }
                }
            }

            // Rule matches
            debug!(
                agent_id = %self.agent_id,
                rule_id = %rule.id,
                host = host,
                port = port,
                action = ?rule.action,
                "ACL rule matched"
            );

            return AclDecision {
                allowed: rule.action == RuleAction::Allow,
                matched_rule: Some(rule.id.clone()),
                reason: format!(
                    "Matched rule '{}' ({:?}): {}:{}",
                    rule.name, rule.action, rule.host, rule.port
                ),
            };
        }

        // No rule matched -- use default policy
        let allowed = self.default_policy == DefaultPolicy::Allow;
        AclDecision {
            allowed,
            matched_rule: None,
            reason: format!(
                "Default policy ({:?}) applied for {}:{}",
                self.default_policy, host, port
            ),
        }
    }

    /// Check if a hostname matches a rule's host pattern.
    fn host_matches(actual: &str, pattern: &str) -> bool {
        if pattern == "*" {
            return true;
        }

        // Exact match
        if actual == pattern {
            return true;
        }

        // Wildcard subdomain match (e.g., "*.openai.com" matches "api.openai.com")
        if let Some(suffix) = pattern.strip_prefix("*.") {
            return actual.ends_with(suffix)
                && actual[..actual.len() - suffix.len()].ends_with('.');
        }

        false
    }
}

impl AclManager {
    /// Create a new ACL manager.
    pub fn new(global_default: DefaultPolicy) -> Self {
        Self {
            acls: HashMap::new(),
            global_rules: Vec::new(),
            global_default,
        }
    }

    /// Register an agent with a new ACL.
    pub fn register_agent(&mut self, agent_id: &str, default_policy: DefaultPolicy) {
        let acl = AgentAcl::new(agent_id, default_policy);
        self.acls.insert(agent_id.to_string(), acl);
        info!(agent_id = agent_id, "Registered agent ACL");
    }

    /// Add a rule to an agent's ACL.
    pub fn add_agent_rule(&mut self, agent_id: &str, rule: AclRule) -> anyhow::Result<()> {
        let acl = self
            .acls
            .get_mut(agent_id)
            .ok_or_else(|| anyhow::anyhow!("Agent '{}' not registered", agent_id))?;
        acl.add_rule(rule);
        Ok(())
    }

    /// Add a global rule that applies to all agents.
    pub fn add_global_rule(&mut self, rule: AclRule) {
        info!(
            rule_id = %rule.id,
            host = %rule.host,
            action = ?rule.action,
            "Added global ACL rule"
        );
        self.global_rules.push(rule);
        self.global_rules
            .sort_by(|a, b| b.priority.cmp(&a.priority));
    }

    /// Evaluate a connection for an agent.
    pub fn evaluate(
        &mut self,
        agent_id: &str,
        host: &str,
        port: u16,
        method: Option<HttpMethod>,
        path: Option<&str>,
    ) -> AclDecision {
        // Check global deny rules first
        for rule in &self.global_rules {
            if !rule.enabled || rule.action != RuleAction::Deny {
                continue;
            }
            if AgentAcl::host_matches(host, &rule.host) {
                if rule.port == 0 || rule.port == port {
                    return AclDecision {
                        allowed: false,
                        matched_rule: Some(rule.id.clone()),
                        reason: format!("Global deny rule '{}': {}:{}", rule.name, host, port),
                    };
                }
            }
        }

        // Evaluate agent-specific rules
        if let Some(acl) = self.acls.get_mut(agent_id) {
            return acl.evaluate(host, port, method, path);
        }

        // Unknown agent -- use global default
        let allowed = self.global_default == DefaultPolicy::Allow;
        AclDecision {
            allowed,
            matched_rule: None,
            reason: format!(
                "No ACL for agent '{}', global default: {:?}",
                agent_id, self.global_default
            ),
        }
    }

    /// Create a pre-configured ACL for AI agent API access.
    pub fn create_ai_agent_acl(agent_id: &str) -> AgentAcl {
        let mut acl = AgentAcl::new(agent_id, DefaultPolicy::Deny);

        // Allow OpenAI API
        acl.add_rule(AclRule {
            id: format!("{}-openai", agent_id),
            name: "OpenAI API".to_string(),
            action: RuleAction::Allow,
            host: "api.openai.com".to_string(),
            port: 443,
            methods: vec!["POST".to_string(), "GET".to_string()],
            path_prefix: Some("/v1/".to_string()),
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        // Allow Anthropic API
        acl.add_rule(AclRule {
            id: format!("{}-anthropic", agent_id),
            name: "Anthropic API".to_string(),
            action: RuleAction::Allow,
            host: "api.anthropic.com".to_string(),
            port: 443,
            methods: vec!["POST".to_string()],
            path_prefix: Some("/v1/".to_string()),
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        // Allow Hugging Face (model downloads)
        acl.add_rule(AclRule {
            id: format!("{}-hf", agent_id),
            name: "Hugging Face".to_string(),
            action: RuleAction::Allow,
            host: "huggingface.co".to_string(),
            port: 443,
            methods: vec!["GET".to_string()],
            path_prefix: None,
            priority: 90,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        // Deny everything else (explicit deny for metadata endpoints)
        acl.add_rule(AclRule {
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
        });

        acl
    }

    /// Get statistics for an agent's ACL.
    pub fn agent_stats(&self, agent_id: &str) -> Option<AclStats> {
        self.acls.get(agent_id).map(|acl| AclStats {
            agent_id: agent_id.to_string(),
            total_rules: acl.rules.len(),
            active_rules: acl.rules.iter().filter(|r| r.enabled).count(),
            default_policy: acl.default_policy,
            total_connections: acl.connection_count as u64,
        })
    }
}

/// ACL statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclStats {
    pub agent_id: String,
    pub total_rules: usize,
    pub active_rules: usize,
    pub default_policy: DefaultPolicy,
    pub total_connections: u64,
}

fn default_priority() -> u32 {
    50
}

fn default_enabled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_allow_deny() {
        let mut acl = AgentAcl::new("test-agent", DefaultPolicy::Deny);

        acl.add_rule(AclRule {
            id: "r1".to_string(),
            name: "Allow OpenAI".to_string(),
            action: RuleAction::Allow,
            host: "api.openai.com".to_string(),
            port: 443,
            methods: vec!["POST".to_string()],
            path_prefix: None,
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        // Should be allowed
        let decision = acl.evaluate("api.openai.com", 443, Some(HttpMethod::POST), None);
        assert!(decision.allowed);

        // Wrong host -- default deny
        let decision = acl.evaluate("evil.com", 443, Some(HttpMethod::POST), None);
        assert!(!decision.allowed);

        // Wrong method -- no match, default deny
        let decision = acl.evaluate("api.openai.com", 443, Some(HttpMethod::DELETE), None);
        assert!(!decision.allowed);
    }

    #[test]
    fn test_wildcard_host() {
        let mut acl = AgentAcl::new("test-agent", DefaultPolicy::Deny);

        acl.add_rule(AclRule {
            id: "r1".to_string(),
            name: "Allow all OpenAI".to_string(),
            action: RuleAction::Allow,
            host: "*.openai.com".to_string(),
            port: 443,
            methods: Vec::new(),
            path_prefix: None,
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        assert!(
            acl.evaluate("api.openai.com", 443, None, None).allowed
        );
        assert!(
            acl.evaluate("files.openai.com", 443, None, None).allowed
        );
        assert!(
            !acl.evaluate("openai.com", 443, None, None).allowed
        ); // No subdomain
    }

    #[test]
    fn test_path_prefix() {
        let mut acl = AgentAcl::new("test-agent", DefaultPolicy::Deny);

        acl.add_rule(AclRule {
            id: "r1".to_string(),
            name: "Allow v1 API".to_string(),
            action: RuleAction::Allow,
            host: "api.example.com".to_string(),
            port: 443,
            methods: Vec::new(),
            path_prefix: Some("/v1/".to_string()),
            priority: 100,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        assert!(
            acl.evaluate(
                "api.example.com",
                443,
                None,
                Some("/v1/chat")
            )
            .allowed
        );
        assert!(
            !acl.evaluate(
                "api.example.com",
                443,
                None,
                Some("/v2/chat")
            )
            .allowed
        );
    }

    #[test]
    fn test_priority_ordering() {
        let mut acl = AgentAcl::new("test-agent", DefaultPolicy::Allow);

        // Low priority allow
        acl.add_rule(AclRule {
            id: "r1".to_string(),
            name: "Allow all".to_string(),
            action: RuleAction::Allow,
            host: "*".to_string(),
            port: 0,
            methods: Vec::new(),
            path_prefix: None,
            priority: 10,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            hit_count: 0,
        });

        // High priority deny for metadata
        acl.add_rule(AclRule {
            id: "r2".to_string(),
            name: "Block metadata".to_string(),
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
        });

        // Metadata should be denied (higher priority)
        assert!(
            !acl.evaluate("169.254.169.254", 80, None, None).allowed
        );

        // Other hosts should be allowed
        assert!(
            acl.evaluate("example.com", 443, None, None).allowed
        );
    }

    #[test]
    fn test_acl_manager() {
        let mut manager = AclManager::new(DefaultPolicy::Deny);
        manager.register_agent("agent-001", DefaultPolicy::Deny);

        manager
            .add_agent_rule(
                "agent-001",
                AclRule {
                    id: "r1".to_string(),
                    name: "Allow API".to_string(),
                    action: RuleAction::Allow,
                    host: "api.example.com".to_string(),
                    port: 443,
                    methods: Vec::new(),
                    path_prefix: None,
                    priority: 100,
                    enabled: true,
                    created_at: Utc::now(),
                    expires_at: None,
                    hit_count: 0,
                },
            )
            .unwrap();

        let decision = manager.evaluate("agent-001", "api.example.com", 443, None, None);
        assert!(decision.allowed);

        let decision = manager.evaluate("agent-001", "evil.com", 443, None, None);
        assert!(!decision.allowed);
    }

    #[test]
    fn test_ai_agent_acl_preset() {
        let mut acl = AclManager::create_ai_agent_acl("ai-001");

        // OpenAI should be allowed
        assert!(
            acl.evaluate("api.openai.com", 443, Some(HttpMethod::POST), Some("/v1/chat/completions"))
                .allowed
        );

        // Cloud metadata should be blocked
        assert!(
            !acl.evaluate("169.254.169.254", 80, Some(HttpMethod::GET), Some("/latest/meta-data"))
                .allowed
        );

        // Random host should be denied (default deny)
        assert!(
            !acl.evaluate("malware.example.com", 443, None, None)
                .allowed
        );
    }
}
