// FORGE Capability-FS - Access Policy Engine
// Evaluates access requests against capability tokens and policy rules.
// Implements a deny-by-default security model with audit logging.

use crate::capability::{
    AccessDecision, CapabilitySigner, CapabilityToken, Operation, TokenStore,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tracing::{debug, info, warn};

/// Policy engine that evaluates access requests using capability tokens.
pub struct PolicyEngine {
    /// Token store for all issued tokens.
    store: Arc<RwLock<TokenStore>>,
    /// Capability signer for verification.
    signer: Arc<CapabilitySigner>,
    /// Per-agent policy overrides.
    agent_policies: HashMap<String, AgentPolicy>,
    /// Global deny patterns (always denied regardless of tokens).
    global_deny_patterns: Vec<String>,
    /// Audit log of access decisions.
    audit_log: Arc<RwLock<Vec<AuditEntry>>>,
    /// Maximum audit log size before rotation.
    max_audit_entries: usize,
}

/// Per-agent policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicy {
    /// Agent identifier.
    pub agent_id: String,
    /// Maximum number of active tokens.
    pub max_tokens: usize,
    /// Maximum token TTL in seconds.
    pub max_ttl_secs: u64,
    /// Allowed path prefixes for token issuance.
    pub allowed_path_prefixes: Vec<String>,
    /// Denied path patterns (overrides token permissions).
    pub denied_paths: Vec<String>,
    /// Maximum total operations per hour.
    pub rate_limit_per_hour: u64,
    /// Current operation count in the current window.
    #[serde(skip)]
    pub current_ops: u64,
    /// Window start time.
    #[serde(skip)]
    pub window_start: Option<chrono::DateTime<Utc>>,
}

/// An audit log entry recording an access decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: chrono::DateTime<Utc>,
    pub agent_id: String,
    pub token_id: String,
    pub path: String,
    pub operation: String,
    pub decision: String,
    pub reason: Option<String>,
}

/// Result of a policy evaluation.
#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    pub token_id: Option<String>,
}

impl PolicyEngine {
    /// Create a new policy engine.
    pub fn new(signer: Arc<CapabilitySigner>) -> Self {
        Self {
            store: Arc::new(RwLock::new(TokenStore::new())),
            signer,
            agent_policies: HashMap::new(),
            global_deny_patterns: vec![
                "/etc/shadow".to_string(),
                "/etc/gshadow".to_string(),
                "/proc/*/mem".to_string(),
                "/sys/firmware/**".to_string(),
                "/dev/sd*".to_string(),
                "/dev/nvme*".to_string(),
            ],
            audit_log: Arc::new(RwLock::new(Vec::new())),
            max_audit_entries: 10000,
        }
    }

    /// Register an agent policy.
    pub fn register_agent(&mut self, policy: AgentPolicy) {
        info!(
            agent_id = %policy.agent_id,
            max_tokens = policy.max_tokens,
            "Registered agent policy"
        );
        self.agent_policies.insert(policy.agent_id.clone(), policy);
    }

    /// Issue a capability token for an agent, subject to policy checks.
    pub fn issue_token(
        &self,
        agent_id: &str,
        path_pattern: &str,
        operations: HashSet<Operation>,
        ttl: Duration,
        max_uses: u64,
    ) -> Result<CapabilityToken, String> {
        // Check agent policy
        if let Some(policy) = self.agent_policies.get(agent_id) {
            // Check path prefix allowance
            let path_allowed = policy
                .allowed_path_prefixes
                .iter()
                .any(|prefix| path_pattern.starts_with(prefix));
            if !path_allowed && !policy.allowed_path_prefixes.is_empty() {
                return Err(format!(
                    "Path pattern '{}' not within allowed prefixes for agent '{}'",
                    path_pattern, agent_id
                ));
            }

            // Check TTL limit
            let max_ttl = Duration::seconds(policy.max_ttl_secs as i64);
            let effective_ttl = if ttl > max_ttl { max_ttl } else { ttl };

            // Check token count limit
            let store = self.store.read().unwrap();
            let agent_tokens = store.tokens_for_agent(agent_id);
            if agent_tokens.len() >= policy.max_tokens {
                return Err(format!(
                    "Agent '{}' has reached maximum token limit ({})",
                    agent_id, policy.max_tokens
                ));
            }
            drop(store);

            let token =
                self.signer
                    .issue(agent_id, path_pattern, operations, effective_ttl, max_uses);
            self.store.write().unwrap().insert(token.clone());

            Ok(token)
        } else {
            // No specific policy -- use defaults
            let token = self
                .signer
                .issue(agent_id, path_pattern, operations, ttl, max_uses);
            self.store.write().unwrap().insert(token.clone());
            Ok(token)
        }
    }

    /// Evaluate an access request.
    pub fn evaluate(
        &self,
        agent_id: &str,
        path: &str,
        operation: Operation,
    ) -> PolicyDecision {
        // Check global deny patterns first
        for pattern in &self.global_deny_patterns {
            if crate::capability::path_matches_pattern(path, pattern) {
                let decision = PolicyDecision {
                    allowed: false,
                    reason: format!("Path '{}' matches global deny pattern '{}'", path, pattern),
                    token_id: None,
                };
                self.record_audit(agent_id, "", path, operation, &decision);
                return decision;
            }
        }

        // Check agent-specific denials
        if let Some(policy) = self.agent_policies.get(agent_id) {
            for denied_path in &policy.denied_paths {
                if crate::capability::path_matches_pattern(path, denied_path) {
                    let decision = PolicyDecision {
                        allowed: false,
                        reason: format!(
                            "Path '{}' matches agent deny pattern '{}'",
                            path, denied_path
                        ),
                        token_id: None,
                    };
                    self.record_audit(agent_id, "", path, operation, &decision);
                    return decision;
                }
            }

            // Check rate limit
            if policy.rate_limit_per_hour > 0 && policy.current_ops >= policy.rate_limit_per_hour {
                let decision = PolicyDecision {
                    allowed: false,
                    reason: format!(
                        "Agent '{}' exceeded rate limit ({}/hr)",
                        agent_id, policy.rate_limit_per_hour
                    ),
                    token_id: None,
                };
                self.record_audit(agent_id, "", path, operation, &decision);
                return decision;
            }
        }

        // Find a valid token that grants this access
        let store = self.store.read().unwrap();
        let agent_tokens = store.tokens_for_agent(agent_id);

        for token in agent_tokens {
            let access = self.signer.check_access(token, path, operation);
            if access.is_allowed() {
                let decision = PolicyDecision {
                    allowed: true,
                    reason: "Access granted by capability token".to_string(),
                    token_id: Some(token.id.clone()),
                };
                self.record_audit(agent_id, &token.id, path, operation, &decision);
                return decision;
            }
        }

        // Default deny
        let decision = PolicyDecision {
            allowed: false,
            reason: format!(
                "No valid capability token found for agent '{}' accessing '{}' with {:?}",
                agent_id, path, operation
            ),
            token_id: None,
        };
        self.record_audit(agent_id, "", path, operation, &decision);
        decision
    }

    /// Revoke a token.
    pub fn revoke_token(&self, token_id: &str) -> bool {
        let mut store = self.store.write().unwrap();
        let result = store.revoke(token_id);
        if result {
            info!(token_id = token_id, "Token revoked");
        }
        result
    }

    /// Revoke all tokens for an agent.
    pub fn revoke_agent_tokens(&self, agent_id: &str) -> usize {
        let store = self.store.read().unwrap();
        let token_ids: Vec<String> = store
            .tokens_for_agent(agent_id)
            .iter()
            .map(|t| t.id.clone())
            .collect();
        drop(store);

        let mut count = 0;
        let mut store = self.store.write().unwrap();
        for id in &token_ids {
            if store.revoke(id) {
                count += 1;
            }
        }

        info!(
            agent_id = agent_id,
            revoked = count,
            "Revoked all agent tokens"
        );
        count
    }

    /// Clean up expired tokens.
    pub fn cleanup(&self) -> usize {
        let mut store = self.store.write().unwrap();
        let removed = store.cleanup_expired();
        if removed > 0 {
            debug!(removed = removed, "Cleaned up expired tokens");
        }
        removed
    }

    /// Record an audit entry.
    fn record_audit(
        &self,
        agent_id: &str,
        token_id: &str,
        path: &str,
        operation: Operation,
        decision: &PolicyDecision,
    ) {
        let entry = AuditEntry {
            timestamp: Utc::now(),
            agent_id: agent_id.to_string(),
            token_id: token_id.to_string(),
            path: path.to_string(),
            operation: format!("{}", operation),
            decision: if decision.allowed {
                "allowed".to_string()
            } else {
                "denied".to_string()
            },
            reason: Some(decision.reason.clone()),
        };

        if !decision.allowed {
            warn!(
                agent = agent_id,
                path = path,
                op = %operation,
                reason = %decision.reason,
                "Access denied"
            );
        }

        let mut log = self.audit_log.write().unwrap();
        log.push(entry);

        // Rotate if needed
        if log.len() > self.max_audit_entries {
            let drain_count = log.len() - self.max_audit_entries;
            log.drain(..drain_count);
        }
    }

    /// Get recent audit entries.
    pub fn recent_audit(&self, count: usize) -> Vec<AuditEntry> {
        let log = self.audit_log.read().unwrap();
        let start = if log.len() > count {
            log.len() - count
        } else {
            0
        };
        log[start..].to_vec()
    }

    /// Get the token store (for external use).
    pub fn token_store(&self) -> Arc<RwLock<TokenStore>> {
        Arc::clone(&self.store)
    }
}

/// Default agent policy for new/unknown agents.
impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            max_tokens: 100,
            max_ttl_secs: 3600,
            allowed_path_prefixes: vec!["/workspace".to_string()],
            denied_paths: Vec::new(),
            rate_limit_per_hour: 10000,
            current_ops: 0,
            window_start: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> PolicyEngine {
        let key = CapabilitySigner::generate_key();
        let signer = Arc::new(CapabilitySigner::new(&key));
        PolicyEngine::new(signer)
    }

    #[test]
    fn test_issue_and_evaluate() {
        let engine = test_engine();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = engine
            .issue_token("agent-001", "/workspace/*", ops, Duration::hours(1), 0)
            .unwrap();

        let decision = engine.evaluate("agent-001", "/workspace/file.txt", Operation::Read);
        assert!(decision.allowed);
    }

    #[test]
    fn test_global_deny() {
        let engine = test_engine();
        let decision = engine.evaluate("agent-001", "/etc/shadow", Operation::Read);
        assert!(!decision.allowed);
    }

    #[test]
    fn test_no_token_denied() {
        let engine = test_engine();
        let decision = engine.evaluate("agent-001", "/workspace/file.txt", Operation::Read);
        assert!(!decision.allowed);
    }

    #[test]
    fn test_revoke_token() {
        let engine = test_engine();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = engine
            .issue_token("agent-001", "/workspace/*", ops, Duration::hours(1), 0)
            .unwrap();

        // Should be allowed
        let decision = engine.evaluate("agent-001", "/workspace/file.txt", Operation::Read);
        assert!(decision.allowed);

        // Revoke
        engine.revoke_token(&token.id);

        // Should now be denied
        let decision = engine.evaluate("agent-001", "/workspace/file.txt", Operation::Read);
        assert!(!decision.allowed);
    }

    #[test]
    fn test_audit_log() {
        let engine = test_engine();
        engine.evaluate("agent-001", "/workspace/file.txt", Operation::Read);
        engine.evaluate("agent-002", "/etc/shadow", Operation::Read);

        let entries = engine.recent_audit(10);
        assert_eq!(entries.len(), 2);
    }
}
