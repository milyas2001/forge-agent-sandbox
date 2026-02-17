// FORGE Capability-FS - Capability Token Implementation
// Implements HMAC-SHA256 signed capability tokens with file path patterns,
// permitted operations, and expiry times. Tokens are unforgeable and time-bounded.

use chrono::{DateTime, Duration, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use tracing::{debug, warn};

/// Operations that can be granted via a capability token.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Read,
    Write,
    Create,
    Delete,
    List,
    Execute,
    Stat,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operation::Read => write!(f, "read"),
            Operation::Write => write!(f, "write"),
            Operation::Create => write!(f, "create"),
            Operation::Delete => write!(f, "delete"),
            Operation::List => write!(f, "list"),
            Operation::Execute => write!(f, "execute"),
            Operation::Stat => write!(f, "stat"),
        }
    }
}

/// A capability token granting time-bounded access to filesystem resources.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    /// Unique token identifier.
    pub id: String,

    /// Agent or principal this token was issued to.
    pub agent_id: String,

    /// File path pattern (supports glob-like patterns).
    /// Examples: "/workspace/data/*", "/workspace/models/**", "/workspace/output/result.json"
    pub path_pattern: String,

    /// Set of permitted operations.
    pub operations: HashSet<Operation>,

    /// Token creation timestamp.
    pub issued_at: DateTime<Utc>,

    /// Token expiry timestamp.
    pub expires_at: DateTime<Utc>,

    /// Maximum number of uses (0 = unlimited).
    pub max_uses: u64,

    /// Current use count.
    pub use_count: u64,

    /// HMAC-SHA256 signature over the token fields.
    pub signature: String,

    /// Whether this token has been revoked.
    #[serde(default)]
    pub revoked: bool,
}

/// The signing context for creating and verifying capability tokens.
pub struct CapabilitySigner {
    /// HMAC signing key.
    key: hmac::Key,
}

impl CapabilitySigner {
    /// Create a new signer from raw key bytes.
    pub fn new(key_bytes: &[u8]) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
        Self { key }
    }

    /// Create a signer from a hex-encoded key string.
    pub fn from_hex(hex_key: &str) -> anyhow::Result<Self> {
        let key_bytes = hex::decode(hex_key)
            .map_err(|e| anyhow::anyhow!("Invalid hex key: {}", e))?;
        Ok(Self::new(&key_bytes))
    }

    /// Generate a random 256-bit signing key.
    pub fn generate_key() -> Vec<u8> {
        use ring::rand::{SecureRandom, SystemRandom};
        let rng = SystemRandom::new();
        let mut key = vec![0u8; 32];
        rng.fill(&mut key).expect("Failed to generate random key");
        key
    }

    /// Issue a new capability token.
    pub fn issue(
        &self,
        agent_id: &str,
        path_pattern: &str,
        operations: HashSet<Operation>,
        ttl: Duration,
        max_uses: u64,
    ) -> CapabilityToken {
        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();

        let mut token = CapabilityToken {
            id: id.clone(),
            agent_id: agent_id.to_string(),
            path_pattern: path_pattern.to_string(),
            operations,
            issued_at: now,
            expires_at: now + ttl,
            max_uses,
            use_count: 0,
            signature: String::new(),
            revoked: false,
        };

        // Compute signature over all security-relevant fields
        let sig = self.sign(&token);
        token.signature = hex::encode(sig.as_ref());

        debug!(
            token_id = %id,
            agent_id = agent_id,
            path = path_pattern,
            ops = ?token.operations,
            expires = %token.expires_at,
            "Issued capability token"
        );

        token
    }

    /// Compute the HMAC-SHA256 signature for a token.
    fn sign(&self, token: &CapabilityToken) -> hmac::Tag {
        let message = self.signing_message(token);
        hmac::sign(&self.key, message.as_bytes())
    }

    /// Verify a token's signature and validity.
    pub fn verify(&self, token: &CapabilityToken) -> CapabilityVerification {
        // Check revocation
        if token.revoked {
            return CapabilityVerification::Revoked;
        }

        // Check expiry
        if Utc::now() > token.expires_at {
            return CapabilityVerification::Expired;
        }

        // Check use count
        if token.max_uses > 0 && token.use_count >= token.max_uses {
            return CapabilityVerification::UseLimitExceeded;
        }

        // Verify HMAC signature
        let message = self.signing_message(token);
        let sig_bytes = match hex::decode(&token.signature) {
            Ok(b) => b,
            Err(_) => return CapabilityVerification::InvalidSignature,
        };

        match hmac::verify(&self.key, message.as_bytes(), &sig_bytes) {
            Ok(_) => CapabilityVerification::Valid,
            Err(_) => CapabilityVerification::InvalidSignature,
        }
    }

    /// Check if a token grants access for a specific path and operation.
    pub fn check_access(
        &self,
        token: &CapabilityToken,
        path: &str,
        operation: Operation,
    ) -> AccessDecision {
        // First verify the token itself
        let verification = self.verify(token);
        if verification != CapabilityVerification::Valid {
            return AccessDecision::Denied(format!("Token verification failed: {:?}", verification));
        }

        // Check if the operation is permitted
        if !token.operations.contains(&operation) {
            return AccessDecision::Denied(format!(
                "Operation {:?} not permitted by token",
                operation
            ));
        }

        // Check if the path matches the pattern
        if !path_matches_pattern(path, &token.path_pattern) {
            return AccessDecision::Denied(format!(
                "Path '{}' does not match pattern '{}'",
                path, token.path_pattern
            ));
        }

        AccessDecision::Allowed
    }

    /// Construct the canonical message string for signing.
    fn signing_message(&self, token: &CapabilityToken) -> String {
        let mut ops: Vec<String> = token.operations.iter().map(|o| o.to_string()).collect();
        ops.sort();

        format!(
            "forge-cap:v1:{}:{}:{}:{}:{}:{}:{}",
            token.id,
            token.agent_id,
            token.path_pattern,
            ops.join(","),
            token.issued_at.timestamp(),
            token.expires_at.timestamp(),
            token.max_uses,
        )
    }
}

/// Result of token verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityVerification {
    Valid,
    Expired,
    InvalidSignature,
    Revoked,
    UseLimitExceeded,
}

/// Result of an access check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    Allowed,
    Denied(String),
}

impl AccessDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, AccessDecision::Allowed)
    }
}

/// Match a file path against a glob-like pattern.
/// Supports:
///   - `*` matches any sequence of non-`/` characters
///   - `**` matches any sequence of characters including `/`
///   - Literal characters match exactly
pub fn path_matches_pattern(path: &str, pattern: &str) -> bool {
    let pattern = pattern.trim_end_matches('/');
    let path = path.trim_end_matches('/');

    // Handle exact match
    if pattern == path {
        return true;
    }

    // Convert pattern to a simple regex-like matcher
    let parts: Vec<&str> = pattern.split("**").collect();

    if parts.len() == 1 {
        // No ** in pattern -- use simple glob matching
        return simple_glob_match(path, pattern);
    }

    // Handle ** (recursive) matching
    if parts.len() == 2 {
        let prefix = parts[0].trim_end_matches('/');
        let suffix = parts[1].trim_start_matches('/');

        if suffix.is_empty() {
            // Pattern like "/workspace/**" -- matches everything under prefix
            return path.starts_with(prefix);
        }

        // Pattern like "/workspace/**/file.txt"
        if path.starts_with(prefix) && path.ends_with(suffix) {
            return true;
        }
    }

    false
}

/// Simple glob matching (only `*` for single-level wildcard).
fn simple_glob_match(path: &str, pattern: &str) -> bool {
    if !pattern.contains('*') {
        return path == pattern;
    }

    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() != 2 {
        // Multiple wildcards -- fall back to prefix/suffix check
        return path.starts_with(parts[0]);
    }

    let prefix = parts[0];
    let suffix = parts[1];

    if !path.starts_with(prefix) || !path.ends_with(suffix) {
        return false;
    }

    // Ensure the wildcard doesn't match across directory boundaries
    let middle = &path[prefix.len()..path.len() - suffix.len()];
    !middle.contains('/')
}

/// Token store for managing issued tokens.
#[derive(Debug, Default)]
pub struct TokenStore {
    tokens: std::collections::HashMap<String, CapabilityToken>,
}

impl TokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a token.
    pub fn insert(&mut self, token: CapabilityToken) {
        self.tokens.insert(token.id.clone(), token);
    }

    /// Look up a token by ID.
    pub fn get(&self, id: &str) -> Option<&CapabilityToken> {
        self.tokens.get(id)
    }

    /// Get a mutable reference to a token.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut CapabilityToken> {
        self.tokens.get_mut(id)
    }

    /// Revoke a token by ID.
    pub fn revoke(&mut self, id: &str) -> bool {
        if let Some(token) = self.tokens.get_mut(id) {
            token.revoked = true;
            true
        } else {
            false
        }
    }

    /// Increment the use count of a token.
    pub fn record_use(&mut self, id: &str) {
        if let Some(token) = self.tokens.get_mut(id) {
            token.use_count += 1;
        }
    }

    /// Remove expired tokens.
    pub fn cleanup_expired(&mut self) -> usize {
        let now = Utc::now();
        let before = self.tokens.len();
        self.tokens.retain(|_, t| t.expires_at > now);
        before - self.tokens.len()
    }

    /// Find all tokens for a given agent.
    pub fn tokens_for_agent(&self, agent_id: &str) -> Vec<&CapabilityToken> {
        self.tokens
            .values()
            .filter(|t| t.agent_id == agent_id)
            .collect()
    }

    /// Total number of stored tokens.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer() -> CapabilitySigner {
        let key = CapabilitySigner::generate_key();
        CapabilitySigner::new(&key)
    }

    #[test]
    fn test_issue_and_verify() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);
        ops.insert(Operation::Write);

        let token = signer.issue("agent-001", "/workspace/data/*", ops, Duration::hours(1), 0);

        assert_eq!(signer.verify(&token), CapabilityVerification::Valid);
        assert!(!token.signature.is_empty());
    }

    #[test]
    fn test_expired_token() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = signer.issue(
            "agent-001",
            "/workspace/*",
            ops,
            Duration::seconds(-1), // Already expired
            0,
        );

        assert_eq!(signer.verify(&token), CapabilityVerification::Expired);
    }

    #[test]
    fn test_tampered_signature() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let mut token = signer.issue("agent-001", "/workspace/*", ops, Duration::hours(1), 0);
        token.signature = "deadbeef".to_string();

        assert_eq!(
            signer.verify(&token),
            CapabilityVerification::InvalidSignature
        );
    }

    #[test]
    fn test_access_check_allowed() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = signer.issue("agent-001", "/workspace/data/*", ops, Duration::hours(1), 0);

        let decision = signer.check_access(&token, "/workspace/data/file.txt", Operation::Read);
        assert!(decision.is_allowed());
    }

    #[test]
    fn test_access_check_wrong_operation() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = signer.issue("agent-001", "/workspace/*", ops, Duration::hours(1), 0);

        let decision = signer.check_access(&token, "/workspace/file.txt", Operation::Write);
        assert!(!decision.is_allowed());
    }

    #[test]
    fn test_access_check_wrong_path() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let token = signer.issue("agent-001", "/workspace/data/*", ops, Duration::hours(1), 0);

        let decision = signer.check_access(&token, "/etc/passwd", Operation::Read);
        assert!(!decision.is_allowed());
    }

    #[test]
    fn test_path_matching() {
        // Exact match
        assert!(path_matches_pattern("/workspace/file.txt", "/workspace/file.txt"));

        // Single-level wildcard
        assert!(path_matches_pattern("/workspace/data.csv", "/workspace/*"));
        assert!(!path_matches_pattern("/workspace/sub/data.csv", "/workspace/*"));

        // Recursive wildcard
        assert!(path_matches_pattern("/workspace/a/b/c/file.txt", "/workspace/**"));
        assert!(path_matches_pattern("/workspace/file.txt", "/workspace/**"));

        // No match
        assert!(!path_matches_pattern("/etc/passwd", "/workspace/**"));
    }

    #[test]
    fn test_use_limit() {
        let signer = test_signer();
        let mut ops = HashSet::new();
        ops.insert(Operation::Read);

        let mut token = signer.issue("agent-001", "/workspace/*", ops, Duration::hours(1), 3);
        token.use_count = 3;

        assert_eq!(
            signer.verify(&token),
            CapabilityVerification::UseLimitExceeded
        );
    }

    #[test]
    fn test_token_store() {
        let signer = test_signer();
        let mut store = TokenStore::new();

        let mut ops = HashSet::new();
        ops.insert(Operation::Read);
        let token = signer.issue("agent-001", "/workspace/*", ops, Duration::hours(1), 0);
        let id = token.id.clone();

        store.insert(token);
        assert_eq!(store.len(), 1);
        assert!(store.get(&id).is_some());

        store.revoke(&id);
        assert!(store.get(&id).unwrap().revoked);
    }
}
