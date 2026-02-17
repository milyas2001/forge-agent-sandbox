// FORGE Sandbox - Configuration
// Defines all configuration structures for sandbox runtime, cgroups, seccomp, and networking.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Top-level FORGE sandbox configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeConfig {
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub capability_fs: Option<CapabilityFsConfig>,
    #[serde(default)]
    pub network: Option<NetworkConfig>,
    #[serde(default)]
    pub resources: Option<ResourceConfig>,
}

/// Sandbox runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Path to the root filesystem for the sandbox.
    pub rootfs: PathBuf,

    /// Hostname for the sandboxed environment.
    #[serde(default = "default_hostname")]
    pub hostname: String,

    /// Working directory inside the sandbox.
    #[serde(default = "default_workdir")]
    pub workdir: String,

    /// Command to execute inside the sandbox.
    #[serde(default)]
    pub command: Vec<String>,

    /// Environment variables to set inside the sandbox.
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// UID mapping for user namespace.
    #[serde(default = "default_uid")]
    pub uid: u32,

    /// GID mapping for user namespace.
    #[serde(default = "default_gid")]
    pub gid: u32,

    /// Namespace configuration.
    #[serde(default)]
    pub namespaces: NamespaceConfig,

    /// cgroup configuration.
    #[serde(default)]
    pub cgroup: CgroupConfig,

    /// seccomp-BPF configuration.
    #[serde(default)]
    pub seccomp: SeccompConfig,

    /// Bind mounts: host_path -> container_path.
    #[serde(default)]
    pub mounts: Vec<MountEntry>,

    /// Read-only rootfs.
    #[serde(default = "default_true")]
    pub readonly_rootfs: bool,
}

/// Individual mount entry for bind mounts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountEntry {
    pub source: PathBuf,
    pub destination: String,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default = "default_bind")]
    pub mount_type: String,
}

/// Namespace configuration -- which Linux namespaces to create.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceConfig {
    #[serde(default = "default_true")]
    pub mount: bool,
    #[serde(default = "default_true")]
    pub pid: bool,
    #[serde(default = "default_true")]
    pub net: bool,
    #[serde(default = "default_true")]
    pub user: bool,
    #[serde(default = "default_true")]
    pub uts: bool,
    #[serde(default = "default_true")]
    pub ipc: bool,
    #[serde(default)]
    pub cgroup: bool,
}

/// cgroups v2 resource limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CgroupConfig {
    /// Memory limit (e.g., "512M", "1G").
    #[serde(default = "default_memory_limit")]
    pub memory_limit: String,

    /// Memory + swap limit.
    #[serde(default)]
    pub memory_swap_limit: Option<String>,

    /// CPU quota in microseconds per period.
    #[serde(default = "default_cpu_quota")]
    pub cpu_quota: u64,

    /// CPU period in microseconds.
    #[serde(default = "default_cpu_period")]
    pub cpu_period: u64,

    /// CPU shares (weight) for proportional scheduling.
    #[serde(default = "default_cpu_shares")]
    pub cpu_shares: u64,

    /// Maximum number of PIDs.
    #[serde(default = "default_pids_max")]
    pub pids_max: u64,

    /// IO weight (1-10000).
    #[serde(default = "default_io_weight")]
    pub io_weight: u64,

    /// IO read bytes per second limit.
    #[serde(default)]
    pub io_read_bps: Option<u64>,

    /// IO write bytes per second limit.
    #[serde(default)]
    pub io_write_bps: Option<u64>,

    /// Enable OOM killer.
    #[serde(default = "default_true")]
    pub oom_kill: bool,
}

/// seccomp-BPF configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompConfig {
    /// seccomp profile name: "ai-agent", "minimal", "default", or "custom".
    #[serde(default = "default_seccomp_profile")]
    pub profile: String,

    /// Whether to enable seccomp filtering.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Log policy violations instead of killing.
    #[serde(default)]
    pub log_violations: bool,

    /// Additional syscalls to allow beyond the profile.
    #[serde(default)]
    pub additional_allowed: Vec<String>,

    /// Syscalls to explicitly deny (overrides profile allows).
    #[serde(default)]
    pub explicit_deny: Vec<String>,
}

/// Capability-based filesystem configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityFsConfig {
    /// Mount point inside the sandbox.
    pub mount_point: String,

    /// Path to the HMAC signing key.
    pub signing_key_path: PathBuf,

    /// Default TTL for capability tokens.
    #[serde(default = "default_ttl")]
    pub default_ttl: String,
}

/// Network firewall configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Default policy: "allow" or "deny".
    #[serde(default = "default_deny")]
    pub default_policy: String,

    /// Allowed API endpoints.
    #[serde(default)]
    pub allowed_endpoints: Vec<EndpointRule>,

    /// Denied endpoints (processed before allow).
    #[serde(default)]
    pub denied_endpoints: Vec<EndpointRule>,

    /// Maximum outbound bandwidth in bytes/sec.
    #[serde(default)]
    pub max_bandwidth: Option<u64>,
}

/// Network endpoint access rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRule {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
}

/// Resource governor configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceConfig {
    /// Total compute budget (abstract units).
    #[serde(default = "default_budget")]
    pub compute_budget: u64,

    /// Budget period.
    #[serde(default = "default_budget_period")]
    pub budget_period: String,

    /// Burst allowance multiplier.
    #[serde(default = "default_burst")]
    pub burst_allowance: f64,
}

// --- Default value functions ---

fn default_hostname() -> String {
    "forge-sandbox".to_string()
}

fn default_workdir() -> String {
    "/".to_string()
}

fn default_uid() -> u32 {
    65534 // nobody
}

fn default_gid() -> u32 {
    65534 // nogroup
}

fn default_true() -> bool {
    true
}

fn default_bind() -> String {
    "bind".to_string()
}

fn default_memory_limit() -> String {
    "512M".to_string()
}

fn default_cpu_quota() -> u64 {
    100_000 // 100ms = 1 full CPU
}

fn default_cpu_period() -> u64 {
    100_000 // 100ms
}

fn default_cpu_shares() -> u64 {
    1024
}

fn default_pids_max() -> u64 {
    64
}

fn default_io_weight() -> u64 {
    100
}

fn default_seccomp_profile() -> String {
    "ai-agent".to_string()
}

fn default_ttl() -> String {
    "1h".to_string()
}

fn default_deny() -> String {
    "deny".to_string()
}

fn default_budget() -> u64 {
    1000
}

fn default_budget_period() -> String {
    "1h".to_string()
}

fn default_burst() -> f64 {
    1.5
}

impl Default for NamespaceConfig {
    fn default() -> Self {
        Self {
            mount: true,
            pid: true,
            net: true,
            user: true,
            uts: true,
            ipc: true,
            cgroup: false,
        }
    }
}

impl Default for CgroupConfig {
    fn default() -> Self {
        Self {
            memory_limit: default_memory_limit(),
            memory_swap_limit: None,
            cpu_quota: default_cpu_quota(),
            cpu_period: default_cpu_period(),
            cpu_shares: default_cpu_shares(),
            pids_max: default_pids_max(),
            io_weight: default_io_weight(),
            io_read_bps: None,
            io_write_bps: None,
            oom_kill: true,
        }
    }
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            profile: default_seccomp_profile(),
            enabled: true,
            log_violations: false,
            additional_allowed: Vec::new(),
            explicit_deny: Vec::new(),
        }
    }
}

/// Parse a human-readable memory string like "512M" or "1G" into bytes.
pub fn parse_memory_limit(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    if s == "max" || s == "unlimited" {
        return Ok(u64::MAX);
    }

    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('G') {
        (n, 1024 * 1024 * 1024u64)
    } else if let Some(n) = s.strip_suffix('M') {
        (n, 1024 * 1024u64)
    } else if let Some(n) = s.strip_suffix('K') {
        (n, 1024u64)
    } else if let Some(n) = s.strip_suffix('B') {
        (n, 1u64)
    } else {
        (s, 1u64)
    };

    let num: u64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid memory limit: {}", s))?;

    Ok(num * multiplier)
}

/// Parse a duration string like "1h", "30m", "60s" into seconds.
pub fn parse_duration_secs(s: &str) -> anyhow::Result<u64> {
    let s = s.trim();
    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else {
        (s, 1u64)
    };

    let num: u64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid duration: {}", s))?;

    Ok(num * multiplier)
}

/// Load configuration from a TOML file.
pub fn load_config(path: &std::path::Path) -> anyhow::Result<ForgeConfig> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Failed to read config file {:?}: {}", path, e))?;
    let config: ForgeConfig = toml::from_str(&content)
        .map_err(|e| anyhow::anyhow!("Failed to parse config file {:?}: {}", path, e))?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_memory_limit() {
        assert_eq!(parse_memory_limit("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_memory_limit("1G").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_memory_limit("4096K").unwrap(), 4096 * 1024);
        assert_eq!(parse_memory_limit("1024B").unwrap(), 1024);
        assert_eq!(parse_memory_limit("max").unwrap(), u64::MAX);
    }

    #[test]
    fn test_parse_duration_secs() {
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("60s").unwrap(), 60);
    }
}
