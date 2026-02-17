// FORGE Resource Governor - Real-Time Resource Monitor
// Monitors CPU, memory, IO, and network usage for sandboxed agents.
// Reads metrics from cgroups v2 and /proc, emitting events for the governor.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

/// Resource metrics for a single agent at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceMetrics {
    /// Agent identifier.
    pub agent_id: String,
    /// Timestamp of the measurement.
    pub timestamp: DateTime<Utc>,
    /// CPU metrics.
    pub cpu: CpuMetrics,
    /// Memory metrics.
    pub memory: MemoryMetrics,
    /// IO metrics.
    pub io: IoMetrics,
    /// Network metrics.
    pub network: NetworkMetrics,
    /// Process metrics.
    pub processes: ProcessMetrics,
}

/// CPU usage metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuMetrics {
    /// Total CPU time in microseconds.
    pub usage_usec: u64,
    /// User-space CPU time.
    pub user_usec: u64,
    /// Kernel CPU time.
    pub system_usec: u64,
    /// Number of scheduling periods.
    pub nr_periods: u64,
    /// Number of times throttled.
    pub nr_throttled: u64,
    /// Total throttled time in microseconds.
    pub throttled_usec: u64,
    /// CPU utilization percentage (calculated).
    pub utilization_pct: f64,
}

/// Memory usage metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryMetrics {
    /// Current memory usage in bytes.
    pub current_bytes: u64,
    /// Memory limit in bytes.
    pub limit_bytes: u64,
    /// Peak memory usage (high watermark).
    pub peak_bytes: u64,
    /// Anonymous memory.
    pub anon_bytes: u64,
    /// File-backed memory.
    pub file_bytes: u64,
    /// Swap usage.
    pub swap_bytes: u64,
    /// Number of OOM kills.
    pub oom_kills: u64,
    /// Utilization percentage.
    pub utilization_pct: f64,
}

/// IO usage metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IoMetrics {
    /// Total read bytes.
    pub read_bytes: u64,
    /// Total written bytes.
    pub write_bytes: u64,
    /// Number of read operations.
    pub read_ops: u64,
    /// Number of write operations.
    pub write_ops: u64,
    /// IO weight.
    pub weight: u64,
}

/// Network usage metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkMetrics {
    /// Total bytes received.
    pub rx_bytes: u64,
    /// Total bytes transmitted.
    pub tx_bytes: u64,
    /// Total packets received.
    pub rx_packets: u64,
    /// Total packets transmitted.
    pub tx_packets: u64,
    /// Dropped packets.
    pub dropped: u64,
}

/// Process-level metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessMetrics {
    /// Current number of processes/threads.
    pub current: u64,
    /// Maximum allowed.
    pub limit: u64,
    /// Utilization percentage.
    pub utilization_pct: f64,
}

/// Alert severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

/// A resource alert triggered by threshold crossing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAlert {
    pub agent_id: String,
    pub timestamp: DateTime<Utc>,
    pub severity: AlertSeverity,
    pub resource: String,
    pub message: String,
    pub value: f64,
    pub threshold: f64,
}

/// Alert thresholds for monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertThresholds {
    /// CPU utilization warning threshold (%).
    pub cpu_warning: f64,
    /// CPU utilization critical threshold (%).
    pub cpu_critical: f64,
    /// Memory utilization warning threshold (%).
    pub memory_warning: f64,
    /// Memory utilization critical threshold (%).
    pub memory_critical: f64,
    /// PID utilization warning threshold (%).
    pub pids_warning: f64,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_warning: 80.0,
            cpu_critical: 95.0,
            memory_warning: 75.0,
            memory_critical: 90.0,
            pids_warning: 80.0,
        }
    }
}

/// The resource monitor periodically collects metrics from cgroups.
pub struct ResourceMonitor {
    /// cgroup root path.
    cgroup_root: PathBuf,
    /// Per-agent previous metrics for calculating deltas.
    previous: HashMap<String, ResourceMetrics>,
    /// Alert thresholds.
    thresholds: AlertThresholds,
    /// Pending alerts.
    alerts: Vec<ResourceAlert>,
    /// Maximum alerts to retain.
    max_alerts: usize,
    /// Monitoring interval.
    interval: Duration,
    /// Last collection time per agent.
    last_collection: HashMap<String, Instant>,
}

impl ResourceMonitor {
    /// Create a new resource monitor.
    pub fn new(cgroup_root: PathBuf, interval: Duration) -> Self {
        Self {
            cgroup_root,
            previous: HashMap::new(),
            thresholds: AlertThresholds::default(),
            alerts: Vec::new(),
            max_alerts: 10000,
            interval,
            last_collection: HashMap::new(),
        }
    }

    /// Set custom alert thresholds.
    pub fn set_thresholds(&mut self, thresholds: AlertThresholds) {
        self.thresholds = thresholds;
    }

    /// Collect metrics for a specific agent.
    pub fn collect(&mut self, agent_id: &str) -> Option<ResourceMetrics> {
        let cgroup_path = self.cgroup_root.join("forge").join(agent_id);

        if !cgroup_path.exists() {
            debug!(agent_id = agent_id, "cgroup path not found");
            return None;
        }

        let cpu = self.read_cpu_metrics(&cgroup_path, agent_id);
        let memory = self.read_memory_metrics(&cgroup_path);
        let io = self.read_io_metrics(&cgroup_path);
        let processes = self.read_process_metrics(&cgroup_path);

        let metrics = ResourceMetrics {
            agent_id: agent_id.to_string(),
            timestamp: Utc::now(),
            cpu,
            memory,
            io,
            network: NetworkMetrics::default(), // Network stats come from netns
            processes,
        };

        // Check thresholds and generate alerts
        self.check_thresholds(agent_id, &metrics);

        // Store for next delta calculation
        self.previous.insert(agent_id.to_string(), metrics.clone());
        self.last_collection
            .insert(agent_id.to_string(), Instant::now());

        Some(metrics)
    }

    /// Collect metrics for all known agents.
    pub fn collect_all(&mut self) -> Vec<ResourceMetrics> {
        let forge_path = self.cgroup_root.join("forge");
        if !forge_path.exists() {
            return Vec::new();
        }

        let mut metrics = Vec::new();
        if let Ok(entries) = fs::read_dir(&forge_path) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    if let Some(name) = entry.file_name().to_str() {
                        if let Some(m) = self.collect(name) {
                            metrics.push(m);
                        }
                    }
                }
            }
        }

        metrics
    }

    /// Read CPU metrics from cgroup v2.
    fn read_cpu_metrics(&self, cgroup_path: &Path, agent_id: &str) -> CpuMetrics {
        let mut metrics = CpuMetrics::default();

        // Read cpu.stat
        if let Ok(content) = fs::read_to_string(cgroup_path.join("cpu.stat")) {
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() != 2 {
                    continue;
                }
                match parts[0] {
                    "usage_usec" => metrics.usage_usec = parts[1].parse().unwrap_or(0),
                    "user_usec" => metrics.user_usec = parts[1].parse().unwrap_or(0),
                    "system_usec" => metrics.system_usec = parts[1].parse().unwrap_or(0),
                    "nr_periods" => metrics.nr_periods = parts[1].parse().unwrap_or(0),
                    "nr_throttled" => metrics.nr_throttled = parts[1].parse().unwrap_or(0),
                    "throttled_usec" => metrics.throttled_usec = parts[1].parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        // Calculate utilization from delta
        if let Some(prev) = self.previous.get(agent_id) {
            let elapsed = self
                .last_collection
                .get(agent_id)
                .map(|t| t.elapsed().as_micros() as u64)
                .unwrap_or(1_000_000);

            if elapsed > 0 {
                let cpu_delta = metrics.usage_usec.saturating_sub(prev.cpu.usage_usec);
                metrics.utilization_pct = (cpu_delta as f64 / elapsed as f64) * 100.0;
            }
        }

        metrics
    }

    /// Read memory metrics from cgroup v2.
    fn read_memory_metrics(&self, cgroup_path: &Path) -> MemoryMetrics {
        let mut metrics = MemoryMetrics::default();

        // memory.current
        if let Ok(content) = fs::read_to_string(cgroup_path.join("memory.current")) {
            metrics.current_bytes = content.trim().parse().unwrap_or(0);
        }

        // memory.max
        if let Ok(content) = fs::read_to_string(cgroup_path.join("memory.max")) {
            let trimmed = content.trim();
            if trimmed != "max" {
                metrics.limit_bytes = trimmed.parse().unwrap_or(0);
            }
        }

        // memory.peak (if available)
        if let Ok(content) = fs::read_to_string(cgroup_path.join("memory.peak")) {
            metrics.peak_bytes = content.trim().parse().unwrap_or(0);
        }

        // memory.swap.current
        if let Ok(content) = fs::read_to_string(cgroup_path.join("memory.swap.current")) {
            metrics.swap_bytes = content.trim().parse().unwrap_or(0);
        }

        // memory.stat for detailed breakdown
        if let Ok(content) = fs::read_to_string(cgroup_path.join("memory.stat")) {
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() != 2 {
                    continue;
                }
                match parts[0] {
                    "anon" => metrics.anon_bytes = parts[1].parse().unwrap_or(0),
                    "file" => metrics.file_bytes = parts[1].parse().unwrap_or(0),
                    "oom_kill" => metrics.oom_kills = parts[1].parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        // Calculate utilization
        if metrics.limit_bytes > 0 {
            metrics.utilization_pct =
                (metrics.current_bytes as f64 / metrics.limit_bytes as f64) * 100.0;
        }

        metrics
    }

    /// Read IO metrics from cgroup v2.
    fn read_io_metrics(&self, cgroup_path: &Path) -> IoMetrics {
        let mut metrics = IoMetrics::default();

        // io.stat
        if let Ok(content) = fs::read_to_string(cgroup_path.join("io.stat")) {
            for line in content.lines() {
                for part in line.split_whitespace() {
                    if let Some(val) = part.strip_prefix("rbytes=") {
                        metrics.read_bytes += val.parse::<u64>().unwrap_or(0);
                    } else if let Some(val) = part.strip_prefix("wbytes=") {
                        metrics.write_bytes += val.parse::<u64>().unwrap_or(0);
                    } else if let Some(val) = part.strip_prefix("rios=") {
                        metrics.read_ops += val.parse::<u64>().unwrap_or(0);
                    } else if let Some(val) = part.strip_prefix("wios=") {
                        metrics.write_ops += val.parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }

        metrics
    }

    /// Read process metrics from cgroup v2.
    fn read_process_metrics(&self, cgroup_path: &Path) -> ProcessMetrics {
        let mut metrics = ProcessMetrics::default();

        // pids.current
        if let Ok(content) = fs::read_to_string(cgroup_path.join("pids.current")) {
            metrics.current = content.trim().parse().unwrap_or(0);
        }

        // pids.max
        if let Ok(content) = fs::read_to_string(cgroup_path.join("pids.max")) {
            let trimmed = content.trim();
            if trimmed != "max" {
                metrics.limit = trimmed.parse().unwrap_or(0);
            }
        }

        if metrics.limit > 0 {
            metrics.utilization_pct = (metrics.current as f64 / metrics.limit as f64) * 100.0;
        }

        metrics
    }

    /// Check metrics against thresholds and generate alerts.
    fn check_thresholds(&mut self, agent_id: &str, metrics: &ResourceMetrics) {
        // CPU alerts
        if metrics.cpu.utilization_pct >= self.thresholds.cpu_critical {
            self.emit_alert(agent_id, AlertSeverity::Critical, "cpu",
                &format!("CPU utilization at {:.1}%", metrics.cpu.utilization_pct),
                metrics.cpu.utilization_pct, self.thresholds.cpu_critical);
        } else if metrics.cpu.utilization_pct >= self.thresholds.cpu_warning {
            self.emit_alert(agent_id, AlertSeverity::Warning, "cpu",
                &format!("CPU utilization at {:.1}%", metrics.cpu.utilization_pct),
                metrics.cpu.utilization_pct, self.thresholds.cpu_warning);
        }

        // Memory alerts
        if metrics.memory.utilization_pct >= self.thresholds.memory_critical {
            self.emit_alert(agent_id, AlertSeverity::Critical, "memory",
                &format!("Memory utilization at {:.1}% ({} MB / {} MB)",
                    metrics.memory.utilization_pct,
                    metrics.memory.current_bytes / (1024 * 1024),
                    metrics.memory.limit_bytes / (1024 * 1024)),
                metrics.memory.utilization_pct, self.thresholds.memory_critical);
        } else if metrics.memory.utilization_pct >= self.thresholds.memory_warning {
            self.emit_alert(agent_id, AlertSeverity::Warning, "memory",
                &format!("Memory utilization at {:.1}%", metrics.memory.utilization_pct),
                metrics.memory.utilization_pct, self.thresholds.memory_warning);
        }

        // PID alerts
        if metrics.processes.utilization_pct >= self.thresholds.pids_warning {
            self.emit_alert(agent_id, AlertSeverity::Warning, "pids",
                &format!("PID utilization at {:.1}% ({}/{})",
                    metrics.processes.utilization_pct,
                    metrics.processes.current, metrics.processes.limit),
                metrics.processes.utilization_pct, self.thresholds.pids_warning);
        }

        // OOM kill alert
        if metrics.memory.oom_kills > 0 {
            self.emit_alert(agent_id, AlertSeverity::Critical, "oom",
                &format!("{} OOM kills detected", metrics.memory.oom_kills),
                metrics.memory.oom_kills as f64, 0.0);
        }
    }

    /// Emit a resource alert.
    fn emit_alert(
        &mut self,
        agent_id: &str,
        severity: AlertSeverity,
        resource: &str,
        message: &str,
        value: f64,
        threshold: f64,
    ) {
        let alert = ResourceAlert {
            agent_id: agent_id.to_string(),
            timestamp: Utc::now(),
            severity,
            resource: resource.to_string(),
            message: message.to_string(),
            value,
            threshold,
        };

        match severity {
            AlertSeverity::Critical => warn!(
                agent_id = agent_id,
                resource = resource,
                message = message,
                "CRITICAL resource alert"
            ),
            AlertSeverity::Warning => warn!(
                agent_id = agent_id,
                resource = resource,
                message = message,
                "Resource warning"
            ),
            AlertSeverity::Info => debug!(
                agent_id = agent_id,
                resource = resource,
                message = message,
                "Resource info"
            ),
        }

        self.alerts.push(alert);
        if self.alerts.len() > self.max_alerts {
            self.alerts.remove(0);
        }
    }

    /// Get recent alerts.
    pub fn recent_alerts(&self, count: usize) -> &[ResourceAlert] {
        let start = if self.alerts.len() > count {
            self.alerts.len() - count
        } else {
            0
        };
        &self.alerts[start..]
    }

    /// Get alerts for a specific agent.
    pub fn agent_alerts(&self, agent_id: &str) -> Vec<&ResourceAlert> {
        self.alerts
            .iter()
            .filter(|a| a.agent_id == agent_id)
            .collect()
    }

    /// Clear all alerts.
    pub fn clear_alerts(&mut self) {
        self.alerts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_thresholds() {
        let thresholds = AlertThresholds::default();
        assert_eq!(thresholds.cpu_warning, 80.0);
        assert_eq!(thresholds.memory_critical, 90.0);
    }

    #[test]
    fn test_monitor_creation() {
        let monitor = ResourceMonitor::new(
            PathBuf::from("/sys/fs/cgroup"),
            Duration::from_secs(1),
        );
        assert!(monitor.alerts.is_empty());
    }
}
