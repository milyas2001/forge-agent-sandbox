// FORGE Resource Governor - CPU/Memory/IO Rate Limiting
// Central governor that orchestrates resource monitoring, budget enforcement,
// and rate limiting across all sandboxed AI agents.

use crate::budget::{BudgetManager, BudgetStatus, ResourceUsage};
use crate::monitor::{ResourceMetrics, ResourceMonitor};
use anyhow::Result;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{debug, error, info, warn};

/// Governor action taken in response to resource violations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernorAction {
    /// No action needed.
    None,
    /// Throttle the agent (reduce CPU quota).
    Throttle { cpu_quota_pct: u32 },
    /// Freeze the agent's cgroup.
    Freeze,
    /// Kill the agent's processes.
    Kill,
    /// Warning only (log but don't act).
    Warn { message: String },
}

/// Per-agent rate limiter configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Maximum CPU utilization percentage.
    pub max_cpu_pct: f64,
    /// Maximum memory utilization percentage.
    pub max_memory_pct: f64,
    /// Maximum IO operations per second.
    pub max_iops: u64,
    /// Maximum network bandwidth in bytes/sec.
    pub max_bandwidth: u64,
    /// Action to take on CPU violation.
    pub cpu_violation_action: GovernorAction,
    /// Action to take on memory violation.
    pub memory_violation_action: GovernorAction,
    /// Number of violations before escalation.
    pub violation_threshold: u32,
    /// Cooldown period between actions (seconds).
    pub cooldown_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_cpu_pct: 100.0,
            max_memory_pct: 95.0,
            max_iops: 10000,
            max_bandwidth: 100 * 1024 * 1024, // 100 MB/s
            cpu_violation_action: GovernorAction::Throttle { cpu_quota_pct: 50 },
            memory_violation_action: GovernorAction::Warn {
                message: "Memory usage high".to_string(),
            },
            violation_threshold: 3,
            cooldown_secs: 30,
        }
    }
}

/// Per-agent governor state.
#[derive(Debug)]
struct AgentState {
    /// Agent identifier.
    agent_id: String,
    /// Rate limit configuration.
    rate_config: RateLimitConfig,
    /// Current violation count.
    violation_count: u32,
    /// Last action timestamp.
    last_action: Option<chrono::DateTime<Utc>>,
    /// Current governor action in effect.
    current_action: GovernorAction,
    /// History of actions taken.
    action_history: Vec<ActionRecord>,
}

/// Record of a governor action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub timestamp: chrono::DateTime<Utc>,
    pub agent_id: String,
    pub action: GovernorAction,
    pub reason: String,
    pub metrics_snapshot: Option<MetricsSnapshot>,
}

/// Simplified metrics snapshot for action records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub cpu_pct: f64,
    pub memory_pct: f64,
    pub memory_bytes: u64,
    pub pids: u64,
}

/// The resource governor manages rate limiting and budget enforcement.
pub struct Governor {
    /// Resource monitor for collecting metrics.
    monitor: ResourceMonitor,
    /// Budget manager for compute budget tracking.
    budget_manager: BudgetManager,
    /// Per-agent state.
    agents: HashMap<String, AgentState>,
    /// Global rate limit defaults.
    default_rate_config: RateLimitConfig,
    /// Whether the governor is in dry-run mode.
    dry_run: bool,
    /// Action history (across all agents).
    global_history: Vec<ActionRecord>,
    /// Maximum history entries.
    max_history: usize,
}

impl Governor {
    /// Create a new resource governor.
    pub fn new(cgroup_root: PathBuf) -> Self {
        Self {
            monitor: ResourceMonitor::new(
                cgroup_root,
                std::time::Duration::from_secs(1),
            ),
            budget_manager: BudgetManager::new(),
            agents: HashMap::new(),
            default_rate_config: RateLimitConfig::default(),
            dry_run: false,
            global_history: Vec::new(),
            max_history: 10000,
        }
    }

    /// Set dry-run mode (log actions but don't enforce).
    pub fn set_dry_run(&mut self, enabled: bool) {
        self.dry_run = enabled;
        info!(dry_run = enabled, "Governor dry-run mode");
    }

    /// Register an agent with the governor.
    pub fn register_agent(
        &mut self,
        agent_id: &str,
        rate_config: Option<RateLimitConfig>,
        budget: f64,
        budget_period: Duration,
    ) {
        let config = rate_config.unwrap_or_else(|| self.default_rate_config.clone());

        self.agents.insert(
            agent_id.to_string(),
            AgentState {
                agent_id: agent_id.to_string(),
                rate_config: config,
                violation_count: 0,
                last_action: None,
                current_action: GovernorAction::None,
                action_history: Vec::new(),
            },
        );

        self.budget_manager
            .allocate(agent_id, budget, budget_period, 1.5);

        info!(agent_id = agent_id, budget = budget, "Agent registered with governor");
    }

    /// Run one monitoring cycle: collect metrics, check limits, take actions.
    pub fn tick(&mut self) -> Vec<GovernorAction> {
        let metrics = self.monitor.collect_all();
        let mut actions = Vec::new();

        for m in &metrics {
            if let Some(action) = self.evaluate_agent(&m) {
                if action != GovernorAction::None {
                    actions.push(action.clone());

                    if !self.dry_run {
                        self.execute_action(&m.agent_id, &action);
                    } else {
                        info!(
                            agent_id = %m.agent_id,
                            action = ?action,
                            "[DRY RUN] Would execute action"
                        );
                    }
                }
            }

            // Charge budget
            let usage = ResourceUsage {
                cpu_seconds: m.cpu.usage_usec as f64 / 1_000_000.0,
                memory_mb_seconds: (m.memory.current_bytes as f64 / (1024.0 * 1024.0)),
                io_ops: m.io.read_ops + m.io.write_ops,
                network_bytes: m.network.rx_bytes + m.network.tx_bytes,
                api_calls: 0,
            };

            if let Some(status) = self.budget_manager.charge(&m.agent_id, &usage) {
                match status {
                    BudgetStatus::Exceeded { over_by, .. } => {
                        warn!(
                            agent_id = %m.agent_id,
                            over_by = over_by,
                            "Compute budget exceeded"
                        );
                        if !self.dry_run {
                            self.execute_action(&m.agent_id, &GovernorAction::Throttle {
                                cpu_quota_pct: 10,
                            });
                        }
                    }
                    BudgetStatus::BurstAllowance { utilization_pct, .. } => {
                        debug!(
                            agent_id = %m.agent_id,
                            utilization = utilization_pct,
                            "Agent in burst budget"
                        );
                    }
                    _ => {}
                }
            }
        }

        actions
    }

    /// Evaluate a single agent's metrics and determine action.
    fn evaluate_agent(&mut self, metrics: &ResourceMetrics) -> Option<GovernorAction> {
        let agent_id = &metrics.agent_id;
        let state = self.agents.get_mut(agent_id)?;

        // Check cooldown
        if let Some(last_action) = state.last_action {
            let elapsed = (Utc::now() - last_action).num_seconds();
            if elapsed < state.rate_config.cooldown_secs as i64 {
                return Some(GovernorAction::None);
            }
        }

        // Check CPU
        if metrics.cpu.utilization_pct > state.rate_config.max_cpu_pct {
            state.violation_count += 1;

            if state.violation_count >= state.rate_config.violation_threshold {
                let action = state.rate_config.cpu_violation_action.clone();
                state.last_action = Some(Utc::now());
                state.current_action = action.clone();

                self.record_action(
                    agent_id,
                    &action,
                    &format!(
                        "CPU utilization {:.1}% exceeds limit {:.1}%",
                        metrics.cpu.utilization_pct,
                        state.rate_config.max_cpu_pct
                    ),
                    metrics,
                );

                return Some(action);
            }
        }

        // Check Memory
        if metrics.memory.utilization_pct > state.rate_config.max_memory_pct {
            let action = state.rate_config.memory_violation_action.clone();
            state.last_action = Some(Utc::now());

            self.record_action(
                agent_id,
                &action,
                &format!(
                    "Memory utilization {:.1}% exceeds limit {:.1}%",
                    metrics.memory.utilization_pct,
                    state.rate_config.max_memory_pct
                ),
                metrics,
            );

            return Some(action);
        }

        // Reset violation count if within limits
        if metrics.cpu.utilization_pct <= state.rate_config.max_cpu_pct
            && metrics.memory.utilization_pct <= state.rate_config.max_memory_pct
        {
            if state.violation_count > 0 {
                state.violation_count = 0;
                state.current_action = GovernorAction::None;
            }
        }

        Some(GovernorAction::None)
    }

    /// Execute a governor action.
    fn execute_action(&self, agent_id: &str, action: &GovernorAction) {
        match action {
            GovernorAction::None => {}
            GovernorAction::Throttle { cpu_quota_pct } => {
                info!(
                    agent_id = agent_id,
                    cpu_quota_pct = cpu_quota_pct,
                    "Throttling agent CPU"
                );
                // Write to cgroup cpu.max
                let cgroup_path = format!("/sys/fs/cgroup/forge/{}/cpu.max", agent_id);
                let quota = (*cpu_quota_pct as u64) * 1000; // microseconds
                let value = format!("{} 100000", quota);
                std::fs::write(&cgroup_path, &value).ok();
            }
            GovernorAction::Freeze => {
                info!(agent_id = agent_id, "Freezing agent");
                let cgroup_path = format!("/sys/fs/cgroup/forge/{}/cgroup.freeze", agent_id);
                std::fs::write(&cgroup_path, "1").ok();
            }
            GovernorAction::Kill => {
                warn!(agent_id = agent_id, "Killing agent processes");
                let cgroup_path = format!("/sys/fs/cgroup/forge/{}/cgroup.kill", agent_id);
                std::fs::write(&cgroup_path, "1").ok();
            }
            GovernorAction::Warn { message } => {
                warn!(agent_id = agent_id, message = message, "Governor warning");
            }
        }
    }

    /// Record an action in the history.
    fn record_action(
        &mut self,
        agent_id: &str,
        action: &GovernorAction,
        reason: &str,
        metrics: &ResourceMetrics,
    ) {
        let record = ActionRecord {
            timestamp: Utc::now(),
            agent_id: agent_id.to_string(),
            action: action.clone(),
            reason: reason.to_string(),
            metrics_snapshot: Some(MetricsSnapshot {
                cpu_pct: metrics.cpu.utilization_pct,
                memory_pct: metrics.memory.utilization_pct,
                memory_bytes: metrics.memory.current_bytes,
                pids: metrics.processes.current,
            }),
        };

        if let Some(state) = self.agents.get_mut(agent_id) {
            state.action_history.push(record.clone());
        }

        self.global_history.push(record);
        if self.global_history.len() > self.max_history {
            self.global_history.remove(0);
        }
    }

    /// Get the budget manager.
    pub fn budget_manager(&self) -> &BudgetManager {
        &self.budget_manager
    }

    /// Get recent action history.
    pub fn recent_actions(&self, count: usize) -> &[ActionRecord] {
        let start = if self.global_history.len() > count {
            self.global_history.len() - count
        } else {
            0
        };
        &self.global_history[start..]
    }

    /// Get agent status summary.
    pub fn agent_status(&self, agent_id: &str) -> Option<AgentStatus> {
        let state = self.agents.get(agent_id)?;
        let budget = self.budget_manager.get_budget(agent_id)?;

        Some(AgentStatus {
            agent_id: agent_id.to_string(),
            current_action: state.current_action.clone(),
            violation_count: state.violation_count,
            budget_remaining: budget.remaining(),
            budget_utilization_pct: budget.utilization_pct(),
            budget_status: budget.check_status(),
        })
    }
}

/// Agent status summary.
#[derive(Debug, Clone)]
pub struct AgentStatus {
    pub agent_id: String,
    pub current_action: GovernorAction,
    pub violation_count: u32,
    pub budget_remaining: f64,
    pub budget_utilization_pct: f64,
    pub budget_status: BudgetStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_governor_creation() {
        let gov = Governor::new(PathBuf::from("/sys/fs/cgroup"));
        assert!(gov.agents.is_empty());
    }

    #[test]
    fn test_register_agent() {
        let mut gov = Governor::new(PathBuf::from("/sys/fs/cgroup"));
        gov.register_agent("agent-001", None, 1000.0, Duration::hours(1));
        assert!(gov.agents.contains_key("agent-001"));
    }

    #[test]
    fn test_default_rate_config() {
        let config = RateLimitConfig::default();
        assert_eq!(config.max_cpu_pct, 100.0);
        assert_eq!(config.max_memory_pct, 95.0);
        assert_eq!(config.violation_threshold, 3);
    }

    #[test]
    fn test_governor_action_equality() {
        assert_eq!(GovernorAction::None, GovernorAction::None);
        assert_ne!(
            GovernorAction::None,
            GovernorAction::Throttle { cpu_quota_pct: 50 }
        );
    }
}
