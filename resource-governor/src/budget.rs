// FORGE Resource Governor - Compute Budget Tracking
// Tracks and enforces per-agent compute budgets.
// Budgets are measured in abstract "compute units" that normalize
// CPU time, memory-seconds, and IO operations into a single metric.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, info, warn};

/// Compute cost weights for different resource types.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostWeights {
    /// Cost per CPU-second.
    pub cpu_per_second: f64,
    /// Cost per MB-second of memory.
    pub memory_per_mb_second: f64,
    /// Cost per 1000 IO operations.
    pub io_per_kops: f64,
    /// Cost per MB of network transfer.
    pub network_per_mb: f64,
    /// Cost per API call (external LLM calls).
    pub api_call_cost: f64,
}

impl Default for CostWeights {
    fn default() -> Self {
        Self {
            cpu_per_second: 1.0,
            memory_per_mb_second: 0.1,
            io_per_kops: 0.5,
            network_per_mb: 0.2,
            api_call_cost: 10.0,
        }
    }
}

/// A compute budget for a single agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeBudget {
    /// Agent identifier.
    pub agent_id: String,
    /// Total budget allocation (compute units).
    pub total_budget: f64,
    /// Currently consumed budget.
    pub consumed: f64,
    /// Budget period start.
    pub period_start: DateTime<Utc>,
    /// Budget period end.
    pub period_end: DateTime<Utc>,
    /// Burst allowance multiplier (e.g., 1.5 = allow 50% burst).
    pub burst_allowance: f64,
    /// Whether budget enforcement is active.
    pub enforced: bool,
    /// Cost weights.
    pub weights: CostWeights,
    /// History of consumption snapshots.
    #[serde(skip)]
    pub history: Vec<BudgetSnapshot>,
    /// Maximum number of history entries.
    #[serde(skip)]
    pub max_history: usize,
}

/// A snapshot of budget consumption at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub timestamp: DateTime<Utc>,
    pub consumed: f64,
    pub cpu_seconds: f64,
    pub memory_mb_seconds: f64,
    pub io_ops: u64,
    pub network_bytes: u64,
    pub api_calls: u64,
}

/// Resource usage for charging against the budget.
#[derive(Debug, Clone, Default)]
pub struct ResourceUsage {
    pub cpu_seconds: f64,
    pub memory_mb_seconds: f64,
    pub io_ops: u64,
    pub network_bytes: u64,
    pub api_calls: u64,
}

/// Result of a budget check.
#[derive(Debug, Clone, PartialEq)]
pub enum BudgetStatus {
    /// Within budget.
    Ok {
        remaining: f64,
        utilization_pct: f64,
    },
    /// Within burst allowance.
    BurstAllowance {
        remaining: f64,
        utilization_pct: f64,
    },
    /// Budget exceeded.
    Exceeded {
        over_by: f64,
        utilization_pct: f64,
    },
    /// Budget period has expired and needs renewal.
    Expired,
}

impl ComputeBudget {
    /// Create a new budget for an agent.
    pub fn new(
        agent_id: &str,
        total_budget: f64,
        period: Duration,
        burst_allowance: f64,
    ) -> Self {
        let now = Utc::now();
        Self {
            agent_id: agent_id.to_string(),
            total_budget,
            consumed: 0.0,
            period_start: now,
            period_end: now + period,
            burst_allowance,
            enforced: true,
            weights: CostWeights::default(),
            history: Vec::new(),
            max_history: 1000,
        }
    }

    /// Calculate the cost of a resource usage.
    pub fn calculate_cost(&self, usage: &ResourceUsage) -> f64 {
        let mut cost = 0.0;
        cost += usage.cpu_seconds * self.weights.cpu_per_second;
        cost += usage.memory_mb_seconds * self.weights.memory_per_mb_second;
        cost += (usage.io_ops as f64 / 1000.0) * self.weights.io_per_kops;
        cost += (usage.network_bytes as f64 / (1024.0 * 1024.0)) * self.weights.network_per_mb;
        cost += usage.api_calls as f64 * self.weights.api_call_cost;
        cost
    }

    /// Charge resource usage against the budget.
    /// Returns the BudgetStatus after charging.
    pub fn charge(&mut self, usage: &ResourceUsage) -> BudgetStatus {
        // Check if period has expired
        if Utc::now() > self.period_end {
            return BudgetStatus::Expired;
        }

        let cost = self.calculate_cost(usage);
        self.consumed += cost;

        // Record history
        let snapshot = BudgetSnapshot {
            timestamp: Utc::now(),
            consumed: self.consumed,
            cpu_seconds: usage.cpu_seconds,
            memory_mb_seconds: usage.memory_mb_seconds,
            io_ops: usage.io_ops,
            network_bytes: usage.network_bytes,
            api_calls: usage.api_calls,
        };

        self.history.push(snapshot);
        if self.history.len() > self.max_history {
            self.history.remove(0);
        }

        debug!(
            agent_id = %self.agent_id,
            cost = cost,
            consumed = self.consumed,
            budget = self.total_budget,
            "Budget charged"
        );

        self.check_status()
    }

    /// Check the current budget status.
    pub fn check_status(&self) -> BudgetStatus {
        if Utc::now() > self.period_end {
            return BudgetStatus::Expired;
        }

        let utilization_pct = (self.consumed / self.total_budget) * 100.0;
        let effective_limit = self.total_budget * self.burst_allowance;

        if self.consumed <= self.total_budget {
            BudgetStatus::Ok {
                remaining: self.total_budget - self.consumed,
                utilization_pct,
            }
        } else if self.consumed <= effective_limit {
            BudgetStatus::BurstAllowance {
                remaining: effective_limit - self.consumed,
                utilization_pct,
            }
        } else {
            BudgetStatus::Exceeded {
                over_by: self.consumed - effective_limit,
                utilization_pct,
            }
        }
    }

    /// Remaining budget (can be negative if exceeded).
    pub fn remaining(&self) -> f64 {
        self.total_budget - self.consumed
    }

    /// Utilization as a percentage (0-100+).
    pub fn utilization_pct(&self) -> f64 {
        (self.consumed / self.total_budget) * 100.0
    }

    /// Reset the budget for a new period.
    pub fn reset(&mut self, new_period: Duration) {
        let now = Utc::now();
        let prev_consumed = self.consumed;
        self.consumed = 0.0;
        self.period_start = now;
        self.period_end = now + new_period;
        self.history.clear();

        info!(
            agent_id = %self.agent_id,
            prev_consumed = prev_consumed,
            new_budget = self.total_budget,
            "Budget reset for new period"
        );
    }

    /// Time remaining in the current budget period.
    pub fn time_remaining(&self) -> Duration {
        let now = Utc::now();
        if now > self.period_end {
            Duration::zero()
        } else {
            self.period_end - now
        }
    }

    /// Estimate whether a projected usage will exceed the budget.
    pub fn can_afford(&self, usage: &ResourceUsage) -> bool {
        let cost = self.calculate_cost(usage);
        let effective_limit = self.total_budget * self.burst_allowance;
        (self.consumed + cost) <= effective_limit
    }
}

/// Manages budgets for all agents.
pub struct BudgetManager {
    /// Per-agent budgets.
    budgets: HashMap<String, ComputeBudget>,
    /// Default cost weights.
    default_weights: CostWeights,
    /// Default budget period.
    default_period: Duration,
    /// Default budget amount.
    default_budget: f64,
    /// Default burst allowance.
    default_burst: f64,
}

impl BudgetManager {
    /// Create a new budget manager.
    pub fn new() -> Self {
        Self {
            budgets: HashMap::new(),
            default_weights: CostWeights::default(),
            default_period: Duration::hours(1),
            default_budget: 1000.0,
            default_burst: 1.5,
        }
    }

    /// Allocate a budget for an agent.
    pub fn allocate(&mut self, agent_id: &str, budget: f64, period: Duration, burst: f64) {
        let mut b = ComputeBudget::new(agent_id, budget, period, burst);
        b.weights = self.default_weights.clone();
        self.budgets.insert(agent_id.to_string(), b);
        info!(
            agent_id = agent_id,
            budget = budget,
            burst = burst,
            "Budget allocated"
        );
    }

    /// Allocate with default settings.
    pub fn allocate_default(&mut self, agent_id: &str) {
        self.allocate(
            agent_id,
            self.default_budget,
            self.default_period,
            self.default_burst,
        );
    }

    /// Charge resource usage against an agent's budget.
    pub fn charge(&mut self, agent_id: &str, usage: &ResourceUsage) -> Option<BudgetStatus> {
        if let Some(budget) = self.budgets.get_mut(agent_id) {
            let status = budget.charge(usage);

            // Auto-reset expired budgets
            if matches!(status, BudgetStatus::Expired) {
                budget.reset(self.default_period);
                return Some(budget.charge(usage));
            }

            // Warn on high utilization
            if let BudgetStatus::BurstAllowance { utilization_pct, .. } = &status {
                warn!(
                    agent_id = agent_id,
                    utilization = utilization_pct,
                    "Agent using burst budget"
                );
            }

            Some(status)
        } else {
            None
        }
    }

    /// Check an agent's budget status.
    pub fn check(&self, agent_id: &str) -> Option<BudgetStatus> {
        self.budgets.get(agent_id).map(|b| b.check_status())
    }

    /// Get an agent's budget.
    pub fn get_budget(&self, agent_id: &str) -> Option<&ComputeBudget> {
        self.budgets.get(agent_id)
    }

    /// List all agents with budgets.
    pub fn list_agents(&self) -> Vec<&str> {
        self.budgets.keys().map(|s| s.as_str()).collect()
    }

    /// Get summary statistics across all agents.
    pub fn summary(&self) -> BudgetSummary {
        let mut summary = BudgetSummary::default();
        for budget in self.budgets.values() {
            summary.total_allocated += budget.total_budget;
            summary.total_consumed += budget.consumed;
            summary.agent_count += 1;
            if matches!(budget.check_status(), BudgetStatus::Exceeded { .. }) {
                summary.exceeded_count += 1;
            }
        }
        summary.overall_utilization_pct = if summary.total_allocated > 0.0 {
            (summary.total_consumed / summary.total_allocated) * 100.0
        } else {
            0.0
        };
        summary
    }
}

/// Summary statistics across all agent budgets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BudgetSummary {
    pub agent_count: usize,
    pub total_allocated: f64,
    pub total_consumed: f64,
    pub overall_utilization_pct: f64,
    pub exceeded_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_budget_creation() {
        let budget = ComputeBudget::new("agent-001", 1000.0, Duration::hours(1), 1.5);
        assert_eq!(budget.remaining(), 1000.0);
        assert_eq!(budget.utilization_pct(), 0.0);
    }

    #[test]
    fn test_charge_and_status() {
        let mut budget = ComputeBudget::new("agent-001", 100.0, Duration::hours(1), 1.5);

        let usage = ResourceUsage {
            cpu_seconds: 10.0,
            ..Default::default()
        };

        let status = budget.charge(&usage);
        assert!(matches!(status, BudgetStatus::Ok { .. }));
        assert!(budget.consumed > 0.0);
    }

    #[test]
    fn test_budget_exceeded() {
        let mut budget = ComputeBudget::new("agent-001", 10.0, Duration::hours(1), 1.0);

        let usage = ResourceUsage {
            cpu_seconds: 100.0,
            ..Default::default()
        };

        let status = budget.charge(&usage);
        assert!(matches!(status, BudgetStatus::Exceeded { .. }));
    }

    #[test]
    fn test_burst_allowance() {
        let mut budget = ComputeBudget::new("agent-001", 10.0, Duration::hours(1), 2.0);

        // This exceeds base budget but within burst
        let usage = ResourceUsage {
            cpu_seconds: 15.0,
            ..Default::default()
        };

        let status = budget.charge(&usage);
        assert!(matches!(status, BudgetStatus::BurstAllowance { .. }));
    }

    #[test]
    fn test_can_afford() {
        let budget = ComputeBudget::new("agent-001", 100.0, Duration::hours(1), 1.5);

        let small_usage = ResourceUsage {
            cpu_seconds: 5.0,
            ..Default::default()
        };
        assert!(budget.can_afford(&small_usage));

        let huge_usage = ResourceUsage {
            cpu_seconds: 200.0,
            ..Default::default()
        };
        assert!(!budget.can_afford(&huge_usage));
    }

    #[test]
    fn test_budget_manager() {
        let mut manager = BudgetManager::new();
        manager.allocate("agent-001", 1000.0, Duration::hours(1), 1.5);

        let usage = ResourceUsage {
            cpu_seconds: 10.0,
            ..Default::default()
        };

        let status = manager.charge("agent-001", &usage);
        assert!(status.is_some());
        assert!(matches!(status.unwrap(), BudgetStatus::Ok { .. }));

        let summary = manager.summary();
        assert_eq!(summary.agent_count, 1);
    }

    #[test]
    fn test_cost_calculation() {
        let budget = ComputeBudget::new("agent-001", 1000.0, Duration::hours(1), 1.5);

        let usage = ResourceUsage {
            cpu_seconds: 10.0,
            memory_mb_seconds: 512.0,
            io_ops: 1000,
            network_bytes: 1024 * 1024,
            api_calls: 2,
        };

        let cost = budget.calculate_cost(&usage);
        // 10*1.0 + 512*0.1 + 1.0*0.5 + 1.0*0.2 + 2*10.0 = 10 + 51.2 + 0.5 + 0.2 + 20 = 81.9
        assert!((cost - 81.9).abs() < 0.01);
    }
}
