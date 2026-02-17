// FORGE Sandbox - cgroups v2 Management
// Manages cgroup creation, configuration, and resource limiting for sandboxed agents.
// Supports CPU, memory, IO, and PID controllers via the unified cgroup v2 hierarchy.

use crate::config::{parse_memory_limit, CgroupConfig};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// The unified cgroup v2 mount point.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// FORGE cgroup prefix for all sandboxes.
const FORGE_CGROUP_PREFIX: &str = "forge";

/// Manages a cgroup v2 hierarchy for a single sandbox instance.
#[derive(Debug)]
pub struct CgroupManager {
    /// Full path to this sandbox's cgroup directory.
    pub cgroup_path: PathBuf,
    /// Sandbox identifier.
    pub sandbox_id: String,
    /// Whether the cgroup was successfully created and is managed by us.
    pub active: bool,
}

impl CgroupManager {
    /// Create a new cgroup for the given sandbox under the unified v2 hierarchy.
    pub fn create(sandbox_id: &str, config: &CgroupConfig) -> Result<Self> {
        let cgroup_path = PathBuf::from(CGROUP_ROOT)
            .join(FORGE_CGROUP_PREFIX)
            .join(sandbox_id);

        info!(
            sandbox_id = sandbox_id,
            path = ?cgroup_path,
            "Creating cgroup v2"
        );

        // Ensure parent forge cgroup exists
        let parent = cgroup_path.parent().unwrap();
        if !parent.exists() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create forge cgroup parent at {:?}", parent))?;

            // Enable controllers on the parent
            Self::enable_controllers(parent)?;
        }

        // Create the sandbox-specific cgroup
        fs::create_dir_all(&cgroup_path)
            .with_context(|| format!("Failed to create cgroup at {:?}", cgroup_path))?;

        let mut manager = Self {
            cgroup_path,
            sandbox_id: sandbox_id.to_string(),
            active: true,
        };

        // Apply resource limits
        manager.apply_config(config)?;

        Ok(manager)
    }

    /// Enable CPU, memory, IO, and PIDs controllers on a cgroup directory.
    fn enable_controllers(path: &Path) -> Result<()> {
        let subtree_control = path.join("cgroup.subtree_control");
        let controllers = "+cpu +memory +io +pids";

        fs::write(&subtree_control, controllers).with_context(|| {
            format!(
                "Failed to enable controllers at {:?}: {}",
                subtree_control, controllers
            )
        })?;

        debug!(path = ?path, controllers = controllers, "Enabled cgroup controllers");
        Ok(())
    }

    /// Apply all resource limits from configuration.
    pub fn apply_config(&mut self, config: &CgroupConfig) -> Result<()> {
        self.set_memory_limit(config)?;
        self.set_cpu_limit(config)?;
        self.set_pids_limit(config)?;
        self.set_io_limit(config)?;

        info!(sandbox_id = %self.sandbox_id, "All cgroup limits applied");
        Ok(())
    }

    /// Configure memory limits.
    fn set_memory_limit(&self, config: &CgroupConfig) -> Result<()> {
        let mem_bytes =
            parse_memory_limit(&config.memory_limit).context("Invalid memory limit")?;

        // Set memory.max (hard limit)
        self.write_cgroup_file("memory.max", &mem_bytes.to_string())
            .context("Failed to set memory.max")?;

        // Set memory.high to 90% of max for graceful throttling before OOM
        let high = (mem_bytes as f64 * 0.9) as u64;
        self.write_cgroup_file("memory.high", &high.to_string())
            .context("Failed to set memory.high")?;

        // Set swap limit if specified
        if let Some(ref swap_limit) = config.memory_swap_limit {
            let swap_bytes = parse_memory_limit(swap_limit).context("Invalid swap limit")?;
            self.write_cgroup_file("memory.swap.max", &swap_bytes.to_string())
                .context("Failed to set memory.swap.max")?;
        } else {
            // Disable swap by default for AI agent isolation
            self.write_cgroup_file("memory.swap.max", "0")
                .context("Failed to disable swap")?;
        }

        // Configure OOM behavior
        if !config.oom_kill {
            self.write_cgroup_file("memory.oom.group", "0").ok();
        } else {
            self.write_cgroup_file("memory.oom.group", "1").ok();
        }

        debug!(
            sandbox_id = %self.sandbox_id,
            memory_max = mem_bytes,
            memory_high = high,
            "Memory limits set"
        );

        Ok(())
    }

    /// Configure CPU bandwidth limits (quota/period) and weight.
    fn set_cpu_limit(&self, config: &CgroupConfig) -> Result<()> {
        // cpu.max: "quota period" - quota microseconds per period
        let cpu_max = format!("{} {}", config.cpu_quota, config.cpu_period);
        self.write_cgroup_file("cpu.max", &cpu_max)
            .context("Failed to set cpu.max")?;

        // cpu.weight: proportional share (1-10000, default 100)
        // Convert from Docker-style shares (2-262144, default 1024) to cgroup v2 weight
        let weight = ((config.cpu_shares as f64 / 1024.0) * 100.0)
            .max(1.0)
            .min(10000.0) as u64;
        self.write_cgroup_file("cpu.weight", &weight.to_string())
            .context("Failed to set cpu.weight")?;

        debug!(
            sandbox_id = %self.sandbox_id,
            cpu_max = %cpu_max,
            cpu_weight = weight,
            "CPU limits set"
        );

        Ok(())
    }

    /// Configure PID limits.
    fn set_pids_limit(&self, config: &CgroupConfig) -> Result<()> {
        self.write_cgroup_file("pids.max", &config.pids_max.to_string())
            .context("Failed to set pids.max")?;

        debug!(
            sandbox_id = %self.sandbox_id,
            pids_max = config.pids_max,
            "PID limit set"
        );

        Ok(())
    }

    /// Configure IO limits (weight and optional BPS limits).
    fn set_io_limit(&self, config: &CgroupConfig) -> Result<()> {
        // IO weight (1-10000)
        let weight = config.io_weight.max(1).min(10000);
        self.write_cgroup_file("io.weight", &format!("default {}", weight))
            .context("Failed to set io.weight")?;

        // Per-device BPS limits if specified
        // Format: "MAJ:MIN rbps=BYTES wbps=BYTES"
        if config.io_read_bps.is_some() || config.io_write_bps.is_some() {
            // Apply to all block devices (use major 8 for sd* devices as default)
            let rbps = config
                .io_read_bps
                .map(|v| format!("rbps={}", v))
                .unwrap_or_else(|| "rbps=max".to_string());
            let wbps = config
                .io_write_bps
                .map(|v| format!("wbps={}", v))
                .unwrap_or_else(|| "wbps=max".to_string());

            let io_max = format!("8:0 {} {}", rbps, wbps);
            self.write_cgroup_file("io.max", &io_max).ok(); // Best effort, device may not exist
        }

        debug!(
            sandbox_id = %self.sandbox_id,
            io_weight = weight,
            "IO limits set"
        );

        Ok(())
    }

    /// Add a process (by PID) to this cgroup.
    pub fn add_process(&self, pid: u32) -> Result<()> {
        self.write_cgroup_file("cgroup.procs", &pid.to_string())
            .with_context(|| {
                format!(
                    "Failed to add pid {} to cgroup {:?}",
                    pid, self.cgroup_path
                )
            })?;

        info!(
            sandbox_id = %self.sandbox_id,
            pid = pid,
            "Process added to cgroup"
        );

        Ok(())
    }

    /// Freeze all processes in this cgroup.
    pub fn freeze(&self) -> Result<()> {
        self.write_cgroup_file("cgroup.freeze", "1")
            .context("Failed to freeze cgroup")?;
        info!(sandbox_id = %self.sandbox_id, "Cgroup frozen");
        Ok(())
    }

    /// Unfreeze (thaw) all processes in this cgroup.
    pub fn unfreeze(&self) -> Result<()> {
        self.write_cgroup_file("cgroup.freeze", "0")
            .context("Failed to unfreeze cgroup")?;
        info!(sandbox_id = %self.sandbox_id, "Cgroup unfrozen");
        Ok(())
    }

    /// Kill all processes in this cgroup.
    pub fn kill_all(&self) -> Result<()> {
        self.write_cgroup_file("cgroup.kill", "1")
            .context("Failed to kill cgroup processes")?;
        info!(sandbox_id = %self.sandbox_id, "All cgroup processes killed");
        Ok(())
    }

    /// Read current memory usage in bytes.
    pub fn memory_usage(&self) -> Result<u64> {
        let content = self.read_cgroup_file("memory.current")?;
        content
            .trim()
            .parse::<u64>()
            .context("Failed to parse memory.current")
    }

    /// Read current CPU usage statistics.
    pub fn cpu_stats(&self) -> Result<CpuStats> {
        let content = self.read_cgroup_file("cpu.stat")?;
        let mut stats = CpuStats::default();

        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 2 {
                continue;
            }
            match parts[0] {
                "usage_usec" => stats.usage_usec = parts[1].parse().unwrap_or(0),
                "user_usec" => stats.user_usec = parts[1].parse().unwrap_or(0),
                "system_usec" => stats.system_usec = parts[1].parse().unwrap_or(0),
                "nr_periods" => stats.nr_periods = parts[1].parse().unwrap_or(0),
                "nr_throttled" => stats.nr_throttled = parts[1].parse().unwrap_or(0),
                "throttled_usec" => stats.throttled_usec = parts[1].parse().unwrap_or(0),
                _ => {}
            }
        }

        Ok(stats)
    }

    /// Read current PID count.
    pub fn pids_current(&self) -> Result<u64> {
        let content = self.read_cgroup_file("pids.current")?;
        content
            .trim()
            .parse::<u64>()
            .context("Failed to parse pids.current")
    }

    /// Read IO statistics.
    pub fn io_stats(&self) -> Result<String> {
        self.read_cgroup_file("io.stat")
    }

    /// Destroy this cgroup. Kills all processes first, then removes the directory.
    pub fn destroy(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }

        // Kill all processes
        self.kill_all().ok();

        // Wait briefly for processes to exit
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Remove the cgroup directory
        match fs::remove_dir(&self.cgroup_path) {
            Ok(_) => info!(
                sandbox_id = %self.sandbox_id,
                path = ?self.cgroup_path,
                "Cgroup destroyed"
            ),
            Err(e) => warn!(
                sandbox_id = %self.sandbox_id,
                error = %e,
                "Failed to remove cgroup directory (may have remaining processes)"
            ),
        }

        self.active = false;
        Ok(())
    }

    /// Write a value to a cgroup control file.
    fn write_cgroup_file(&self, filename: &str, value: &str) -> Result<()> {
        let path = self.cgroup_path.join(filename);
        fs::write(&path, value)
            .with_context(|| format!("Failed to write '{}' to {:?}", value, path))?;
        Ok(())
    }

    /// Read a cgroup control file.
    fn read_cgroup_file(&self, filename: &str) -> Result<String> {
        let path = self.cgroup_path.join(filename);
        fs::read_to_string(&path).with_context(|| format!("Failed to read {:?}", path))
    }
}

impl Drop for CgroupManager {
    fn drop(&mut self) {
        if self.active {
            if let Err(e) = self.destroy() {
                warn!(
                    sandbox_id = %self.sandbox_id,
                    error = %e,
                    "Failed to destroy cgroup on drop"
                );
            }
        }
    }
}

/// CPU usage statistics from cpu.stat.
#[derive(Debug, Default, Clone)]
pub struct CpuStats {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// Check if the system is using cgroups v2 (unified hierarchy).
pub fn verify_cgroupv2() -> Result<bool> {
    let cgroup_root = Path::new(CGROUP_ROOT);
    if !cgroup_root.exists() {
        return Ok(false);
    }

    // Check for cgroup.controllers file (present only in v2)
    let controllers_path = cgroup_root.join("cgroup.controllers");
    if controllers_path.exists() {
        let controllers = fs::read_to_string(&controllers_path)?;
        info!(
            controllers = %controllers.trim(),
            "cgroups v2 detected"
        );
        return Ok(true);
    }

    Ok(false)
}

/// List all active FORGE cgroups.
pub fn list_forge_cgroups() -> Result<Vec<String>> {
    let forge_path = PathBuf::from(CGROUP_ROOT).join(FORGE_CGROUP_PREFIX);
    if !forge_path.exists() {
        return Ok(Vec::new());
    }

    let mut cgroups = Vec::new();
    for entry in fs::read_dir(&forge_path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Some(name) = entry.file_name().to_str() {
                cgroups.push(name.to_string());
            }
        }
    }

    Ok(cgroups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_path_construction() {
        let expected = PathBuf::from("/sys/fs/cgroup/forge/test-sandbox-001");
        let actual = PathBuf::from(CGROUP_ROOT)
            .join(FORGE_CGROUP_PREFIX)
            .join("test-sandbox-001");
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_cpu_weight_conversion() {
        // Docker shares 1024 -> cgroup v2 weight 100
        let shares = 1024u64;
        let weight = ((shares as f64 / 1024.0) * 100.0)
            .max(1.0)
            .min(10000.0) as u64;
        assert_eq!(weight, 100);

        // Docker shares 512 -> weight 50
        let shares = 512u64;
        let weight = ((shares as f64 / 1024.0) * 100.0)
            .max(1.0)
            .min(10000.0) as u64;
        assert_eq!(weight, 50);
    }
}
