// FORGE Resource Governor - Entry Point
// CLI interface for resource monitoring and budget enforcement.

mod budget;
mod governor;
mod monitor;

use anyhow::Result;
use clap::{Parser, Subcommand};
use governor::Governor;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

/// FORGE Resource Governor - CPU/memory/IO rate limiting and budget tracking
#[derive(Parser, Debug)]
#[command(name = "forge-governor", version, about)]
struct Cli {
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the governor daemon
    Start {
        /// cgroups v2 root path
        #[arg(long, default_value = "/sys/fs/cgroup")]
        cgroup_root: PathBuf,

        /// Monitoring interval in seconds
        #[arg(long, default_value = "1")]
        interval: u64,

        /// Dry-run mode (log actions but don't enforce)
        #[arg(long)]
        dry_run: bool,

        /// API listen address
        #[arg(long, default_value = "127.0.0.1:9092")]
        api_addr: String,
    },

    /// Show resource metrics for an agent
    Metrics {
        /// Agent ID
        agent: String,

        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Show budget status for an agent
    Budget {
        /// Agent ID
        agent: String,
    },

    /// Set resource limits for an agent
    Limit {
        /// Agent ID
        #[arg(long)]
        agent: String,

        /// Maximum CPU utilization (%)
        #[arg(long)]
        cpu: Option<f64>,

        /// Maximum memory utilization (%)
        #[arg(long)]
        memory: Option<f64>,

        /// Compute budget (units)
        #[arg(long)]
        budget: Option<f64>,
    },

    /// Show recent governor actions
    Actions {
        /// Number of entries
        #[arg(long, default_value = "20")]
        count: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cli.log_level));
    fmt::Subscriber::builder()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Commands::Start {
            cgroup_root,
            interval,
            dry_run,
            api_addr,
        } => {
            info!("FORGE Resource Governor starting");

            let mut gov = Governor::new(cgroup_root);
            gov.set_dry_run(dry_run);

            info!(
                interval_secs = interval,
                dry_run = dry_run,
                api_addr = %api_addr,
                "Governor daemon running"
            );

            // Main monitoring loop
            let mut tick_interval = tokio::time::interval(
                std::time::Duration::from_secs(interval)
            );

            loop {
                tokio::select! {
                    _ = tick_interval.tick() => {
                        let actions = gov.tick();
                        for action in &actions {
                            info!(action = ?action, "Governor action");
                        }
                    }
                    _ = tokio::signal::ctrl_c() => {
                        info!("Shutting down governor");
                        break;
                    }
                }
            }
        }

        Commands::Metrics { agent, format } => {
            let mut monitor = monitor::ResourceMonitor::new(
                PathBuf::from("/sys/fs/cgroup"),
                std::time::Duration::from_secs(1),
            );

            match monitor.collect(&agent) {
                Some(metrics) => {
                    match format.as_str() {
                        "json" => {
                            println!("{}", serde_json::to_string_pretty(&metrics)?);
                        }
                        _ => {
                            println!("Resource Metrics for '{}'", agent);
                            println!("=========================");
                            println!("CPU:");
                            println!("  Usage:       {} usec", metrics.cpu.usage_usec);
                            println!("  User:        {} usec", metrics.cpu.user_usec);
                            println!("  System:      {} usec", metrics.cpu.system_usec);
                            println!("  Throttled:   {} times ({} usec)", metrics.cpu.nr_throttled, metrics.cpu.throttled_usec);
                            println!("  Utilization: {:.1}%", metrics.cpu.utilization_pct);
                            println!("Memory:");
                            println!("  Current:     {} bytes ({:.1} MB)", metrics.memory.current_bytes, metrics.memory.current_bytes as f64 / 1024.0 / 1024.0);
                            println!("  Limit:       {} bytes ({:.1} MB)", metrics.memory.limit_bytes, metrics.memory.limit_bytes as f64 / 1024.0 / 1024.0);
                            println!("  Utilization: {:.1}%", metrics.memory.utilization_pct);
                            println!("  OOM Kills:   {}", metrics.memory.oom_kills);
                            println!("IO:");
                            println!("  Read:        {} bytes ({} ops)", metrics.io.read_bytes, metrics.io.read_ops);
                            println!("  Write:       {} bytes ({} ops)", metrics.io.write_bytes, metrics.io.write_ops);
                            println!("Processes:");
                            println!("  Current:     {}", metrics.processes.current);
                            println!("  Limit:       {}", metrics.processes.limit);
                        }
                    }
                }
                None => {
                    eprintln!("No metrics available for agent '{}' (cgroup not found)", agent);
                    std::process::exit(1);
                }
            }
        }

        Commands::Budget { agent } => {
            println!("Budget Status for '{}'", agent);
            println!("(connect to running governor daemon for live budget data)");
        }

        Commands::Limit { agent, cpu, memory, budget } => {
            println!("Setting limits for agent '{}':", agent);
            if let Some(cpu) = cpu {
                println!("  CPU max: {:.1}%", cpu);
            }
            if let Some(memory) = memory {
                println!("  Memory max: {:.1}%", memory);
            }
            if let Some(budget) = budget {
                println!("  Compute budget: {}", budget);
            }
        }

        Commands::Actions { count } => {
            println!("Recent Governor Actions (last {}):", count);
            println!("{:<25} {:<15} {:<20} {}", "TIMESTAMP", "AGENT", "ACTION", "REASON");
            println!("{}", "-".repeat(80));
            println!("(connect to running governor daemon for action history)");
        }
    }

    Ok(())
}
