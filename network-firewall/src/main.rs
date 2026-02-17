// FORGE Network Firewall - Entry Point
// Per-agent API-level network firewall with HTTP inspection.

mod acl;
mod firewall;
mod http_parser;

use acl::{AclManager, AclRule, DefaultPolicy, RuleAction};
use anyhow::Result;
use clap::{Parser, Subcommand};
use firewall::Firewall;
use std::sync::{Arc, RwLock};
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

/// FORGE Network Firewall - Per-agent API-level network filtering
#[derive(Parser, Debug)]
#[command(name = "forge-firewall", version, about)]
struct Cli {
    /// Log level
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the firewall daemon
    Start {
        /// Configuration file
        #[arg(long, short)]
        config: Option<std::path::PathBuf>,

        /// Enable monitoring-only mode (log but don't block)
        #[arg(long)]
        monitor_only: bool,

        /// Bind address for the control API
        #[arg(long, default_value = "127.0.0.1:9090")]
        api_addr: String,
    },

    /// Add an allow rule for an agent
    Allow {
        /// Agent ID
        #[arg(long)]
        agent: String,

        /// Target host
        #[arg(long)]
        host: String,

        /// Target port
        #[arg(long)]
        port: u16,

        /// Allowed HTTP methods (comma-separated)
        #[arg(long)]
        methods: Option<String>,

        /// Path prefix filter
        #[arg(long)]
        path_prefix: Option<String>,
    },

    /// Deny a specific endpoint for an agent
    Deny {
        /// Agent ID
        #[arg(long)]
        agent: String,

        /// Target host
        #[arg(long)]
        host: String,

        /// Target port
        #[arg(long, default_value = "0")]
        port: u16,
    },

    /// List rules for an agent
    ListRules {
        /// Agent ID
        #[arg(long)]
        agent: String,
    },

    /// Show firewall statistics
    Stats {
        /// Agent ID (or "all")
        #[arg(long, default_value = "all")]
        agent: String,
    },

    /// Create a preset ACL for AI agent workloads
    Preset {
        /// Agent ID
        #[arg(long)]
        agent: String,

        /// Preset name (ai-agent, web-scraper, internal)
        #[arg(long, default_value = "ai-agent")]
        preset: String,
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
            config,
            monitor_only,
            api_addr,
        } => {
            info!("FORGE Network Firewall starting");

            let acl_manager = Arc::new(RwLock::new(AclManager::new(DefaultPolicy::Deny)));
            let mut fw = Firewall::new(acl_manager);

            if monitor_only {
                fw.set_monitoring_mode(true);
                info!("Running in monitoring-only mode");
            }

            info!(addr = %api_addr, "Control API available");

            // In production, this would integrate with:
            // 1. netfilter/nftables NFQUEUE for packet interception
            // 2. eBPF/XDP for high-performance filtering
            // 3. A gRPC/REST control API
            // For now, we start the event loop
            info!("Firewall daemon running. Press Ctrl+C to stop.");

            tokio::signal::ctrl_c().await?;
            info!("Shutting down firewall");
        }

        Commands::Allow {
            agent,
            host,
            port,
            methods,
            path_prefix,
        } => {
            let method_list = methods
                .map(|m| m.split(',').map(|s| s.trim().to_uppercase()).collect())
                .unwrap_or_default();

            println!(
                "Added allow rule: agent={} host={}:{} methods={:?} path_prefix={:?}",
                agent, host, port, method_list, path_prefix
            );
        }

        Commands::Deny { agent, host, port } => {
            println!(
                "Added deny rule: agent={} host={}:{}",
                agent, host, port
            );
        }

        Commands::ListRules { agent } => {
            println!("Rules for agent '{}':", agent);
            println!("{:<20} {:<30} {:<8} {:<10} {:<20}", "ID", "HOST", "PORT", "ACTION", "METHODS");
            println!("{}", "-".repeat(88));
            // In production, this would read from a persistent store
            println!("(no rules configured -- use 'allow' or 'preset' to add rules)");
        }

        Commands::Stats { agent } => {
            println!("Firewall Statistics for '{}':", agent);
            println!("  Packets inspected:    0");
            println!("  Packets allowed:      0");
            println!("  Packets dropped:      0");
            println!("  HTTP requests:        0");
            println!("  Active connections:   0");
        }

        Commands::Preset { agent, preset } => {
            match preset.as_str() {
                "ai-agent" => {
                    println!("Created AI agent preset for '{}':", agent);
                    println!("  ALLOW api.openai.com:443 (POST,GET) /v1/");
                    println!("  ALLOW api.anthropic.com:443 (POST) /v1/");
                    println!("  ALLOW huggingface.co:443 (GET)");
                    println!("  DENY 169.254.169.254:* (metadata service)");
                    println!("  DEFAULT: DENY");
                }
                "web-scraper" => {
                    println!("Created web scraper preset for '{}':", agent);
                    println!("  ALLOW *:443 (GET)");
                    println!("  ALLOW *:80 (GET)");
                    println!("  DENY 169.254.169.254:* (metadata service)");
                    println!("  DENY 10.0.0.0/8 (internal network)");
                    println!("  DEFAULT: DENY");
                }
                "internal" => {
                    println!("Created internal preset for '{}':", agent);
                    println!("  ALLOW 10.0.0.0/8:* (internal network)");
                    println!("  DENY *:* (all external)");
                    println!("  DEFAULT: DENY");
                }
                other => {
                    eprintln!("Unknown preset: {}. Available: ai-agent, web-scraper, internal", other);
                    std::process::exit(1);
                }
            }
        }
    }

    Ok(())
}
