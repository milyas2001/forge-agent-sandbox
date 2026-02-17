// FORGE Sandbox - Entry Point
// CLI interface for the FORGE sandbox runtime.
// Supports: run, create, start, kill, delete, list, status commands.

mod cgroup;
mod config;
mod namespace;
mod runtime;
mod seccomp;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{ForgeConfig, SandboxConfig};
use runtime::{Runtime, SandboxState};
use std::path::PathBuf;
use tracing::{error, info};
use tracing_subscriber::{fmt, EnvFilter};

/// FORGE - Bare-Metal Microkernel for AI Agent Sandboxing
#[derive(Parser, Debug)]
#[command(name = "forge-sandbox", version, about)]
struct Cli {
    /// State directory for sandbox metadata
    #[arg(long, default_value = "/var/lib/forge/state")]
    state_dir: PathBuf,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Output logs as JSON
    #[arg(long, default_value_t = false)]
    json_logs: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a command inside a new sandbox (create + start + wait)
    Run {
        /// Sandbox ID (auto-generated if not provided)
        #[arg(long)]
        id: Option<String>,

        /// Configuration file path
        #[arg(long, short)]
        config: Option<PathBuf>,

        /// Root filesystem path
        #[arg(long)]
        rootfs: Option<PathBuf>,

        /// Memory limit (e.g., 512M, 1G)
        #[arg(long, default_value = "512M")]
        memory: String,

        /// CPU shares (weight)
        #[arg(long, default_value = "1024")]
        cpu_shares: u64,

        /// seccomp profile (ai-agent, minimal, default)
        #[arg(long, default_value = "ai-agent")]
        seccomp_profile: String,

        /// Network policy rules (format: allow:host:port or deny:host:port)
        #[arg(long)]
        network_policy: Vec<String>,

        /// Capability filesystem mount point
        #[arg(long)]
        capability_fs: Option<String>,

        /// Hostname for the sandbox
        #[arg(long, default_value = "forge-sandbox")]
        hostname: String,

        /// Read-only rootfs
        #[arg(long, default_value_t = true)]
        readonly_rootfs: bool,

        /// Command to run
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Create a new sandbox (without starting it)
    Create {
        /// Sandbox ID
        #[arg(long)]
        id: String,

        /// Configuration file path
        #[arg(long, short)]
        config: PathBuf,
    },

    /// Start a created sandbox
    Start {
        /// Sandbox ID
        id: String,
    },

    /// Send a signal to a sandbox
    Kill {
        /// Sandbox ID
        id: String,

        /// Signal to send (default: SIGTERM)
        #[arg(long, default_value = "SIGTERM")]
        signal: String,
    },

    /// Destroy a sandbox and clean up resources
    Delete {
        /// Sandbox ID
        id: String,

        /// Force deletion even if running
        #[arg(long, short)]
        force: bool,
    },

    /// List all sandboxes
    List {
        /// Output format (table, json)
        #[arg(long, default_value = "table")]
        format: String,
    },

    /// Show detailed sandbox status
    Status {
        /// Sandbox ID
        id: String,
    },

    /// Verify system requirements for FORGE
    Check,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize tracing
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cli.log_level));

    if cli.json_logs {
        fmt::Subscriber::builder()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        fmt::Subscriber::builder()
            .with_env_filter(filter)
            .with_target(false)
            .compact()
            .init();
    }

    info!("FORGE Sandbox Runtime starting");

    match cli.command {
        Commands::Run {
            id,
            config: config_path,
            rootfs,
            memory,
            cpu_shares,
            seccomp_profile,
            network_policy,
            capability_fs,
            hostname,
            readonly_rootfs,
            command,
        } => {
            let sandbox_id = id.unwrap_or_else(|| {
                format!("forge-{}", &uuid::Uuid::new_v4().to_string()[..8])
            });

            let forge_config = if let Some(config_path) = config_path {
                config::load_config(&config_path)?
            } else {
                let rootfs_path = rootfs.unwrap_or_else(|| PathBuf::from("/var/lib/forge/rootfs/minimal"));

                ForgeConfig {
                    sandbox: SandboxConfig {
                        rootfs: rootfs_path,
                        hostname,
                        workdir: "/".to_string(),
                        command,
                        env: std::collections::HashMap::new(),
                        uid: nix::unistd::getuid().as_raw(),
                        gid: nix::unistd::getgid().as_raw(),
                        namespaces: config::NamespaceConfig::default(),
                        cgroup: config::CgroupConfig {
                            memory_limit: memory,
                            cpu_shares,
                            ..config::CgroupConfig::default()
                        },
                        seccomp: config::SeccompConfig {
                            profile: seccomp_profile,
                            ..config::SeccompConfig::default()
                        },
                        mounts: Vec::new(),
                        readonly_rootfs,
                    },
                    capability_fs: capability_fs.map(|mp| config::CapabilityFsConfig {
                        mount_point: mp,
                        signing_key_path: PathBuf::from("/etc/forge/cap-key"),
                        default_ttl: "1h".to_string(),
                    }),
                    network: None,
                    resources: None,
                }
            };

            let mut rt = Runtime::new(cli.state_dir)?;
            rt.create(&sandbox_id, forge_config)?;
            rt.start(&sandbox_id)?;
            let exit_code = rt.wait(&sandbox_id)?;
            rt.destroy(&sandbox_id)?;

            info!(sandbox_id = %sandbox_id, exit_code = exit_code, "Sandbox run completed");
            std::process::exit(exit_code);
        }

        Commands::Create { id, config: config_path } => {
            let forge_config = config::load_config(&config_path)?;
            let mut rt = Runtime::new(cli.state_dir)?;
            rt.create(&id, forge_config)?;
            println!("Sandbox '{}' created", id);
        }

        Commands::Start { id } => {
            let mut rt = Runtime::new(cli.state_dir)?;
            rt.start(&id)?;
            println!("Sandbox '{}' started", id);
        }

        Commands::Kill { id, signal } => {
            let sig = parse_signal(&signal)?;
            let mut rt = Runtime::new(cli.state_dir)?;
            rt.kill(&id, sig)?;
            println!("Sent {} to sandbox '{}'", signal, id);
        }

        Commands::Delete { id, force } => {
            let mut rt = Runtime::new(cli.state_dir)?;
            if force {
                // Kill first if force
                rt.kill(&id, nix::sys::signal::Signal::SIGKILL).ok();
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            rt.destroy(&id)?;
            println!("Sandbox '{}' deleted", id);
        }

        Commands::List { format } => {
            let rt = Runtime::new(cli.state_dir)?;
            let sandboxes = rt.list();

            match format.as_str() {
                "json" => {
                    let json_list: Vec<serde_json::Value> = sandboxes
                        .iter()
                        .map(|(id, state)| {
                            serde_json::json!({
                                "id": id,
                                "state": format!("{}", state),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&json_list)?);
                }
                _ => {
                    println!("{:<40} {:<12}", "SANDBOX ID", "STATE");
                    println!("{}", "-".repeat(52));
                    for (id, state) in &sandboxes {
                        println!("{:<40} {:<12}", id, state);
                    }
                    if sandboxes.is_empty() {
                        println!("(no sandboxes)");
                    }
                }
            }
        }

        Commands::Status { id } => {
            let rt = Runtime::new(cli.state_dir)?;
            let status = rt.status(&id)?;
            println!("Sandbox: {}", status.id);
            println!("State:   {}", status.state);
            if let Some(pid) = status.pid {
                println!("PID:     {}", pid);
            }
            println!("Created: {}", status.created_at);
            if let Some(code) = status.exit_code {
                println!("Exit:    {}", code);
            }
            if let Some(mem) = status.memory_usage {
                println!("Memory:  {} bytes ({:.1} MB)", mem, mem as f64 / 1024.0 / 1024.0);
            }
            if let Some(cpu) = status.cpu_usage_usec {
                println!("CPU:     {} usec ({:.3}s)", cpu, cpu as f64 / 1_000_000.0);
            }
            if let Some(pids) = status.pids_current {
                println!("PIDs:    {}", pids);
            }
        }

        Commands::Check => {
            println!("FORGE System Requirements Check");
            println!("================================");

            // Check cgroups v2
            match cgroup::verify_cgroupv2() {
                Ok(true) => println!("[OK] cgroups v2 (unified hierarchy) detected"),
                Ok(false) => println!("[FAIL] cgroups v2 not available (required)"),
                Err(e) => println!("[FAIL] cgroups check failed: {}", e),
            }

            // Check user namespace support
            let userns_path = "/proc/sys/kernel/unprivileged_userns_clone";
            match std::fs::read_to_string(userns_path) {
                Ok(val) => {
                    if val.trim() == "1" {
                        println!("[OK] Unprivileged user namespaces enabled");
                    } else {
                        println!("[WARN] Unprivileged user namespaces may be disabled");
                    }
                }
                Err(_) => println!("[INFO] User namespace check (file not found, may be enabled)"),
            }

            // Check seccomp support
            let seccomp_path = "/proc/sys/kernel/seccomp/actions_avail";
            match std::fs::read_to_string(seccomp_path) {
                Ok(actions) => println!("[OK] seccomp actions: {}", actions.trim()),
                Err(_) => println!("[INFO] seccomp likely available (check file not found)"),
            }

            // Check kernel version
            match nix::sys::utsname::uname() {
                Ok(info) => {
                    let release = info.release().to_string_lossy();
                    println!("[INFO] Kernel: {}", release);
                }
                Err(e) => println!("[WARN] Could not determine kernel version: {}", e),
            }

            // Check FUSE support
            if std::path::Path::new("/dev/fuse").exists() {
                println!("[OK] FUSE device available");
            } else {
                println!("[WARN] /dev/fuse not found (needed for capability-fs)");
            }

            println!("\nCheck complete.");
        }
    }

    Ok(())
}

/// Parse a signal name string to a nix Signal.
fn parse_signal(s: &str) -> Result<nix::sys::signal::Signal> {
    match s.to_uppercase().as_str() {
        "SIGTERM" | "TERM" | "15" => Ok(nix::sys::signal::Signal::SIGTERM),
        "SIGKILL" | "KILL" | "9" => Ok(nix::sys::signal::Signal::SIGKILL),
        "SIGINT" | "INT" | "2" => Ok(nix::sys::signal::Signal::SIGINT),
        "SIGHUP" | "HUP" | "1" => Ok(nix::sys::signal::Signal::SIGHUP),
        "SIGUSR1" | "USR1" | "10" => Ok(nix::sys::signal::Signal::SIGUSR1),
        "SIGUSR2" | "USR2" | "12" => Ok(nix::sys::signal::Signal::SIGUSR2),
        "SIGSTOP" | "STOP" | "19" => Ok(nix::sys::signal::Signal::SIGSTOP),
        "SIGCONT" | "CONT" | "18" => Ok(nix::sys::signal::Signal::SIGCONT),
        _ => Err(anyhow::anyhow!("Unknown signal: {}", s)),
    }
}
