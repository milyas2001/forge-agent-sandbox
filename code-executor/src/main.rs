// FORGE Code Executor - Entry Point
// CLI interface for MicroVM-based code execution.

mod executor;
mod initramfs;
mod launcher;

use anyhow::Result;
use clap::{Parser, Subcommand};
use executor::Language;
use launcher::{Launcher, VmConfig};
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

/// FORGE Code Executor - Sandboxed code execution engine
#[derive(Parser, Debug)]
#[command(name = "forge-executor", version, about)]
struct Cli {
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Execute a code snippet
    Exec {
        /// Agent ID
        #[arg(long)]
        agent: String,

        /// Code to execute (or file path with @file.py)
        code: String,

        /// Language (python, nodejs, shell)
        #[arg(long, short, default_value = "python")]
        language: String,

        /// Execution timeout in seconds
        #[arg(long, default_value = "300")]
        timeout: u64,

        /// Output format (text, json)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Build an initramfs for MicroVM execution
    BuildInitramfs {
        /// Output file path
        #[arg(long, short)]
        output: PathBuf,

        /// Runtimes to include (comma-separated: python,nodejs,shell)
        #[arg(long, default_value = "python,shell")]
        runtimes: String,

        /// Include networking support
        #[arg(long, default_value_t = true)]
        networking: bool,
    },

    /// Start the executor daemon
    Daemon {
        /// Maximum concurrent executions
        #[arg(long, default_value = "10")]
        max_concurrent: usize,

        /// Number of pre-warmed VMs
        #[arg(long, default_value = "2")]
        prewarm: usize,

        /// Scratch directory for temporary files
        #[arg(long, default_value = "/var/lib/forge/scratch")]
        scratch_dir: PathBuf,

        /// API listen address
        #[arg(long, default_value = "127.0.0.1:9091")]
        api_addr: String,
    },

    /// Show launcher statistics
    Stats,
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
        Commands::Exec {
            agent,
            code,
            language,
            timeout,
            format,
        } => {
            let lang = match language.to_lowercase().as_str() {
                "python" | "py" => Language::Python,
                "nodejs" | "node" | "js" => Language::NodeJs,
                "shell" | "sh" | "bash" => Language::Shell,
                other => {
                    eprintln!("Unsupported language: {}. Use: python, nodejs, shell", other);
                    std::process::exit(1);
                }
            };

            // Load code from file if prefixed with @
            let code_content = if code.starts_with('@') {
                let path = &code[1..];
                std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("Failed to read code file '{}': {}", path, e))?
            } else {
                code
            };

            let scratch_dir = std::env::temp_dir().join("forge-exec");
            let launcher = Launcher::new(VmConfig::default(), 10, scratch_dir).await?;

            let vm_id = launcher.boot(&agent, None).await?;
            let result = launcher.execute(&vm_id, &code_content, lang).await?;
            launcher.destroy(&vm_id).await?;

            match format.as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                }
                _ => {
                    if !result.stdout.is_empty() {
                        print!("{}", result.stdout);
                    }
                    if !result.stderr.is_empty() {
                        eprint!("{}", result.stderr);
                    }
                    if let Some(code) = result.exit_code {
                        if code != 0 {
                            std::process::exit(code);
                        }
                    }
                }
            }
        }

        Commands::BuildInitramfs {
            output,
            runtimes,
            networking,
        } => {
            let runtime_list: Vec<initramfs::RuntimeKind> = runtimes
                .split(',')
                .filter_map(|r| match r.trim() {
                    "python" | "py" => Some(initramfs::RuntimeKind::Python),
                    "nodejs" | "node" => Some(initramfs::RuntimeKind::NodeJs),
                    "shell" | "sh" => Some(initramfs::RuntimeKind::Shell),
                    _ => None,
                })
                .collect();

            let config = initramfs::InitramfsConfig {
                output_path: output,
                runtimes: runtime_list,
                include_networking: networking,
                ..initramfs::InitramfsConfig::default()
            };

            let builder = initramfs::InitramfsBuilder::new(config)?;
            let output = builder.build()?;
            println!("initramfs built: {}", output.display());
        }

        Commands::Daemon {
            max_concurrent,
            prewarm,
            scratch_dir,
            api_addr,
        } => {
            info!("FORGE Code Executor daemon starting");

            let launcher = Launcher::new(
                VmConfig::default(),
                max_concurrent,
                scratch_dir,
            )
            .await?;

            if prewarm > 0 {
                launcher.prewarm(prewarm).await?;
            }

            info!(api_addr = %api_addr, "Executor daemon running");

            tokio::signal::ctrl_c().await?;
            info!("Shutting down executor daemon");
            launcher.destroy_all().await?;
        }

        Commands::Stats => {
            println!("FORGE Code Executor Statistics");
            println!("==============================");
            println!("(connect to running daemon for live stats)");
        }
    }

    Ok(())
}
