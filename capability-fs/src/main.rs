// FORGE Capability-FS - FUSE Daemon Entry Point
// Mounts a capability-controlled FUSE filesystem for AI agent sandboxes.

mod capability;
mod fuse_daemon;
mod policy;
mod vfs;

use anyhow::Result;
use capability::CapabilitySigner;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

/// FORGE Capability Filesystem - HMAC-SHA256 capability-based access control
#[derive(Parser, Debug)]
#[command(name = "forge-capfs", version, about)]
struct Cli {
    /// Log level
    #[arg(long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Mount the capability filesystem
    Mount {
        /// Mount point path
        #[arg(short, long)]
        mountpoint: String,

        /// Agent ID for this mount
        #[arg(short, long)]
        agent_id: String,

        /// Path to the HMAC signing key file (32 bytes, hex-encoded)
        #[arg(short, long)]
        key_file: PathBuf,
    },

    /// Generate a new signing key
    Keygen {
        /// Output file path
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Issue a capability token
    Issue {
        /// Agent ID
        #[arg(long)]
        agent_id: String,

        /// Path pattern for the token
        #[arg(long)]
        path: String,

        /// Operations to allow (comma-separated: read,write,create,delete,list,execute,stat)
        #[arg(long)]
        ops: String,

        /// TTL (e.g., "1h", "30m", "3600s")
        #[arg(long, default_value = "1h")]
        ttl: String,

        /// Maximum number of uses (0 = unlimited)
        #[arg(long, default_value = "0")]
        max_uses: u64,

        /// Signing key file
        #[arg(short, long)]
        key_file: PathBuf,
    },

    /// Verify a capability token
    Verify {
        /// Token JSON string or file path
        #[arg(long)]
        token: String,

        /// Signing key file
        #[arg(short, long)]
        key_file: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cli.log_level));
    fmt::Subscriber::builder()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Commands::Mount {
            mountpoint,
            agent_id,
            key_file,
        } => {
            let key_hex = std::fs::read_to_string(&key_file)
                .map_err(|e| anyhow::anyhow!("Failed to read key file: {}", e))?;
            let key_bytes = hex::decode(key_hex.trim())
                .map_err(|e| anyhow::anyhow!("Invalid hex key: {}", e))?;

            info!(
                mountpoint = %mountpoint,
                agent_id = %agent_id,
                "Starting FORGE Capability Filesystem"
            );

            fuse_daemon::start_fuse_daemon(&mountpoint, &agent_id, &key_bytes)?;
        }

        Commands::Keygen { output } => {
            let key = CapabilitySigner::generate_key();
            let hex_key = hex::encode(&key);
            std::fs::write(&output, &hex_key)
                .map_err(|e| anyhow::anyhow!("Failed to write key file: {}", e))?;
            println!("Generated 256-bit signing key: {}", output.display());
            println!("Key (hex): {}", hex_key);
        }

        Commands::Issue {
            agent_id,
            path,
            ops,
            ttl,
            max_uses,
            key_file,
        } => {
            let key_hex = std::fs::read_to_string(&key_file)?;
            let signer = CapabilitySigner::from_hex(key_hex.trim())?;

            let operations = parse_operations(&ops)?;
            let duration = parse_ttl(&ttl)?;

            let token = signer.issue(&agent_id, &path, operations, duration, max_uses);
            let json = serde_json::to_string_pretty(&token)?;
            println!("{}", json);
        }

        Commands::Verify { token, key_file } => {
            let key_hex = std::fs::read_to_string(&key_file)?;
            let signer = CapabilitySigner::from_hex(key_hex.trim())?;

            let token_json = if std::path::Path::new(&token).exists() {
                std::fs::read_to_string(&token)?
            } else {
                token
            };

            let cap_token: capability::CapabilityToken = serde_json::from_str(&token_json)?;
            let result = signer.verify(&cap_token);

            println!("Token ID:  {}", cap_token.id);
            println!("Agent:     {}", cap_token.agent_id);
            println!("Path:      {}", cap_token.path_pattern);
            println!("Ops:       {:?}", cap_token.operations);
            println!("Expires:   {}", cap_token.expires_at);
            println!("Status:    {:?}", result);
        }
    }

    Ok(())
}

/// Parse a comma-separated operations string.
fn parse_operations(s: &str) -> Result<std::collections::HashSet<capability::Operation>> {
    let mut ops = std::collections::HashSet::new();
    for op_str in s.split(',') {
        let op = match op_str.trim().to_lowercase().as_str() {
            "read" | "r" => capability::Operation::Read,
            "write" | "w" => capability::Operation::Write,
            "create" | "c" => capability::Operation::Create,
            "delete" | "d" => capability::Operation::Delete,
            "list" | "l" => capability::Operation::List,
            "execute" | "x" => capability::Operation::Execute,
            "stat" | "s" => capability::Operation::Stat,
            other => return Err(anyhow::anyhow!("Unknown operation: {}", other)),
        };
        ops.insert(op);
    }
    Ok(ops)
}

/// Parse a TTL string like "1h", "30m", "3600s".
fn parse_ttl(s: &str) -> Result<chrono::Duration> {
    let s = s.trim();
    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('h') {
        (n, 3600i64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60i64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1i64)
    } else {
        (s, 1i64)
    };

    let num: i64 = num_str.parse()?;
    Ok(chrono::Duration::seconds(num * multiplier))
}
