// FORGE Code Executor - Minimal initramfs Builder
// Builds a minimal initramfs (initial RAM filesystem) for MicroVM boot.
// The initramfs contains only what's needed to execute code snippets:
// a minimal init, language runtimes, and essential libraries.

use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tracing::{debug, info};

/// Configuration for initramfs generation.
#[derive(Debug, Clone)]
pub struct InitramfsConfig {
    /// Output path for the generated initramfs archive.
    pub output_path: PathBuf,
    /// Language runtimes to include.
    pub runtimes: Vec<RuntimeKind>,
    /// Additional files to include (source -> dest in initramfs).
    pub extra_files: Vec<(PathBuf, String)>,
    /// Maximum size in bytes (0 = unlimited).
    pub max_size: u64,
    /// Include networking support.
    pub include_networking: bool,
    /// Include DNS resolution support.
    pub include_dns: bool,
}

/// Language runtimes supported by the code executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    Python,
    NodeJs,
    Shell,
}

impl std::fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeKind::Python => write!(f, "python"),
            RuntimeKind::NodeJs => write!(f, "nodejs"),
            RuntimeKind::Shell => write!(f, "shell"),
        }
    }
}

/// Builds a minimal initramfs for MicroVM execution.
pub struct InitramfsBuilder {
    config: InitramfsConfig,
    /// Temporary staging directory.
    staging_dir: PathBuf,
}

impl InitramfsBuilder {
    /// Create a new builder with the given configuration.
    pub fn new(config: InitramfsConfig) -> Result<Self> {
        let staging_dir = std::env::temp_dir().join(format!(
            "forge-initramfs-{}",
            uuid::Uuid::new_v4().to_string().split('-').next().unwrap()
        ));

        Ok(Self {
            config,
            staging_dir,
        })
    }

    /// Build the initramfs.
    pub fn build(&self) -> Result<PathBuf> {
        info!(output = ?self.config.output_path, "Building initramfs");

        // Create staging directory structure
        self.create_directory_structure()?;

        // Create the init script
        self.create_init_script()?;

        // Create essential configuration files
        self.create_config_files()?;

        // Copy language runtimes
        for runtime in &self.config.runtimes {
            self.install_runtime(*runtime)?;
        }

        // Copy additional files
        for (source, dest) in &self.config.extra_files {
            self.copy_file(source, dest)?;
        }

        // Generate the CPIO archive
        let output = self.generate_cpio()?;

        // Clean up staging directory
        self.cleanup()?;

        info!(
            output = ?output,
            "initramfs build complete"
        );

        Ok(output)
    }

    /// Create the minimal directory structure for a Linux root filesystem.
    fn create_directory_structure(&self) -> Result<()> {
        let dirs = [
            "bin",
            "dev",
            "etc",
            "lib",
            "lib64",
            "proc",
            "run",
            "sys",
            "tmp",
            "usr/bin",
            "usr/lib",
            "usr/local/bin",
            "var/tmp",
            "workspace",
            "opt/forge",
        ];

        for dir in &dirs {
            fs::create_dir_all(self.staging_dir.join(dir))
                .with_context(|| format!("Failed to create directory: {}", dir))?;
        }

        debug!("Created directory structure");
        Ok(())
    }

    /// Create the /init script -- the first process run by the kernel.
    fn create_init_script(&self) -> Result<()> {
        let init_script = r#"#!/bin/sh
# FORGE MicroVM Init Script
# Minimal init for code execution environments

set -e

# Mount essential filesystems
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs tmpfs /tmp -o mode=1777,size=64m
mount -t tmpfs tmpfs /run -o mode=755

# Set up hostname
hostname forge-executor

# Set up networking (if configured)
if [ -f /etc/forge/network ]; then
    ip link set lo up
    # Additional network setup from config
    . /etc/forge/network
fi

# Set up DNS resolution
if [ -f /etc/resolv.conf ]; then
    :  # resolv.conf already present
else
    echo "nameserver 8.8.8.8" > /etc/resolv.conf
fi

# Set resource limits
ulimit -n 1024     # Max open files
ulimit -u 64       # Max processes
ulimit -v 536870912  # Max virtual memory (512MB)

# Export environment
export HOME=/workspace
export TMPDIR=/tmp
export LANG=C.UTF-8
export FORGE_EXECUTOR=1

# Signal readiness
echo "FORGE_READY" > /dev/console 2>/dev/null || true

# Execute the workload
# The command is passed via kernel cmdline or /etc/forge/command
if [ -f /etc/forge/command ]; then
    exec sh -c "$(cat /etc/forge/command)"
elif [ -n "$FORGE_CMD" ]; then
    exec sh -c "$FORGE_CMD"
else
    # Wait for command via virtio-serial or vsock
    exec /opt/forge/agent
fi

# Should not reach here
poweroff -f
"#;

        let init_path = self.staging_dir.join("init");
        fs::write(&init_path, init_script)?;
        fs::set_permissions(&init_path, fs::Permissions::from_mode(0o755))?;

        debug!("Created init script");
        Ok(())
    }

    /// Create essential configuration files.
    fn create_config_files(&self) -> Result<()> {
        // /etc/passwd
        fs::write(
            self.staging_dir.join("etc/passwd"),
            "root:x:0:0:root:/workspace:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        )?;

        // /etc/group
        fs::write(
            self.staging_dir.join("etc/group"),
            "root:x:0:\nnogroup:x:65534:\n",
        )?;

        // /etc/hostname
        fs::write(
            self.staging_dir.join("etc/hostname"),
            "forge-executor\n",
        )?;

        // /etc/hosts
        fs::write(
            self.staging_dir.join("etc/hosts"),
            "127.0.0.1 localhost forge-executor\n::1 localhost\n",
        )?;

        // /etc/resolv.conf
        if self.config.include_dns {
            fs::write(
                self.staging_dir.join("etc/resolv.conf"),
                "nameserver 8.8.8.8\nnameserver 8.8.4.4\noptions ndots:0 timeout:2 attempts:1\n",
            )?;
        }

        // /etc/nsswitch.conf
        fs::write(
            self.staging_dir.join("etc/nsswitch.conf"),
            "hosts: files dns\n",
        )?;

        // Create FORGE config directory
        fs::create_dir_all(self.staging_dir.join("etc/forge"))?;

        // Network configuration
        if self.config.include_networking {
            fs::write(
                self.staging_dir.join("etc/forge/network"),
                "# FORGE network configuration\nip link set lo up\n",
            )?;
        }

        debug!("Created configuration files");
        Ok(())
    }

    /// Install a language runtime into the initramfs.
    fn install_runtime(&self, runtime: RuntimeKind) -> Result<()> {
        match runtime {
            RuntimeKind::Python => self.install_python_runtime(),
            RuntimeKind::NodeJs => self.install_nodejs_runtime(),
            RuntimeKind::Shell => self.install_shell_runtime(),
        }
    }

    /// Install a minimal Python runtime.
    fn install_python_runtime(&self) -> Result<()> {
        // Create a wrapper script that will use the host Python or a bundled one
        let wrapper = r#"#!/bin/sh
# FORGE Python executor wrapper
# Executes Python code with sandboxing constraints

SCRIPT_FILE="$1"
shift

if [ -z "$SCRIPT_FILE" ]; then
    echo "Usage: forge-python <script.py> [args...]" >&2
    exit 1
fi

# Set Python to unbuffered mode for real-time output
export PYTHONUNBUFFERED=1
export PYTHONDONTWRITEBYTECODE=1
export PYTHONHASHSEED=random

# Disable import of user site-packages
export PYTHONNOUSERSITE=1

# Execute with timeout
exec timeout --signal=KILL 300 python3 "$SCRIPT_FILE" "$@"
"#;

        let wrapper_path = self.staging_dir.join("usr/local/bin/forge-python");
        fs::write(&wrapper_path, wrapper)?;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755))?;

        info!("Installed Python runtime wrapper");
        Ok(())
    }

    /// Install a minimal Node.js runtime.
    fn install_nodejs_runtime(&self) -> Result<()> {
        let wrapper = r#"#!/bin/sh
# FORGE Node.js executor wrapper
# Executes JavaScript/TypeScript code with sandboxing constraints

SCRIPT_FILE="$1"
shift

if [ -z "$SCRIPT_FILE" ]; then
    echo "Usage: forge-node <script.js> [args...]" >&2
    exit 1
fi

# Disable npm/node telemetry
export NO_UPDATE_NOTIFIER=1
export NODE_NO_WARNINGS=1

# Set memory limit
export NODE_OPTIONS="--max-old-space-size=256"

# Execute with timeout
exec timeout --signal=KILL 300 node "$SCRIPT_FILE" "$@"
"#;

        let wrapper_path = self.staging_dir.join("usr/local/bin/forge-node");
        fs::write(&wrapper_path, wrapper)?;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755))?;

        info!("Installed Node.js runtime wrapper");
        Ok(())
    }

    /// Install shell execution support.
    fn install_shell_runtime(&self) -> Result<()> {
        let wrapper = r#"#!/bin/sh
# FORGE Shell executor wrapper
SCRIPT_FILE="$1"
shift

if [ -z "$SCRIPT_FILE" ]; then
    echo "Usage: forge-shell <script.sh> [args...]" >&2
    exit 1
fi

exec timeout --signal=KILL 60 sh "$SCRIPT_FILE" "$@"
"#;

        let wrapper_path = self.staging_dir.join("usr/local/bin/forge-shell");
        fs::write(&wrapper_path, wrapper)?;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755))?;

        info!("Installed shell runtime wrapper");
        Ok(())
    }

    /// Copy a file into the staging directory.
    fn copy_file(&self, source: &Path, dest: &str) -> Result<()> {
        let dest_path = self.staging_dir.join(dest.trim_start_matches('/'));
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, &dest_path)
            .with_context(|| format!("Failed to copy {:?} to {:?}", source, dest_path))?;
        debug!(source = ?source, dest = dest, "Copied file");
        Ok(())
    }

    /// Generate a CPIO archive from the staging directory.
    fn generate_cpio(&self) -> Result<PathBuf> {
        let output = &self.config.output_path;

        // Ensure output directory exists
        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent)?;
        }

        // Build a file list for the CPIO archive.
        // In production, this would use the cpio format directly.
        // Here we create a manifest that can be processed by `gen_init_cpio` or similar.
        let manifest_path = self.staging_dir.join("../.forge-manifest");
        let mut manifest = File::create(&manifest_path)?;

        writeln!(manifest, "# FORGE initramfs manifest")?;
        writeln!(manifest, "# Generated at {}", chrono::Utc::now())?;

        self.write_manifest_recursive(&self.staging_dir, "", &mut manifest)?;

        // In a real implementation, we would invoke:
        // find . | cpio --quiet -o -H newc | gzip > $output
        // For now, create a placeholder that documents the structure.
        let mut output_file = File::create(output)?;
        output_file.write_all(b"#!/bin/sh\n# FORGE initramfs placeholder\n")?;
        output_file.write_all(
            format!(
                "# Build with: cd {} && find . | cpio --quiet -o -H newc | gzip > {}\n",
                self.staging_dir.display(),
                output.display()
            )
            .as_bytes(),
        )?;

        debug!(output = ?output, "Generated CPIO archive reference");
        Ok(output.clone())
    }

    /// Recursively write directory contents to the manifest.
    fn write_manifest_recursive(
        &self,
        dir: &Path,
        prefix: &str,
        manifest: &mut File,
    ) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let full_prefix = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{}/{}", prefix, name_str)
            };

            if path.is_dir() {
                writeln!(manifest, "dir /{} 0755 0 0", full_prefix)?;
                self.write_manifest_recursive(&path, &full_prefix, manifest)?;
            } else {
                let metadata = fs::metadata(&path)?;
                let mode = metadata.permissions().mode() & 0o7777;
                writeln!(
                    manifest,
                    "file /{} {} 0{:o} 0 0",
                    full_prefix,
                    path.display(),
                    mode
                )?;
            }
        }
        Ok(())
    }

    /// Clean up the staging directory.
    fn cleanup(&self) -> Result<()> {
        fs::remove_dir_all(&self.staging_dir).ok();
        debug!("Cleaned up staging directory");
        Ok(())
    }
}

impl Default for InitramfsConfig {
    fn default() -> Self {
        Self {
            output_path: PathBuf::from("/var/lib/forge/initramfs/forge-initramfs.cpio.gz"),
            runtimes: vec![RuntimeKind::Python, RuntimeKind::Shell],
            extra_files: Vec::new(),
            max_size: 64 * 1024 * 1024, // 64MB
            include_networking: true,
            include_dns: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runtime_kind_display() {
        assert_eq!(format!("{}", RuntimeKind::Python), "python");
        assert_eq!(format!("{}", RuntimeKind::NodeJs), "nodejs");
        assert_eq!(format!("{}", RuntimeKind::Shell), "shell");
    }

    #[test]
    fn test_default_config() {
        let config = InitramfsConfig::default();
        assert_eq!(config.runtimes.len(), 2);
        assert!(config.include_networking);
        assert!(config.include_dns);
    }
}
