// FORGE Sandbox - OCI-Compatible Container Runtime
// Manages the full lifecycle of a sandboxed AI agent: create, start, exec, kill, delete.
// Implements the core runtime loop with namespace/cgroup/seccomp orchestration.

use crate::cgroup::CgroupManager;
use crate::config::{ForgeConfig, MountEntry, SandboxConfig};
use crate::namespace::NamespaceSet;
use crate::seccomp;
use anyhow::{Context, Result};
use nix::mount::{mount, MsFlags};
use nix::sys::signal::{self, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{self, ForkResult, Pid};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{debug, error, info, warn};

/// The state of a sandbox instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxState {
    /// Created but not yet started.
    Created,
    /// Running with an active process.
    Running,
    /// Process has exited but sandbox resources are still allocated.
    Stopped,
    /// All resources have been cleaned up.
    Destroyed,
}

impl std::fmt::Display for SandboxState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SandboxState::Created => write!(f, "created"),
            SandboxState::Running => write!(f, "running"),
            SandboxState::Stopped => write!(f, "stopped"),
            SandboxState::Destroyed => write!(f, "destroyed"),
        }
    }
}

/// Represents a running sandbox instance.
pub struct Sandbox {
    /// Unique sandbox identifier.
    pub id: String,
    /// Current state.
    pub state: SandboxState,
    /// PID of the init process inside the sandbox.
    pub init_pid: Option<Pid>,
    /// cgroup manager for resource control.
    pub cgroup: Option<CgroupManager>,
    /// Sandbox configuration.
    pub config: SandboxConfig,
    /// Root filesystem path.
    pub rootfs: PathBuf,
    /// State directory for runtime metadata.
    pub state_dir: PathBuf,
    /// Creation timestamp.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Exit code of the sandbox process (set after exit).
    pub exit_code: Option<i32>,
}

/// The runtime manages multiple sandbox instances.
pub struct Runtime {
    /// Base directory for sandbox state.
    pub state_root: PathBuf,
    /// Active sandboxes indexed by ID.
    pub sandboxes: HashMap<String, Sandbox>,
    /// Shutdown signal.
    pub shutdown: Arc<AtomicBool>,
}

impl Runtime {
    /// Create a new Runtime with the given state directory.
    pub fn new(state_root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&state_root)
            .with_context(|| format!("Failed to create state root: {:?}", state_root))?;

        Ok(Self {
            state_root,
            sandboxes: HashMap::new(),
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Create a new sandbox from configuration.
    pub fn create(&mut self, sandbox_id: &str, config: ForgeConfig) -> Result<&Sandbox> {
        if self.sandboxes.contains_key(sandbox_id) {
            anyhow::bail!("Sandbox '{}' already exists", sandbox_id);
        }

        let state_dir = self.state_root.join(sandbox_id);
        fs::create_dir_all(&state_dir)?;

        let sandbox_config = config.sandbox;
        let rootfs = sandbox_config.rootfs.clone();

        // Validate rootfs exists
        if !rootfs.exists() {
            anyhow::bail!("Root filesystem not found: {:?}", rootfs);
        }

        let sandbox = Sandbox {
            id: sandbox_id.to_string(),
            state: SandboxState::Created,
            init_pid: None,
            cgroup: None,
            config: sandbox_config,
            rootfs,
            state_dir,
            created_at: chrono::Utc::now(),
            exit_code: None,
        };

        // Write state file
        self.write_state_file(sandbox_id, &sandbox)?;

        self.sandboxes.insert(sandbox_id.to_string(), sandbox);

        info!(sandbox_id = sandbox_id, "Sandbox created");
        Ok(&self.sandboxes[sandbox_id])
    }

    /// Start a created sandbox: set up namespaces, cgroups, seccomp, then exec.
    pub fn start(&mut self, sandbox_id: &str) -> Result<()> {
        let sandbox = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("Sandbox '{}' not found", sandbox_id))?;

        if sandbox.state != SandboxState::Created {
            anyhow::bail!(
                "Cannot start sandbox '{}': current state is {}",
                sandbox_id,
                sandbox.state
            );
        }

        // Set up cgroup
        let cgroup = CgroupManager::create(sandbox_id, &sandbox.config.cgroup)?;

        // Set up namespace flags
        let ns_set = NamespaceSet::from_config(
            &sandbox.config.namespaces,
            sandbox_id,
            &sandbox.rootfs,
            &sandbox.config.hostname,
            sandbox.config.uid,
            sandbox.config.gid,
        );

        // Create communication pipe for parent-child synchronization
        let (read_fd, write_fd) = unistd::pipe().context("Failed to create sync pipe")?;

        // Fork into a new process with namespace isolation
        match unsafe { unistd::fork() } {
            Ok(ForkResult::Parent { child }) => {
                // Parent process
                unistd::close(write_fd).ok();

                info!(
                    sandbox_id = sandbox_id,
                    child_pid = child.as_raw(),
                    "Forked sandbox child process"
                );

                // Write UID/GID maps if user namespace is enabled
                if sandbox.config.namespaces.user {
                    NamespaceSet::write_uid_gid_maps(
                        child.as_raw() as u32,
                        sandbox.config.uid,
                        sandbox.config.gid,
                    )?;
                }

                // Signal child that UID/GID maps are ready
                // (child waits on read_fd for parent to close it)
                unistd::close(read_fd).ok();

                // Add child to cgroup
                cgroup.add_process(child.as_raw() as u32)?;

                sandbox.init_pid = Some(child);
                sandbox.cgroup = Some(cgroup);
                sandbox.state = SandboxState::Running;

                self.write_state_file(sandbox_id, sandbox)?;
            }
            Ok(ForkResult::Child) => {
                // Child process -- set up isolation and exec
                unistd::close(read_fd).ok();

                // Unshare into new namespaces
                if let Err(e) = crate::namespace::unshare_namespaces(ns_set.clone_flags) {
                    error!(error = %e, "Failed to unshare namespaces");
                    std::process::exit(1);
                }

                // Wait for parent to write UID/GID maps
                let mut buf = [0u8; 1];
                // read will return 0 when parent closes write_fd
                let _ = unistd::read(write_fd, &mut buf);
                unistd::close(write_fd).ok();

                // Initialize namespace environment
                if let Err(e) = NamespaceSet::initialize_child(
                    &ns_set.rootfs,
                    &ns_set.hostname,
                    &sandbox.config.namespaces,
                ) {
                    error!(error = %e, "Failed to initialize child namespaces");
                    std::process::exit(1);
                }

                // Apply additional bind mounts
                for mount_entry in &sandbox.config.mounts {
                    if let Err(e) = apply_bind_mount(mount_entry) {
                        error!(
                            source = ?mount_entry.source,
                            dest = %mount_entry.destination,
                            error = %e,
                            "Failed to apply bind mount"
                        );
                    }
                }

                // Make rootfs read-only if configured
                if sandbox.config.readonly_rootfs {
                    mount(
                        None::<&str>,
                        "/",
                        None::<&str>,
                        MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_BIND,
                        None::<&str>,
                    )
                    .ok();
                }

                // Drop capabilities
                if let Err(e) = NamespaceSet::drop_capabilities() {
                    warn!(error = %e, "Failed to drop capabilities");
                }

                // Apply seccomp filter (must be last before exec)
                if let Err(e) = seccomp::apply_seccomp_filter(&sandbox.config.seccomp) {
                    error!(error = %e, "Failed to apply seccomp filter");
                    std::process::exit(1);
                }

                // Change to working directory
                std::env::set_current_dir(&sandbox.config.workdir).ok();

                // Execute the command
                if sandbox.config.command.is_empty() {
                    error!("No command specified for sandbox");
                    std::process::exit(1);
                }

                let program = CString::new(sandbox.config.command[0].as_str())
                    .expect("Invalid program name");
                let args: Vec<CString> = sandbox
                    .config
                    .command
                    .iter()
                    .map(|a| CString::new(a.as_str()).expect("Invalid argument"))
                    .collect();

                // Build environment
                let mut env_vars: Vec<CString> = vec![
                    CString::new("PATH=/usr/local/bin:/usr/bin:/bin").unwrap(),
                    CString::new("HOME=/root").unwrap(),
                    CString::new("TERM=xterm-256color").unwrap(),
                    CString::new(format!("FORGE_SANDBOX_ID={}", sandbox_id)).unwrap(),
                ];
                for (k, v) in &sandbox.config.env {
                    env_vars.push(CString::new(format!("{}={}", k, v)).unwrap());
                }

                info!(
                    command = ?sandbox.config.command,
                    "Executing sandbox command"
                );

                // execve replaces the current process
                unistd::execve(&program, &args, &env_vars)
                    .expect("execve failed");

                unreachable!();
            }
            Err(e) => {
                return Err(anyhow::anyhow!("Fork failed: {}", e));
            }
        }

        Ok(())
    }

    /// Wait for a sandbox process to exit and collect its status.
    pub fn wait(&mut self, sandbox_id: &str) -> Result<i32> {
        let sandbox = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("Sandbox '{}' not found", sandbox_id))?;

        let pid = sandbox
            .init_pid
            .ok_or_else(|| anyhow::anyhow!("Sandbox '{}' has no init process", sandbox_id))?;

        info!(sandbox_id = sandbox_id, pid = pid.as_raw(), "Waiting for sandbox process");

        let status = waitpid(pid, None).context("waitpid failed")?;

        let exit_code = match status {
            WaitStatus::Exited(_, code) => code,
            WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
            _ => -1,
        };

        sandbox.exit_code = Some(exit_code);
        sandbox.state = SandboxState::Stopped;

        info!(
            sandbox_id = sandbox_id,
            exit_code = exit_code,
            "Sandbox process exited"
        );

        Ok(exit_code)
    }

    /// Send a signal to the sandbox init process.
    pub fn kill(&mut self, sandbox_id: &str, sig: Signal) -> Result<()> {
        let sandbox = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("Sandbox '{}' not found", sandbox_id))?;

        if sandbox.state != SandboxState::Running {
            anyhow::bail!(
                "Cannot kill sandbox '{}': current state is {}",
                sandbox_id,
                sandbox.state
            );
        }

        if let Some(pid) = sandbox.init_pid {
            signal::kill(pid, sig)
                .with_context(|| format!("Failed to send {:?} to pid {}", sig, pid))?;
            info!(
                sandbox_id = sandbox_id,
                signal = ?sig,
                pid = pid.as_raw(),
                "Sent signal to sandbox"
            );
        }

        Ok(())
    }

    /// Destroy a sandbox: clean up all resources (cgroup, state files).
    pub fn destroy(&mut self, sandbox_id: &str) -> Result<()> {
        if let Some(mut sandbox) = self.sandboxes.remove(sandbox_id) {
            // Kill any remaining processes
            if sandbox.state == SandboxState::Running {
                if let Some(pid) = sandbox.init_pid {
                    signal::kill(pid, Signal::SIGKILL).ok();
                    waitpid(pid, Some(WaitPidFlag::WNOHANG)).ok();
                }
            }

            // Destroy cgroup
            if let Some(ref mut cgroup) = sandbox.cgroup {
                cgroup.destroy()?;
            }

            // Remove state directory
            fs::remove_dir_all(&sandbox.state_dir).ok();

            sandbox.state = SandboxState::Destroyed;
            info!(sandbox_id = sandbox_id, "Sandbox destroyed");
        }

        Ok(())
    }

    /// List all sandbox IDs and their states.
    pub fn list(&self) -> Vec<(&str, SandboxState)> {
        self.sandboxes
            .iter()
            .map(|(id, sb)| (id.as_str(), sb.state))
            .collect()
    }

    /// Get sandbox status information.
    pub fn status(&self, sandbox_id: &str) -> Result<SandboxStatus> {
        let sandbox = self
            .sandboxes
            .get(sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("Sandbox '{}' not found", sandbox_id))?;

        let mut status = SandboxStatus {
            id: sandbox.id.clone(),
            state: sandbox.state,
            pid: sandbox.init_pid.map(|p| p.as_raw() as u32),
            created_at: sandbox.created_at.to_rfc3339(),
            exit_code: sandbox.exit_code,
            memory_usage: None,
            cpu_usage_usec: None,
            pids_current: None,
        };

        // Read resource usage from cgroup if running
        if sandbox.state == SandboxState::Running {
            if let Some(ref cgroup) = sandbox.cgroup {
                status.memory_usage = cgroup.memory_usage().ok();
                status.cpu_usage_usec = cgroup.cpu_stats().ok().map(|s| s.usage_usec);
                status.pids_current = cgroup.pids_current().ok();
            }
        }

        Ok(status)
    }

    /// Write sandbox state to a JSON file for persistence.
    fn write_state_file(&self, sandbox_id: &str, sandbox: &Sandbox) -> Result<()> {
        let state_file = sandbox.state_dir.join("state.json");
        let state_data = serde_json::json!({
            "id": sandbox.id,
            "state": format!("{}", sandbox.state),
            "pid": sandbox.init_pid.map(|p| p.as_raw()),
            "created": sandbox.created_at.to_rfc3339(),
            "rootfs": sandbox.rootfs,
            "hostname": sandbox.config.hostname,
        });

        fs::write(&state_file, serde_json::to_string_pretty(&state_data)?)
            .with_context(|| format!("Failed to write state file for sandbox '{}'", sandbox_id))?;

        Ok(())
    }

    /// Signal the runtime to shut down gracefully.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Check if shutdown has been requested.
    pub fn should_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
}

/// Sandbox status information.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[derive(Default)]
pub struct SandboxStatus {
    pub id: String,
    #[serde(skip)]
    pub state: SandboxState,
    pub pid: Option<u32>,
    pub created_at: String,
    pub exit_code: Option<i32>,
    pub memory_usage: Option<u64>,
    pub cpu_usage_usec: Option<u64>,
    pub pids_current: Option<u64>,
}

use serde::{Deserialize, Serialize};

impl Default for SandboxState {
    fn default() -> Self {
        SandboxState::Created
    }
}

/// Apply a bind mount inside the container.
fn apply_bind_mount(entry: &MountEntry) -> Result<()> {
    let dest = Path::new(&entry.destination);
    fs::create_dir_all(dest).ok();

    let mut flags = MsFlags::MS_BIND | MsFlags::MS_REC;
    if entry.readonly {
        flags |= MsFlags::MS_RDONLY;
    }

    mount(
        Some(&entry.source),
        dest,
        None::<&str>,
        flags,
        None::<&str>,
    )
    .with_context(|| {
        format!(
            "Failed to bind mount {:?} -> {:?}",
            entry.source, entry.destination
        )
    })?;

    // Remount read-only if requested (bind mount ignores MS_RDONLY on first mount)
    if entry.readonly {
        mount(
            None::<&str>,
            dest,
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .ok();
    }

    debug!(
        source = ?entry.source,
        dest = %entry.destination,
        readonly = entry.readonly,
        "Bind mount applied"
    );

    Ok(())
}

/// Create a minimal rootfs for sandbox testing.
pub fn create_minimal_rootfs(path: &Path) -> Result<()> {
    let dirs = [
        "bin", "dev", "etc", "lib", "lib64", "proc", "root", "run",
        "sbin", "sys", "tmp", "usr/bin", "usr/lib", "usr/sbin", "var",
    ];

    for dir in &dirs {
        fs::create_dir_all(path.join(dir))?;
    }

    // Create minimal /etc files
    fs::write(path.join("etc/hostname"), "forge-sandbox\n")?;
    fs::write(path.join("etc/hosts"), "127.0.0.1 localhost\n::1 localhost\n")?;
    fs::write(path.join("etc/resolv.conf"), "nameserver 8.8.8.8\n")?;
    fs::write(path.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/bin/nologin\n")?;
    fs::write(path.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n")?;

    info!(path = ?path, "Created minimal rootfs");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_state_display() {
        assert_eq!(format!("{}", SandboxState::Created), "created");
        assert_eq!(format!("{}", SandboxState::Running), "running");
        assert_eq!(format!("{}", SandboxState::Stopped), "stopped");
        assert_eq!(format!("{}", SandboxState::Destroyed), "destroyed");
    }

    #[test]
    fn test_sandbox_state_transitions() {
        assert_ne!(SandboxState::Created, SandboxState::Running);
        assert_eq!(SandboxState::Created, SandboxState::Created);
    }
}
