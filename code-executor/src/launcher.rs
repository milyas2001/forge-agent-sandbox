// FORGE Code Executor - MicroVM Launcher
// Manages the lifecycle of lightweight MicroVMs for code execution:
// boot (<150ms target), execute, and destroy.
// Supports Firecracker and QEMU microvm machine types.

use crate::executor::{CodeExecutor, ExecutionRequest, ExecutionResult, Language};
use crate::initramfs::{InitramfsBuilder, InitramfsConfig, RuntimeKind};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

/// MicroVM backend type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmBackend {
    /// Firecracker (AWS) - fastest boot times.
    Firecracker,
    /// QEMU with microvm machine type.
    QemuMicrovm,
    /// Process-level isolation (no VM, for development).
    Process,
}

/// MicroVM configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfig {
    /// VM backend to use.
    pub backend: VmBackend,
    /// Number of vCPUs.
    pub vcpus: u32,
    /// Memory in MB.
    pub memory_mb: u32,
    /// Path to the kernel image.
    pub kernel_path: PathBuf,
    /// Path to the initramfs.
    pub initramfs_path: PathBuf,
    /// Kernel command line.
    pub cmdline: String,
    /// Enable networking.
    pub networking: bool,
    /// Boot timeout in milliseconds.
    pub boot_timeout_ms: u64,
    /// Execution timeout in seconds.
    pub exec_timeout_secs: u64,
}

/// Represents a running MicroVM instance.
#[derive(Debug)]
pub struct MicroVm {
    /// Unique VM identifier.
    pub id: String,
    /// Agent that owns this VM.
    pub agent_id: String,
    /// Current state.
    pub state: VmState,
    /// Backend type.
    pub backend: VmBackend,
    /// Process ID of the VMM.
    pub vmm_pid: Option<u32>,
    /// Boot time in milliseconds.
    pub boot_time_ms: Option<u64>,
    /// Creation timestamp.
    pub created_at: chrono::DateTime<Utc>,
    /// VM configuration.
    pub config: VmConfig,
}

/// MicroVM lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmState {
    Creating,
    Booting,
    Ready,
    Executing,
    Stopping,
    Stopped,
    Failed,
}

/// MicroVM launcher manages a pool of VMs for code execution.
pub struct Launcher {
    /// Active VMs indexed by ID.
    vms: Arc<RwLock<HashMap<String, MicroVm>>>,
    /// Code executor for process-mode fallback.
    executor: Arc<CodeExecutor>,
    /// Default VM configuration.
    default_config: VmConfig,
    /// VM counter.
    vm_counter: AtomicU64,
    /// Maximum concurrent VMs.
    max_vms: usize,
    /// Pool of pre-warmed VMs.
    warm_pool: Arc<RwLock<Vec<String>>>,
    /// Statistics.
    stats: Arc<RwLock<LauncherStats>>,
}

/// Launcher statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LauncherStats {
    pub total_boots: u64,
    pub total_executions: u64,
    pub avg_boot_ms: f64,
    pub min_boot_ms: u64,
    pub max_boot_ms: u64,
    pub active_vms: u64,
    pub warm_pool_size: u64,
    pub failed_boots: u64,
}

impl Launcher {
    /// Create a new MicroVM launcher.
    pub async fn new(
        default_config: VmConfig,
        max_vms: usize,
        scratch_dir: PathBuf,
    ) -> Result<Self> {
        let executor = Arc::new(CodeExecutor::new(scratch_dir, max_vms)?);

        Ok(Self {
            vms: Arc::new(RwLock::new(HashMap::new())),
            executor,
            default_config,
            vm_counter: AtomicU64::new(0),
            max_vms,
            warm_pool: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(RwLock::new(LauncherStats::default())),
        })
    }

    /// Boot a new MicroVM for the given agent.
    /// Target: <150ms from call to ready state.
    pub async fn boot(&self, agent_id: &str, config: Option<VmConfig>) -> Result<String> {
        let start = Instant::now();

        // Check if we have a warm VM available
        {
            let mut pool = self.warm_pool.write().await;
            if let Some(vm_id) = pool.pop() {
                let mut vms = self.vms.write().await;
                if let Some(vm) = vms.get_mut(&vm_id) {
                    vm.agent_id = agent_id.to_string();
                    vm.state = VmState::Ready;
                    let boot_ms = start.elapsed().as_millis() as u64;
                    info!(
                        vm_id = %vm_id,
                        agent_id = agent_id,
                        boot_ms = boot_ms,
                        "Assigned warm VM from pool"
                    );
                    return Ok(vm_id);
                }
            }
        }

        // Check capacity
        let current = self.vms.read().await.len();
        if current >= self.max_vms {
            anyhow::bail!(
                "Maximum VM limit reached ({}/{})",
                current,
                self.max_vms
            );
        }

        let vm_num = self.vm_counter.fetch_add(1, Ordering::SeqCst);
        let vm_id = format!("forge-vm-{:06}", vm_num);
        let config = config.unwrap_or_else(|| self.default_config.clone());

        info!(
            vm_id = %vm_id,
            agent_id = agent_id,
            backend = ?config.backend,
            vcpus = config.vcpus,
            memory_mb = config.memory_mb,
            "Booting MicroVM"
        );

        let mut vm = MicroVm {
            id: vm_id.clone(),
            agent_id: agent_id.to_string(),
            state: VmState::Creating,
            backend: config.backend,
            vmm_pid: None,
            boot_time_ms: None,
            created_at: Utc::now(),
            config: config.clone(),
        };

        // Boot the VM based on backend
        match config.backend {
            VmBackend::Firecracker => {
                vm.state = VmState::Booting;
                self.boot_firecracker(&vm_id, &config).await?;
            }
            VmBackend::QemuMicrovm => {
                vm.state = VmState::Booting;
                self.boot_qemu_microvm(&vm_id, &config).await?;
            }
            VmBackend::Process => {
                // Process mode: no actual VM, use direct process execution
                vm.state = VmState::Ready;
            }
        }

        let boot_ms = start.elapsed().as_millis() as u64;
        vm.boot_time_ms = Some(boot_ms);
        vm.state = VmState::Ready;

        // Update stats
        {
            let mut stats = self.stats.write().await;
            stats.total_boots += 1;
            stats.active_vms = (current + 1) as u64;
            if boot_ms < stats.min_boot_ms || stats.min_boot_ms == 0 {
                stats.min_boot_ms = boot_ms;
            }
            if boot_ms > stats.max_boot_ms {
                stats.max_boot_ms = boot_ms;
            }
            stats.avg_boot_ms = (stats.avg_boot_ms * (stats.total_boots - 1) as f64
                + boot_ms as f64)
                / stats.total_boots as f64;
        }

        info!(
            vm_id = %vm_id,
            boot_ms = boot_ms,
            target_ms = 150,
            on_target = boot_ms <= 150,
            "MicroVM booted"
        );

        self.vms.write().await.insert(vm_id.clone(), vm);
        Ok(vm_id)
    }

    /// Execute code inside a MicroVM.
    pub async fn execute(
        &self,
        vm_id: &str,
        code: &str,
        language: Language,
    ) -> Result<ExecutionResult> {
        // Verify VM exists and is ready
        {
            let mut vms = self.vms.write().await;
            let vm = vms
                .get_mut(vm_id)
                .ok_or_else(|| anyhow::anyhow!("VM '{}' not found", vm_id))?;

            if vm.state != VmState::Ready {
                anyhow::bail!("VM '{}' is not ready (state: {:?})", vm_id, vm.state);
            }

            vm.state = VmState::Executing;
        }

        let agent_id = {
            let vms = self.vms.read().await;
            vms.get(vm_id).unwrap().agent_id.clone()
        };

        let request = ExecutionRequest {
            id: format!("{}-exec-{}", vm_id, uuid::Uuid::new_v4()),
            agent_id: agent_id.clone(),
            code: code.to_string(),
            language,
            stdin: None,
            timeout_secs: 300,
            env: HashMap::new(),
            workdir: "/workspace".to_string(),
            max_output_bytes: 1024 * 1024,
        };

        let result = self.executor.execute(request).await;

        // Update VM state
        {
            let mut vms = self.vms.write().await;
            if let Some(vm) = vms.get_mut(vm_id) {
                vm.state = VmState::Ready;
            }
        }

        // Update stats
        {
            let mut stats = self.stats.write().await;
            stats.total_executions += 1;
        }

        Ok(result)
    }

    /// Destroy a MicroVM and release its resources.
    pub async fn destroy(&self, vm_id: &str) -> Result<()> {
        let vm = {
            let mut vms = self.vms.write().await;
            vms.remove(vm_id)
        };

        if let Some(mut vm) = vm {
            vm.state = VmState::Stopping;

            // Kill the VMM process if running
            if let Some(pid) = vm.vmm_pid {
                info!(vm_id = vm_id, pid = pid, "Killing VMM process");
                unsafe {
                    libc::kill(pid as i32, libc::SIGKILL);
                }
            }

            vm.state = VmState::Stopped;

            // Update stats
            {
                let mut stats = self.stats.write().await;
                stats.active_vms = stats.active_vms.saturating_sub(1);
            }

            info!(vm_id = vm_id, "MicroVM destroyed");
        }

        Ok(())
    }

    /// Destroy all VMs.
    pub async fn destroy_all(&self) -> Result<()> {
        let vm_ids: Vec<String> = {
            let vms = self.vms.read().await;
            vms.keys().cloned().collect()
        };

        for vm_id in vm_ids {
            self.destroy(&vm_id).await?;
        }

        Ok(())
    }

    /// Pre-warm VMs for faster execution.
    pub async fn prewarm(&self, count: usize) -> Result<()> {
        info!(count = count, "Pre-warming VM pool");

        for _ in 0..count {
            let vm_id = self.boot("__prewarm__", None).await?;
            self.warm_pool.write().await.push(vm_id);
        }

        let mut stats = self.stats.write().await;
        stats.warm_pool_size = self.warm_pool.read().await.len() as u64;

        Ok(())
    }

    /// Get launcher statistics.
    pub async fn get_stats(&self) -> LauncherStats {
        self.stats.read().await.clone()
    }

    /// List all VMs.
    pub async fn list_vms(&self) -> Vec<(String, VmState, String)> {
        self.vms
            .read()
            .await
            .iter()
            .map(|(id, vm)| (id.clone(), vm.state, vm.agent_id.clone()))
            .collect()
    }

    /// Boot a Firecracker MicroVM.
    async fn boot_firecracker(&self, vm_id: &str, config: &VmConfig) -> Result<()> {
        // In production, this would:
        // 1. Create a Firecracker API socket
        // 2. Configure the VM via the Firecracker API
        // 3. Set boot source (kernel + initramfs)
        // 4. Configure drives, network interfaces
        // 5. Start the VM via InstanceStart action
        //
        // Firecracker boot sequence:
        // PUT /boot-source { kernel_image_path, initrd_path, boot_args }
        // PUT /machine-config { vcpu_count, mem_size_mib }
        // PUT /actions { action_type: "InstanceStart" }

        debug!(
            vm_id = vm_id,
            kernel = ?config.kernel_path,
            initramfs = ?config.initramfs_path,
            "Would boot Firecracker VM"
        );

        Ok(())
    }

    /// Boot a QEMU MicroVM.
    async fn boot_qemu_microvm(&self, vm_id: &str, config: &VmConfig) -> Result<()> {
        // In production, this would invoke:
        // qemu-system-x86_64 \
        //   -M microvm,x-option-roms=off,pit=off,pic=off,isa-serial=on \
        //   -cpu host -enable-kvm \
        //   -m {memory_mb} -smp {vcpus} \
        //   -kernel {kernel_path} \
        //   -initrd {initramfs_path} \
        //   -append "{cmdline}" \
        //   -nodefaults -no-user-config \
        //   -nographic \
        //   -serial stdio \
        //   -device virtio-serial-device \
        //   -chardev socket,id=vsock,path=/tmp/{vm_id}.sock,server,nowait

        debug!(
            vm_id = vm_id,
            "Would boot QEMU microvm"
        );

        Ok(())
    }
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            backend: VmBackend::Process,
            vcpus: 1,
            memory_mb: 256,
            kernel_path: PathBuf::from("/var/lib/forge/vmlinux"),
            initramfs_path: PathBuf::from("/var/lib/forge/initramfs/forge-initramfs.cpio.gz"),
            cmdline: "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux quiet".to_string(),
            networking: false,
            boot_timeout_ms: 150,
            exec_timeout_secs: 300,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_process_mode_boot() {
        let config = VmConfig {
            backend: VmBackend::Process,
            ..VmConfig::default()
        };

        let launcher = Launcher::new(
            config,
            10,
            std::env::temp_dir().join("forge-test"),
        )
        .await
        .unwrap();

        let vm_id = launcher.boot("test-agent", None).await.unwrap();
        assert!(vm_id.starts_with("forge-vm-"));

        let vms = launcher.list_vms().await;
        assert_eq!(vms.len(), 1);

        launcher.destroy(&vm_id).await.unwrap();
        let vms = launcher.list_vms().await;
        assert_eq!(vms.len(), 0);
    }

    #[test]
    fn test_default_config() {
        let config = VmConfig::default();
        assert_eq!(config.vcpus, 1);
        assert_eq!(config.memory_mb, 256);
        assert_eq!(config.backend, VmBackend::Process);
    }
}
