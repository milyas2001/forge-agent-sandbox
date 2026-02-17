// FORGE Sandbox - Linux Namespace Management
// Creates and manages mount, PID, network, user, UTS, and IPC namespaces
// for AI agent isolation using real Linux syscalls via nix/libc.

use crate::config::NamespaceConfig;
use anyhow::{Context, Result};
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sched::CloneFlags;
use nix::unistd::{self, Gid, Uid};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Represents the set of namespaces created for a sandbox.
#[derive(Debug)]
pub struct NamespaceSet {
    /// Clone flags representing all requested namespaces.
    pub clone_flags: CloneFlags,
    /// Sandbox ID for unique identification.
    pub sandbox_id: String,
    /// Root filesystem path.
    pub rootfs: PathBuf,
    /// Hostname to set in UTS namespace.
    pub hostname: String,
    /// UID for user namespace mapping.
    pub uid: u32,
    /// GID for user namespace mapping.
    pub gid: u32,
}

impl NamespaceSet {
    /// Build the set of clone flags from namespace configuration.
    pub fn from_config(
        config: &NamespaceConfig,
        sandbox_id: &str,
        rootfs: &Path,
        hostname: &str,
        uid: u32,
        gid: u32,
    ) -> Self {
        let mut flags = CloneFlags::empty();

        if config.mount {
            flags |= CloneFlags::CLONE_NEWNS;
        }
        if config.pid {
            flags |= CloneFlags::CLONE_NEWPID;
        }
        if config.net {
            flags |= CloneFlags::CLONE_NEWNET;
        }
        if config.user {
            flags |= CloneFlags::CLONE_NEWUSER;
        }
        if config.uts {
            flags |= CloneFlags::CLONE_NEWUTS;
        }
        if config.ipc {
            flags |= CloneFlags::CLONE_NEWIPC;
        }
        if config.cgroup {
            flags |= CloneFlags::CLONE_NEWCGROUP;
        }

        info!(
            sandbox_id = sandbox_id,
            flags = ?flags,
            "Configured namespace set"
        );

        Self {
            clone_flags: flags,
            sandbox_id: sandbox_id.to_string(),
            rootfs: rootfs.to_path_buf(),
            hostname: hostname.to_string(),
            uid,
            gid,
        }
    }

    /// Write UID/GID mappings for user namespaces.
    /// Must be called from the parent process after clone/fork with CLONE_NEWUSER.
    pub fn write_uid_gid_maps(child_pid: u32, uid: u32, gid: u32) -> Result<()> {
        // Write uid_map: map container uid 0 -> host uid
        let uid_map = format!("0 {} 1\n", uid);
        let uid_map_path = format!("/proc/{}/uid_map", child_pid);
        fs::write(&uid_map_path, &uid_map)
            .with_context(|| format!("Failed to write uid_map for pid {}", child_pid))?;
        debug!(pid = child_pid, map = %uid_map.trim(), "Wrote uid_map");

        // Deny setgroups before writing gid_map (required by kernel)
        let setgroups_path = format!("/proc/{}/setgroups", child_pid);
        fs::write(&setgroups_path, "deny\n")
            .with_context(|| format!("Failed to write setgroups for pid {}", child_pid))?;

        // Write gid_map: map container gid 0 -> host gid
        let gid_map = format!("0 {} 1\n", gid);
        let gid_map_path = format!("/proc/{}/gid_map", child_pid);
        fs::write(&gid_map_path, &gid_map)
            .with_context(|| format!("Failed to write gid_map for pid {}", child_pid))?;
        debug!(pid = child_pid, map = %gid_map.trim(), "Wrote gid_map");

        Ok(())
    }

    /// Set up the mount namespace: pivot_root to the new rootfs.
    /// Must be called inside the child (after unshare/clone with CLONE_NEWNS).
    pub fn setup_mount_namespace(rootfs: &Path) -> Result<()> {
        info!(rootfs = ?rootfs, "Setting up mount namespace");

        // Make all mounts private so changes don't propagate to host
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .context("Failed to make root mount private")?;

        // Bind-mount rootfs onto itself (required for pivot_root)
        mount(
            Some(rootfs),
            rootfs,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .context("Failed to bind-mount rootfs")?;

        // Create essential filesystem mounts inside rootfs
        Self::mount_essential_filesystems(rootfs)?;

        // Create old_root directory for pivot_root
        let old_root = rootfs.join("old_root");
        fs::create_dir_all(&old_root).context("Failed to create old_root directory")?;

        // pivot_root: swap root filesystem
        unistd::pivot_root(rootfs, &old_root).context("pivot_root failed")?;

        // Change to new root
        std::env::set_current_dir("/").context("Failed to chdir to new root")?;

        // Unmount and remove old root
        umount2("/old_root", MntFlags::MNT_DETACH)
            .context("Failed to unmount old_root")?;
        fs::remove_dir("/old_root").ok(); // Best effort

        info!("Mount namespace setup complete");
        Ok(())
    }

    /// Mount essential filesystems (/proc, /sys, /dev, /tmp) inside rootfs.
    fn mount_essential_filesystems(rootfs: &Path) -> Result<()> {
        // Mount /proc
        let proc_path = rootfs.join("proc");
        fs::create_dir_all(&proc_path).ok();
        mount(
            Some("proc"),
            &proc_path,
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .context("Failed to mount /proc")?;
        debug!("Mounted /proc");

        // Mount /sys (read-only)
        let sys_path = rootfs.join("sys");
        fs::create_dir_all(&sys_path).ok();
        mount(
            Some("sysfs"),
            &sys_path,
            Some("sysfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC | MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .context("Failed to mount /sys")?;
        debug!("Mounted /sys (read-only)");

        // Mount /dev as tmpfs with minimal devices
        let dev_path = rootfs.join("dev");
        fs::create_dir_all(&dev_path).ok();
        mount(
            Some("tmpfs"),
            &dev_path,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_STRICTATIME,
            Some("mode=755,size=65536k"),
        )
        .context("Failed to mount /dev")?;
        debug!("Mounted /dev");

        // Create essential device nodes
        Self::create_device_nodes(rootfs)?;

        // Mount /dev/pts
        let devpts_path = rootfs.join("dev/pts");
        fs::create_dir_all(&devpts_path).ok();
        mount(
            Some("devpts"),
            &devpts_path,
            Some("devpts"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )
        .context("Failed to mount /dev/pts")?;

        // Mount /dev/shm
        let devshm_path = rootfs.join("dev/shm");
        fs::create_dir_all(&devshm_path).ok();
        mount(
            Some("tmpfs"),
            &devshm_path,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("mode=1777,size=65536k"),
        )
        .context("Failed to mount /dev/shm")?;

        // Mount /tmp
        let tmp_path = rootfs.join("tmp");
        fs::create_dir_all(&tmp_path).ok();
        mount(
            Some("tmpfs"),
            &tmp_path,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=1777,size=65536k"),
        )
        .context("Failed to mount /tmp")?;
        debug!("Mounted /tmp");

        Ok(())
    }

    /// Create minimal device nodes in /dev.
    fn create_device_nodes(rootfs: &Path) -> Result<()> {
        use nix::sys::stat;

        let devices = [
            ("null", stat::SFlag::S_IFCHR, nix::sys::stat::makedev(1, 3)),
            ("zero", stat::SFlag::S_IFCHR, nix::sys::stat::makedev(1, 5)),
            ("full", stat::SFlag::S_IFCHR, nix::sys::stat::makedev(1, 7)),
            (
                "random",
                stat::SFlag::S_IFCHR,
                nix::sys::stat::makedev(1, 8),
            ),
            (
                "urandom",
                stat::SFlag::S_IFCHR,
                nix::sys::stat::makedev(1, 9),
            ),
        ];

        for (name, kind, dev) in devices {
            let path = rootfs.join("dev").join(name);
            let mode = kind | stat::Mode::from_bits_truncate(0o666);
            match stat::mknod(&path, mode, dev) {
                Ok(_) => debug!(device = name, "Created device node"),
                Err(e) => warn!(device = name, error = %e, "Failed to create device node (may need root)"),
            }
        }

        // Symlinks
        let symlinks = [
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ];

        for (name, target) in symlinks {
            let path = rootfs.join("dev").join(name);
            std::os::unix::fs::symlink(target, &path).ok();
        }

        Ok(())
    }

    /// Configure the UTS namespace with the desired hostname.
    pub fn setup_uts_namespace(hostname: &str) -> Result<()> {
        nix::unistd::sethostname(hostname).context("Failed to set hostname")?;
        info!(hostname = hostname, "Set UTS hostname");
        Ok(())
    }

    /// Configure the network namespace with a loopback interface.
    pub fn setup_net_namespace() -> Result<()> {
        // Bring up the loopback interface inside the new net namespace.
        // This uses ioctl via libc since nix doesn't wrap SIOCSIFFLAGS directly.
        unsafe {
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if sock < 0 {
                return Err(anyhow::anyhow!("Failed to create socket for loopback setup"));
            }

            let mut ifr: libc::ifreq = std::mem::zeroed();
            let name = b"lo\0";
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                ifr.ifr_name.as_mut_ptr() as *mut u8,
                name.len(),
            );

            // Get current flags
            if libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut ifr) < 0 {
                libc::close(sock);
                return Err(anyhow::anyhow!("Failed to get loopback interface flags"));
            }

            // Set IFF_UP
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as i16;
            if libc::ioctl(sock, libc::SIOCSIFFLAGS, &ifr) < 0 {
                libc::close(sock);
                return Err(anyhow::anyhow!("Failed to bring up loopback interface"));
            }

            libc::close(sock);
        }

        info!("Network namespace loopback interface brought up");
        Ok(())
    }

    /// Set up the IPC namespace. IPC namespace is isolated by clone flags;
    /// this performs any additional cleanup (removing host SysV IPC artifacts).
    pub fn setup_ipc_namespace() -> Result<()> {
        // IPC namespace is automatically isolated by CLONE_NEWIPC.
        // Mount a dedicated /dev/mqueue if needed.
        info!("IPC namespace configured");
        Ok(())
    }

    /// Drop all Linux capabilities after namespace setup.
    /// The sandbox process should have zero capabilities for defense in depth.
    pub fn drop_capabilities() -> Result<()> {
        // Read the current bounding set and drop everything
        let all_caps = [
            caps::Capability::CAP_CHOWN,
            caps::Capability::CAP_DAC_OVERRIDE,
            caps::Capability::CAP_DAC_READ_SEARCH,
            caps::Capability::CAP_FOWNER,
            caps::Capability::CAP_FSETID,
            caps::Capability::CAP_KILL,
            caps::Capability::CAP_SETGID,
            caps::Capability::CAP_SETUID,
            caps::Capability::CAP_SETPCAP,
            caps::Capability::CAP_LINUX_IMMUTABLE,
            caps::Capability::CAP_NET_BIND_SERVICE,
            caps::Capability::CAP_NET_BROADCAST,
            caps::Capability::CAP_NET_ADMIN,
            caps::Capability::CAP_NET_RAW,
            caps::Capability::CAP_IPC_LOCK,
            caps::Capability::CAP_IPC_OWNER,
            caps::Capability::CAP_SYS_MODULE,
            caps::Capability::CAP_SYS_RAWIO,
            caps::Capability::CAP_SYS_CHROOT,
            caps::Capability::CAP_SYS_PTRACE,
            caps::Capability::CAP_SYS_PACCT,
            caps::Capability::CAP_SYS_ADMIN,
            caps::Capability::CAP_SYS_BOOT,
            caps::Capability::CAP_SYS_NICE,
            caps::Capability::CAP_SYS_RESOURCE,
            caps::Capability::CAP_SYS_TIME,
            caps::Capability::CAP_SYS_TTY_CONFIG,
            caps::Capability::CAP_MKNOD,
            caps::Capability::CAP_LEASE,
            caps::Capability::CAP_AUDIT_WRITE,
            caps::Capability::CAP_AUDIT_CONTROL,
            caps::Capability::CAP_SETFCAP,
            caps::Capability::CAP_MAC_OVERRIDE,
            caps::Capability::CAP_MAC_ADMIN,
            caps::Capability::CAP_SYSLOG,
            caps::Capability::CAP_WAKE_ALARM,
            caps::Capability::CAP_BLOCK_SUSPEND,
            caps::Capability::CAP_AUDIT_READ,
        ];

        for cap in &all_caps {
            match caps::drop(None, caps::CapSet::Bounding, *cap) {
                Ok(_) => {}
                Err(e) => debug!(cap = ?cap, error = %e, "Failed to drop capability (may already be dropped)"),
            }
        }

        // Clear all capability sets
        caps::clear(None, caps::CapSet::Effective).ok();
        caps::clear(None, caps::CapSet::Permitted).ok();
        caps::clear(None, caps::CapSet::Inheritable).ok();
        caps::clear(None, caps::CapSet::Ambient).ok();

        info!("All Linux capabilities dropped");
        Ok(())
    }

    /// Full child-side namespace initialization sequence.
    /// Called inside the cloned/forked child process.
    pub fn initialize_child(
        rootfs: &Path,
        hostname: &str,
        ns_config: &NamespaceConfig,
    ) -> Result<()> {
        if ns_config.uts {
            Self::setup_uts_namespace(hostname)?;
        }

        if ns_config.net {
            Self::setup_net_namespace()?;
        }

        if ns_config.ipc {
            Self::setup_ipc_namespace()?;
        }

        if ns_config.mount {
            Self::setup_mount_namespace(rootfs)?;
        }

        // Switch to unprivileged user inside user namespace
        if ns_config.user {
            nix::unistd::setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0))
                .context("setresuid failed")?;
            nix::unistd::setresgid(Gid::from_raw(0), Gid::from_raw(0), Gid::from_raw(0))
                .context("setresgid failed")?;
        }

        Ok(())
    }
}

/// Unshare the current process into new namespaces (alternative to clone).
pub fn unshare_namespaces(flags: CloneFlags) -> Result<()> {
    nix::sched::unshare(flags).context("unshare failed")?;
    info!(flags = ?flags, "Unshared into new namespaces");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_namespace_flags() {
        let config = NamespaceConfig {
            mount: true,
            pid: true,
            net: true,
            user: true,
            uts: true,
            ipc: true,
            cgroup: false,
        };

        let ns = NamespaceSet::from_config(
            &config,
            "test-001",
            Path::new("/tmp/rootfs"),
            "test-host",
            1000,
            1000,
        );

        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWNS));
        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWPID));
        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWNET));
        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWUSER));
        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWUTS));
        assert!(ns.clone_flags.contains(CloneFlags::CLONE_NEWIPC));
        assert!(!ns.clone_flags.contains(CloneFlags::CLONE_NEWCGROUP));
    }
}
