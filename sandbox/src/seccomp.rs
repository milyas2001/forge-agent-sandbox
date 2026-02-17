// FORGE Sandbox - seccomp-BPF Profile Generator
// Generates and loads seccomp-BPF filters tailored for AI agent workloads.
// Uses direct BPF syscall filter programs via libc for maximum control.

use crate::config::SeccompConfig;
use anyhow::{Context, Result};
use std::collections::HashSet;
use tracing::{debug, info, warn};

// --- Syscall numbers for x86_64 (from Linux kernel headers) ---
// Only the ones we need for filter construction.

pub const SYS_READ: u32 = 0;
pub const SYS_WRITE: u32 = 1;
pub const SYS_OPEN: u32 = 2;
pub const SYS_CLOSE: u32 = 3;
pub const SYS_STAT: u32 = 4;
pub const SYS_FSTAT: u32 = 5;
pub const SYS_LSTAT: u32 = 6;
pub const SYS_POLL: u32 = 7;
pub const SYS_LSEEK: u32 = 8;
pub const SYS_MMAP: u32 = 9;
pub const SYS_MPROTECT: u32 = 10;
pub const SYS_MUNMAP: u32 = 11;
pub const SYS_BRK: u32 = 12;
pub const SYS_RT_SIGACTION: u32 = 13;
pub const SYS_RT_SIGPROCMASK: u32 = 14;
pub const SYS_RT_SIGRETURN: u32 = 15;
pub const SYS_IOCTL: u32 = 16;
pub const SYS_PREAD64: u32 = 17;
pub const SYS_PWRITE64: u32 = 18;
pub const SYS_READV: u32 = 19;
pub const SYS_WRITEV: u32 = 20;
pub const SYS_ACCESS: u32 = 21;
pub const SYS_PIPE: u32 = 22;
pub const SYS_SELECT: u32 = 23;
pub const SYS_SCHED_YIELD: u32 = 24;
pub const SYS_MREMAP: u32 = 25;
pub const SYS_DUP: u32 = 32;
pub const SYS_DUP2: u32 = 33;
pub const SYS_NANOSLEEP: u32 = 35;
pub const SYS_GETPID: u32 = 39;
pub const SYS_SOCKET: u32 = 41;
pub const SYS_CONNECT: u32 = 42;
pub const SYS_ACCEPT: u32 = 43;
pub const SYS_SENDTO: u32 = 44;
pub const SYS_RECVFROM: u32 = 45;
pub const SYS_SENDMSG: u32 = 46;
pub const SYS_RECVMSG: u32 = 47;
pub const SYS_SHUTDOWN: u32 = 48;
pub const SYS_BIND: u32 = 49;
pub const SYS_LISTEN: u32 = 50;
pub const SYS_GETSOCKNAME: u32 = 51;
pub const SYS_GETPEERNAME: u32 = 52;
pub const SYS_SETSOCKOPT: u32 = 54;
pub const SYS_GETSOCKOPT: u32 = 55;
pub const SYS_CLONE: u32 = 56;
pub const SYS_FORK: u32 = 57;
pub const SYS_EXECVE: u32 = 59;
pub const SYS_EXIT: u32 = 60;
pub const SYS_WAIT4: u32 = 61;
pub const SYS_KILL: u32 = 62;
pub const SYS_UNAME: u32 = 63;
pub const SYS_FCNTL: u32 = 72;
pub const SYS_FLOCK: u32 = 73;
pub const SYS_FSYNC: u32 = 74;
pub const SYS_FDATASYNC: u32 = 75;
pub const SYS_TRUNCATE: u32 = 76;
pub const SYS_FTRUNCATE: u32 = 77;
pub const SYS_GETDENTS: u32 = 78;
pub const SYS_GETCWD: u32 = 79;
pub const SYS_CHDIR: u32 = 80;
pub const SYS_RENAME: u32 = 82;
pub const SYS_MKDIR: u32 = 83;
pub const SYS_RMDIR: u32 = 84;
pub const SYS_LINK: u32 = 86;
pub const SYS_UNLINK: u32 = 87;
pub const SYS_READLINK: u32 = 89;
pub const SYS_CHMOD: u32 = 90;
pub const SYS_FCHMOD: u32 = 91;
pub const SYS_UMASK: u32 = 95;
pub const SYS_GETTIMEOFDAY: u32 = 96;
pub const SYS_GETUID: u32 = 102;
pub const SYS_GETGID: u32 = 104;
pub const SYS_GETEUID: u32 = 107;
pub const SYS_GETEGID: u32 = 108;
pub const SYS_GETPPID: u32 = 110;
pub const SYS_GETPGRP: u32 = 111;
pub const SYS_SETSID: u32 = 112;
pub const SYS_GETGROUPS: u32 = 115;
pub const SYS_SIGALTSTACK: u32 = 131;
pub const SYS_STATFS: u32 = 137;
pub const SYS_FSTATFS: u32 = 138;
pub const SYS_PRCTL: u32 = 157;
pub const SYS_ARCH_PRCTL: u32 = 158;
pub const SYS_GETTID: u32 = 186;
pub const SYS_FUTEX: u32 = 202;
pub const SYS_SET_TID_ADDRESS: u32 = 218;
pub const SYS_CLOCK_GETTIME: u32 = 228;
pub const SYS_CLOCK_GETRES: u32 = 229;
pub const SYS_CLOCK_NANOSLEEP: u32 = 230;
pub const SYS_EXIT_GROUP: u32 = 231;
pub const SYS_EPOLL_WAIT: u32 = 232;
pub const SYS_EPOLL_CTL: u32 = 233;
pub const SYS_TGKILL: u32 = 234;
pub const SYS_OPENAT: u32 = 257;
pub const SYS_MKDIRAT: u32 = 258;
pub const SYS_NEWFSTATAT: u32 = 262;
pub const SYS_UNLINKAT: u32 = 263;
pub const SYS_RENAMEAT: u32 = 264;
pub const SYS_SET_ROBUST_LIST: u32 = 273;
pub const SYS_GET_ROBUST_LIST: u32 = 274;
pub const SYS_EPOLL_CREATE1: u32 = 291;
pub const SYS_DUP3: u32 = 292;
pub const SYS_PIPE2: u32 = 293;
pub const SYS_PREADV: u32 = 295;
pub const SYS_PWRITEV: u32 = 296;
pub const SYS_PRLIMIT64: u32 = 302;
pub const SYS_GETRANDOM: u32 = 318;
pub const SYS_MEMFD_CREATE: u32 = 319;
pub const SYS_STATX: u32 = 332;
pub const SYS_RSEQ: u32 = 334;
pub const SYS_CLONE3: u32 = 435;
pub const SYS_CLOSE_RANGE: u32 = 436;
pub const SYS_GETDENTS64: u32 = 217;
pub const SYS_MADVISE: u32 = 28;
pub const SYS_SOCKETPAIR: u32 = 53;
pub const SYS_EVENTFD2: u32 = 290;
pub const SYS_TIMERFD_CREATE: u32 = 283;
pub const SYS_TIMERFD_SETTIME: u32 = 286;
pub const SYS_TIMERFD_GETTIME: u32 = 287;
pub const SYS_SIGNALFD4: u32 = 289;

// BPF instruction constants
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// seccomp return actions
const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
const SECCOMP_RET_LOG: u32 = 0x7ffc0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;

// seccomp data offsets
const SECCOMP_DATA_NR_OFFSET: u32 = 0; // Offset of syscall number in seccomp_data
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4; // Offset of arch field

// Architecture audit value for x86_64
const AUDIT_ARCH_X86_64: u32 = 0xc000003e;

/// A single BPF instruction (sock_filter struct).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BpfInstruction {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// seccomp filter program (sock_fprog struct).
#[repr(C)]
pub struct BpfProgram {
    pub len: u16,
    pub filter: *const BpfInstruction,
}

/// Generates seccomp-BPF filters for different security profiles.
pub struct SeccompProfileGenerator {
    /// The set of allowed syscall numbers.
    allowed_syscalls: HashSet<u32>,
    /// Action for denied syscalls.
    deny_action: u32,
    /// Profile name for logging.
    profile_name: String,
}

impl SeccompProfileGenerator {
    /// Create a new generator for the specified profile.
    pub fn new(config: &SeccompConfig) -> Self {
        let allowed_syscalls = match config.profile.as_str() {
            "ai-agent" => Self::ai_agent_syscalls(),
            "minimal" => Self::minimal_syscalls(),
            "default" => Self::default_syscalls(),
            _ => Self::ai_agent_syscalls(),
        };

        let deny_action = if config.log_violations {
            SECCOMP_RET_LOG
        } else {
            SECCOMP_RET_KILL_PROCESS
        };

        let mut generator = Self {
            allowed_syscalls,
            deny_action,
            profile_name: config.profile.clone(),
        };

        // Apply additional allowed syscalls
        for syscall_name in &config.additional_allowed {
            if let Some(nr) = Self::syscall_name_to_nr(syscall_name) {
                generator.allowed_syscalls.insert(nr);
            } else {
                warn!(syscall = %syscall_name, "Unknown syscall name in additional_allowed");
            }
        }

        // Apply explicit denials
        for syscall_name in &config.explicit_deny {
            if let Some(nr) = Self::syscall_name_to_nr(syscall_name) {
                generator.allowed_syscalls.remove(&nr);
            }
        }

        info!(
            profile = %generator.profile_name,
            allowed_count = generator.allowed_syscalls.len(),
            "seccomp profile generated"
        );

        generator
    }

    /// Syscalls allowed for AI agent workloads.
    /// Tuned for Python/Node.js ML inference and API calls.
    fn ai_agent_syscalls() -> HashSet<u32> {
        let mut set = HashSet::new();

        // File I/O (needed for model loading, data processing)
        set.extend([
            SYS_READ, SYS_WRITE, SYS_OPEN, SYS_CLOSE, SYS_STAT, SYS_FSTAT,
            SYS_LSTAT, SYS_LSEEK, SYS_PREAD64, SYS_PWRITE64, SYS_READV,
            SYS_WRITEV, SYS_ACCESS, SYS_OPENAT, SYS_NEWFSTATAT, SYS_GETDENTS,
            SYS_GETDENTS64, SYS_FCNTL, SYS_FLOCK, SYS_FSYNC, SYS_FDATASYNC,
            SYS_TRUNCATE, SYS_FTRUNCATE, SYS_GETCWD, SYS_CHDIR, SYS_RENAME,
            SYS_RENAMEAT, SYS_MKDIR, SYS_MKDIRAT, SYS_RMDIR, SYS_LINK,
            SYS_UNLINK, SYS_UNLINKAT, SYS_READLINK, SYS_CHMOD, SYS_FCHMOD,
            SYS_UMASK, SYS_STATFS, SYS_FSTATFS, SYS_STATX,
        ]);

        // Memory management (essential for ML runtimes)
        set.extend([
            SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP, SYS_BRK, SYS_MREMAP,
            SYS_MADVISE, SYS_MEMFD_CREATE,
        ]);

        // Process/thread management
        set.extend([
            SYS_CLONE, SYS_CLONE3, SYS_EXECVE, SYS_EXIT, SYS_EXIT_GROUP,
            SYS_WAIT4, SYS_GETPID, SYS_GETTID, SYS_GETPPID, SYS_GETPGRP,
            SYS_SETSID, SYS_GETUID, SYS_GETGID, SYS_GETEUID, SYS_GETEGID,
            SYS_GETGROUPS, SYS_SET_TID_ADDRESS, SYS_SET_ROBUST_LIST,
            SYS_GET_ROBUST_LIST, SYS_PRLIMIT64, SYS_PRCTL, SYS_ARCH_PRCTL,
            SYS_RSEQ,
        ]);

        // Signals
        set.extend([
            SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN,
            SYS_SIGALTSTACK, SYS_KILL, SYS_TGKILL,
        ]);

        // Networking (for API calls to LLM providers)
        set.extend([
            SYS_SOCKET, SYS_CONNECT, SYS_ACCEPT, SYS_SENDTO, SYS_RECVFROM,
            SYS_SENDMSG, SYS_RECVMSG, SYS_SHUTDOWN, SYS_BIND, SYS_LISTEN,
            SYS_GETSOCKNAME, SYS_GETPEERNAME, SYS_SETSOCKOPT, SYS_GETSOCKOPT,
            SYS_SOCKETPAIR,
        ]);

        // Time (needed for timeouts, scheduling)
        set.extend([
            SYS_GETTIMEOFDAY, SYS_CLOCK_GETTIME, SYS_CLOCK_GETRES,
            SYS_CLOCK_NANOSLEEP, SYS_NANOSLEEP,
        ]);

        // Polling/events (for async I/O)
        set.extend([
            SYS_POLL, SYS_SELECT, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL,
            SYS_EPOLL_WAIT, SYS_EVENTFD2, SYS_TIMERFD_CREATE,
            SYS_TIMERFD_SETTIME, SYS_TIMERFD_GETTIME, SYS_SIGNALFD4,
        ]);

        // Misc
        set.extend([
            SYS_PIPE, SYS_PIPE2, SYS_DUP, SYS_DUP2, SYS_DUP3,
            SYS_IOCTL, SYS_SCHED_YIELD, SYS_FUTEX, SYS_UNAME,
            SYS_GETRANDOM, SYS_CLOSE_RANGE, SYS_PREADV, SYS_PWRITEV,
        ]);

        set
    }

    /// Minimal syscall set -- only what's needed for basic process lifecycle.
    fn minimal_syscalls() -> HashSet<u32> {
        let mut set = HashSet::new();
        set.extend([
            SYS_READ, SYS_WRITE, SYS_CLOSE, SYS_FSTAT, SYS_MMAP,
            SYS_MPROTECT, SYS_MUNMAP, SYS_BRK, SYS_RT_SIGACTION,
            SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN, SYS_EXIT, SYS_EXIT_GROUP,
            SYS_GETPID, SYS_GETTID, SYS_FUTEX, SYS_SET_TID_ADDRESS,
            SYS_SET_ROBUST_LIST, SYS_CLOCK_GETTIME, SYS_GETRANDOM,
            SYS_ARCH_PRCTL, SYS_RSEQ, SYS_SIGALTSTACK, SYS_PRLIMIT64,
        ]);
        set
    }

    /// Default/permissive syscall set (blocks only dangerous syscalls).
    fn default_syscalls() -> HashSet<u32> {
        let mut set = Self::ai_agent_syscalls();
        // Add a few more for compatibility
        set.insert(SYS_FORK);
        set
    }

    /// Convert a syscall name to its number.
    fn syscall_name_to_nr(name: &str) -> Option<u32> {
        match name.to_lowercase().as_str() {
            "read" => Some(SYS_READ),
            "write" => Some(SYS_WRITE),
            "open" => Some(SYS_OPEN),
            "close" => Some(SYS_CLOSE),
            "stat" => Some(SYS_STAT),
            "fstat" => Some(SYS_FSTAT),
            "mmap" => Some(SYS_MMAP),
            "mprotect" => Some(SYS_MPROTECT),
            "munmap" => Some(SYS_MUNMAP),
            "brk" => Some(SYS_BRK),
            "socket" => Some(SYS_SOCKET),
            "connect" => Some(SYS_CONNECT),
            "clone" => Some(SYS_CLONE),
            "fork" => Some(SYS_FORK),
            "execve" => Some(SYS_EXECVE),
            "exit" => Some(SYS_EXIT),
            "exit_group" => Some(SYS_EXIT_GROUP),
            "kill" => Some(SYS_KILL),
            "openat" => Some(SYS_OPENAT),
            "getrandom" => Some(SYS_GETRANDOM),
            "clone3" => Some(SYS_CLONE3),
            _ => None,
        }
    }

    /// Build the BPF filter program.
    pub fn build_filter(&self) -> Vec<BpfInstruction> {
        let mut instructions = Vec::new();

        // Validate architecture (must be x86_64)
        // BPF_LD | BPF_W | BPF_ABS: load word at absolute offset
        instructions.push(BpfInstruction {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        });

        // JEQ: if arch == x86_64, skip 1 instruction; else kill
        instructions.push(BpfInstruction {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_X86_64,
        });

        // Kill if wrong architecture
        instructions.push(BpfInstruction {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });

        // Load syscall number
        instructions.push(BpfInstruction {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        });

        // Generate allow rules for each syscall.
        // For each allowed syscall, emit: JEQ nr -> ALLOW
        let sorted_syscalls: Vec<u32> = {
            let mut v: Vec<u32> = self.allowed_syscalls.iter().copied().collect();
            v.sort();
            v
        };

        let num_allowed = sorted_syscalls.len();
        for (i, &nr) in sorted_syscalls.iter().enumerate() {
            // Jump to ALLOW if match, otherwise continue to next check
            // jt = jump to allow (which is at the end: num_allowed - i instructions ahead for allow)
            // Actually we need to calculate the jump offset to the ALLOW return at the end
            let jump_to_allow = (num_allowed - i) as u8;
            instructions.push(BpfInstruction {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jump_to_allow,
                jf: 0,
                k: nr,
            });
        }

        // Default: deny (kill or log)
        instructions.push(BpfInstruction {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: self.deny_action,
        });

        // ALLOW return
        instructions.push(BpfInstruction {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });

        debug!(
            profile = %self.profile_name,
            instruction_count = instructions.len(),
            allowed_syscalls = num_allowed,
            "Built BPF filter program"
        );

        instructions
    }

    /// Load the seccomp-BPF filter into the current process.
    /// This must be called after fork/clone but before execve.
    pub fn load_filter(&self) -> Result<()> {
        let filter = self.build_filter();

        // Set no_new_privs (required for seccomp without CAP_SYS_ADMIN)
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if ret != 0 {
            return Err(anyhow::anyhow!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let prog = BpfProgram {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };

        // SECCOMP_SET_MODE_FILTER = 1
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                1u64, // SECCOMP_SET_MODE_FILTER
                0u64, // flags
                &prog as *const BpfProgram as u64,
            )
        };

        if ret != 0 {
            return Err(anyhow::anyhow!(
                "seccomp(SECCOMP_SET_MODE_FILTER) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        info!(
            profile = %self.profile_name,
            filter_instructions = filter.len(),
            "seccomp-BPF filter loaded"
        );

        Ok(())
    }

    /// Get the number of allowed syscalls in this profile.
    pub fn allowed_count(&self) -> usize {
        self.allowed_syscalls.len()
    }

    /// Check if a specific syscall is allowed.
    pub fn is_allowed(&self, syscall_nr: u32) -> bool {
        self.allowed_syscalls.contains(&syscall_nr)
    }

    /// Get a list of all allowed syscall numbers.
    pub fn allowed_list(&self) -> Vec<u32> {
        let mut list: Vec<u32> = self.allowed_syscalls.iter().copied().collect();
        list.sort();
        list
    }
}

/// Apply the seccomp filter for the given configuration.
/// Convenience wrapper around SeccompProfileGenerator.
pub fn apply_seccomp_filter(config: &SeccompConfig) -> Result<()> {
    if !config.enabled {
        info!("seccomp filtering is disabled");
        return Ok(());
    }

    let generator = SeccompProfileGenerator::new(config);
    generator.load_filter().context("Failed to load seccomp filter")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ai_agent_profile_includes_essential_syscalls() {
        let config = SeccompConfig::default();
        let gen = SeccompProfileGenerator::new(&config);

        // Essential syscalls for AI workloads
        assert!(gen.is_allowed(SYS_READ));
        assert!(gen.is_allowed(SYS_WRITE));
        assert!(gen.is_allowed(SYS_MMAP));
        assert!(gen.is_allowed(SYS_SOCKET));
        assert!(gen.is_allowed(SYS_CONNECT));
        assert!(gen.is_allowed(SYS_OPENAT));
        assert!(gen.is_allowed(SYS_GETRANDOM));
        assert!(gen.is_allowed(SYS_CLONE));
        assert!(gen.is_allowed(SYS_FUTEX));
    }

    #[test]
    fn test_ai_agent_profile_blocks_dangerous_syscalls() {
        let config = SeccompConfig::default();
        let gen = SeccompProfileGenerator::new(&config);

        // Dangerous syscalls that should be blocked
        assert!(!gen.is_allowed(57)); // fork (use clone instead)
    }

    #[test]
    fn test_minimal_profile_is_restricted() {
        let config = SeccompConfig {
            profile: "minimal".to_string(),
            ..SeccompConfig::default()
        };
        let gen = SeccompProfileGenerator::new(&config);

        assert!(gen.is_allowed(SYS_READ));
        assert!(gen.is_allowed(SYS_WRITE));
        assert!(!gen.is_allowed(SYS_SOCKET));
        assert!(!gen.is_allowed(SYS_CONNECT));
        assert!(gen.allowed_count() < 30);
    }

    #[test]
    fn test_additional_allowed_syscalls() {
        let config = SeccompConfig {
            profile: "minimal".to_string(),
            additional_allowed: vec!["fork".to_string()],
            ..SeccompConfig::default()
        };
        let gen = SeccompProfileGenerator::new(&config);
        assert!(gen.is_allowed(SYS_FORK));
    }

    #[test]
    fn test_explicit_deny_overrides() {
        let config = SeccompConfig {
            profile: "ai-agent".to_string(),
            explicit_deny: vec!["socket".to_string(), "connect".to_string()],
            ..SeccompConfig::default()
        };
        let gen = SeccompProfileGenerator::new(&config);
        assert!(!gen.is_allowed(SYS_SOCKET));
        assert!(!gen.is_allowed(SYS_CONNECT));
    }

    #[test]
    fn test_bpf_filter_generation() {
        let config = SeccompConfig::default();
        let gen = SeccompProfileGenerator::new(&config);
        let filter = gen.build_filter();

        // Filter should have: 1 arch load + 1 arch check + 1 arch kill
        //                    + 1 syscall load + N checks + 1 deny + 1 allow
        assert!(filter.len() > 10);
        // First instruction should load arch
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH_OFFSET);
    }
}
