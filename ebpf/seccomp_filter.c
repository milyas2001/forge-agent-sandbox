/*
 * FORGE eBPF - seccomp-BPF Filter Programs
 * Generates seccomp-BPF programs for AI agent sandboxing.
 * This file defines BPF filter arrays that can be loaded via prctl(PR_SET_SECCOMP).
 *
 * Compile: clang -target bpf -O2 -c seccomp_filter.c -o seccomp_filter.o
 *
 * Architecture: x86_64 (AUDIT_ARCH_X86_64 = 0xC000003E)
 */

#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <linux/signal.h>
#include <sys/syscall.h>
#include <stddef.h>

/* seccomp_data structure offsets */
#define SECCOMP_DATA_NR         0
#define SECCOMP_DATA_ARCH       4
#define SECCOMP_DATA_IP         8
#define SECCOMP_DATA_ARGS(n)    (16 + (n) * 8)

/* BPF helper macros */
#define BPF_STMT(code, k)       { (unsigned short)(code), 0, 0, (unsigned int)(k) }
#define BPF_JUMP(code, k, jt, jf) { (unsigned short)(code), (unsigned char)(jt), (unsigned char)(jf), (unsigned int)(k) }

/* Architecture validation */
#define VALIDATE_ARCH \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH), \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

/* Load syscall number */
#define LOAD_SYSCALL_NR \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR)

/* Allow a specific syscall */
#define ALLOW_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* Deny action (kill process) */
#define DENY_DEFAULT \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

/* Log-only deny action */
#define LOG_DEFAULT \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_LOG)

/*
 * AI Agent Profile - seccomp-BPF filter
 *
 * Allows ~75 syscalls needed for:
 * - Python/Node.js runtime
 * - ML model inference (mmap, mprotect for large allocations)
 * - HTTPS API calls (socket, connect, sendto, recvfrom)
 * - File I/O for data processing
 * - Threading (clone, futex)
 *
 * Blocks all other syscalls including:
 * - ptrace, process_vm_readv/writev (anti-debug/escape)
 * - mount, umount2, pivot_root (filesystem manipulation)
 * - init_module, finit_module, delete_module (kernel modules)
 * - reboot, kexec_load (system control)
 * - keyctl, add_key, request_key (keyring access)
 * - bpf (eBPF program loading)
 * - userfaultfd (used in exploits)
 */
static struct sock_filter ai_agent_filter[] = {
    /* Validate architecture */
    VALIDATE_ARCH,

    /* Load syscall number */
    LOAD_SYSCALL_NR,

    /* === File I/O === */
    ALLOW_SYSCALL(__NR_read),
    ALLOW_SYSCALL(__NR_write),
    ALLOW_SYSCALL(__NR_open),
    ALLOW_SYSCALL(__NR_close),
    ALLOW_SYSCALL(__NR_stat),
    ALLOW_SYSCALL(__NR_fstat),
    ALLOW_SYSCALL(__NR_lstat),
    ALLOW_SYSCALL(__NR_lseek),
    ALLOW_SYSCALL(__NR_pread64),
    ALLOW_SYSCALL(__NR_pwrite64),
    ALLOW_SYSCALL(__NR_readv),
    ALLOW_SYSCALL(__NR_writev),
    ALLOW_SYSCALL(__NR_access),
    ALLOW_SYSCALL(__NR_openat),
#ifdef __NR_newfstatat
    ALLOW_SYSCALL(__NR_newfstatat),
#endif
    ALLOW_SYSCALL(__NR_getdents),
    ALLOW_SYSCALL(__NR_getdents64),
    ALLOW_SYSCALL(__NR_fcntl),
    ALLOW_SYSCALL(__NR_flock),
    ALLOW_SYSCALL(__NR_fsync),
    ALLOW_SYSCALL(__NR_fdatasync),
    ALLOW_SYSCALL(__NR_truncate),
    ALLOW_SYSCALL(__NR_ftruncate),
    ALLOW_SYSCALL(__NR_getcwd),
    ALLOW_SYSCALL(__NR_chdir),
    ALLOW_SYSCALL(__NR_rename),
#ifdef __NR_renameat
    ALLOW_SYSCALL(__NR_renameat),
#endif
    ALLOW_SYSCALL(__NR_mkdir),
#ifdef __NR_mkdirat
    ALLOW_SYSCALL(__NR_mkdirat),
#endif
    ALLOW_SYSCALL(__NR_rmdir),
    ALLOW_SYSCALL(__NR_unlink),
#ifdef __NR_unlinkat
    ALLOW_SYSCALL(__NR_unlinkat),
#endif
    ALLOW_SYSCALL(__NR_readlink),
    ALLOW_SYSCALL(__NR_chmod),
    ALLOW_SYSCALL(__NR_fchmod),
    ALLOW_SYSCALL(__NR_umask),
    ALLOW_SYSCALL(__NR_statfs),
    ALLOW_SYSCALL(__NR_fstatfs),
#ifdef __NR_statx
    ALLOW_SYSCALL(__NR_statx),
#endif

    /* === Memory Management === */
    ALLOW_SYSCALL(__NR_mmap),
    ALLOW_SYSCALL(__NR_mprotect),
    ALLOW_SYSCALL(__NR_munmap),
    ALLOW_SYSCALL(__NR_brk),
    ALLOW_SYSCALL(__NR_mremap),
    ALLOW_SYSCALL(__NR_madvise),
#ifdef __NR_memfd_create
    ALLOW_SYSCALL(__NR_memfd_create),
#endif

    /* === Process/Thread Management === */
    ALLOW_SYSCALL(__NR_clone),
#ifdef __NR_clone3
    ALLOW_SYSCALL(__NR_clone3),
#endif
    ALLOW_SYSCALL(__NR_execve),
    ALLOW_SYSCALL(__NR_exit),
    ALLOW_SYSCALL(__NR_exit_group),
    ALLOW_SYSCALL(__NR_wait4),
    ALLOW_SYSCALL(__NR_getpid),
    ALLOW_SYSCALL(__NR_gettid),
    ALLOW_SYSCALL(__NR_getppid),
    ALLOW_SYSCALL(__NR_getpgrp),
    ALLOW_SYSCALL(__NR_setsid),
    ALLOW_SYSCALL(__NR_getuid),
    ALLOW_SYSCALL(__NR_getgid),
    ALLOW_SYSCALL(__NR_geteuid),
    ALLOW_SYSCALL(__NR_getegid),
    ALLOW_SYSCALL(__NR_getgroups),
    ALLOW_SYSCALL(__NR_set_tid_address),
    ALLOW_SYSCALL(__NR_set_robust_list),
    ALLOW_SYSCALL(__NR_get_robust_list),
    ALLOW_SYSCALL(__NR_prlimit64),
    ALLOW_SYSCALL(__NR_prctl),
    ALLOW_SYSCALL(__NR_arch_prctl),
#ifdef __NR_rseq
    ALLOW_SYSCALL(__NR_rseq),
#endif

    /* === Signals === */
    ALLOW_SYSCALL(__NR_rt_sigaction),
    ALLOW_SYSCALL(__NR_rt_sigprocmask),
    ALLOW_SYSCALL(__NR_rt_sigreturn),
    ALLOW_SYSCALL(__NR_sigaltstack),
    ALLOW_SYSCALL(__NR_kill),
    ALLOW_SYSCALL(__NR_tgkill),

    /* === Networking === */
    ALLOW_SYSCALL(__NR_socket),
    ALLOW_SYSCALL(__NR_connect),
    ALLOW_SYSCALL(__NR_accept),
    ALLOW_SYSCALL(__NR_sendto),
    ALLOW_SYSCALL(__NR_recvfrom),
    ALLOW_SYSCALL(__NR_sendmsg),
    ALLOW_SYSCALL(__NR_recvmsg),
    ALLOW_SYSCALL(__NR_shutdown),
    ALLOW_SYSCALL(__NR_bind),
    ALLOW_SYSCALL(__NR_listen),
    ALLOW_SYSCALL(__NR_getsockname),
    ALLOW_SYSCALL(__NR_getpeername),
    ALLOW_SYSCALL(__NR_setsockopt),
    ALLOW_SYSCALL(__NR_getsockopt),
    ALLOW_SYSCALL(__NR_socketpair),

    /* === Time === */
    ALLOW_SYSCALL(__NR_gettimeofday),
    ALLOW_SYSCALL(__NR_clock_gettime),
    ALLOW_SYSCALL(__NR_clock_getres),
    ALLOW_SYSCALL(__NR_clock_nanosleep),
    ALLOW_SYSCALL(__NR_nanosleep),

    /* === Polling/Events === */
    ALLOW_SYSCALL(__NR_poll),
    ALLOW_SYSCALL(__NR_select),
    ALLOW_SYSCALL(__NR_epoll_create1),
    ALLOW_SYSCALL(__NR_epoll_ctl),
    ALLOW_SYSCALL(__NR_epoll_wait),
#ifdef __NR_eventfd2
    ALLOW_SYSCALL(__NR_eventfd2),
#endif
#ifdef __NR_timerfd_create
    ALLOW_SYSCALL(__NR_timerfd_create),
    ALLOW_SYSCALL(__NR_timerfd_settime),
    ALLOW_SYSCALL(__NR_timerfd_gettime),
#endif
#ifdef __NR_signalfd4
    ALLOW_SYSCALL(__NR_signalfd4),
#endif

    /* === Misc === */
    ALLOW_SYSCALL(__NR_pipe),
    ALLOW_SYSCALL(__NR_pipe2),
    ALLOW_SYSCALL(__NR_dup),
    ALLOW_SYSCALL(__NR_dup2),
    ALLOW_SYSCALL(__NR_dup3),
    ALLOW_SYSCALL(__NR_ioctl),
    ALLOW_SYSCALL(__NR_sched_yield),
    ALLOW_SYSCALL(__NR_futex),
    ALLOW_SYSCALL(__NR_uname),
    ALLOW_SYSCALL(__NR_getrandom),
#ifdef __NR_close_range
    ALLOW_SYSCALL(__NR_close_range),
#endif
    ALLOW_SYSCALL(__NR_preadv),
    ALLOW_SYSCALL(__NR_pwritev),

    /* Default: kill process for any unlisted syscall */
    DENY_DEFAULT,
};

/*
 * Minimal Profile - Extremely restricted for simple compute tasks
 * Only allows basic process lifecycle and I/O.
 */
static struct sock_filter minimal_filter[] = {
    VALIDATE_ARCH,
    LOAD_SYSCALL_NR,

    ALLOW_SYSCALL(__NR_read),
    ALLOW_SYSCALL(__NR_write),
    ALLOW_SYSCALL(__NR_close),
    ALLOW_SYSCALL(__NR_fstat),
    ALLOW_SYSCALL(__NR_mmap),
    ALLOW_SYSCALL(__NR_mprotect),
    ALLOW_SYSCALL(__NR_munmap),
    ALLOW_SYSCALL(__NR_brk),
    ALLOW_SYSCALL(__NR_rt_sigaction),
    ALLOW_SYSCALL(__NR_rt_sigprocmask),
    ALLOW_SYSCALL(__NR_rt_sigreturn),
    ALLOW_SYSCALL(__NR_exit),
    ALLOW_SYSCALL(__NR_exit_group),
    ALLOW_SYSCALL(__NR_getpid),
    ALLOW_SYSCALL(__NR_gettid),
    ALLOW_SYSCALL(__NR_futex),
    ALLOW_SYSCALL(__NR_set_tid_address),
    ALLOW_SYSCALL(__NR_set_robust_list),
    ALLOW_SYSCALL(__NR_clock_gettime),
    ALLOW_SYSCALL(__NR_getrandom),
    ALLOW_SYSCALL(__NR_arch_prctl),
    ALLOW_SYSCALL(__NR_sigaltstack),
    ALLOW_SYSCALL(__NR_prlimit64),

    DENY_DEFAULT,
};

/*
 * Calculate filter sizes for sock_fprog initialization
 */
#define AI_AGENT_FILTER_LEN (sizeof(ai_agent_filter) / sizeof(ai_agent_filter[0]))
#define MINIMAL_FILTER_LEN  (sizeof(minimal_filter) / sizeof(minimal_filter[0]))

/*
 * Helper function to get the ai-agent filter program.
 * Returns a pointer to the filter array and sets *len to the number of instructions.
 */
struct sock_filter *forge_get_ai_agent_filter(unsigned short *len) {
    *len = AI_AGENT_FILTER_LEN;
    return ai_agent_filter;
}

/*
 * Helper function to get the minimal filter program.
 */
struct sock_filter *forge_get_minimal_filter(unsigned short *len) {
    *len = MINIMAL_FILTER_LEN;
    return minimal_filter;
}
