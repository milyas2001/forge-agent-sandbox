You are building FORGE — Bare-Metal Microkernel for AI Agent Sandboxing.
Build it in the current directory: /Users/cdmstudent/Documents/myprojects-cc/forge/

A purpose-built isolation environment for AI agent execution with kernel-level enforcement.

CREATE A COMPLETE, PRODUCTION-GRADE PROJECT:

## Directory Structure
```
forge/
├── README.md
├── Cargo.toml               # Rust workspace
├── sandbox/                 # Main sandbox runtime (Rust)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── lib.rs
│       ├── runtime.rs       # OCI-compatible container runtime
│       ├── namespace.rs     # Linux namespace management
│       ├── cgroup.rs        # cgroups v2 resource governor
│       ├── seccomp.rs       # seccomp-bpf profile generator
│       └── config.rs
├── capability-fs/           # FUSE capability filesystem (Rust)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── lib.rs
│       ├── fuse_daemon.rs   # FUSE filesystem daemon
│       ├── capability.rs    # Capability token (HMAC-SHA256)
│       ├── vfs.rs           # Virtual filesystem layer
│       └── policy.rs        # Access policy engine
├── network-firewall/        # XDP network firewall
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── firewall.rs      # Per-agent API-level firewall
│       ├── http_parser.rs   # HTTP method+path parsing
│       └── acl.rs           # API ACL management
├── ebpf/                    # eBPF programs
│   ├── seccomp_filter.c     # seccomp-bpf filters
│   ├── xdp_firewall.c      # XDP API-level firewall
│   └── lsm_enforcer.c      # LSM hooks for MAC
├── code-executor/           # Firecracker microVM code execution
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── launcher.rs      # MicroVM lifecycle
│       ├── executor.rs      # Code execution engine
│       └── initramfs.rs     # Minimal initramfs builder
├── resource-governor/       # cgroups v2 resource management
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── governor.rs      # Resource governor
│       ├── budget.rs        # Compute budget tracking
│       └── monitor.rs       # Real-time monitoring
├── dashboard/
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   └── components/
│   │       ├── SandboxOverview.tsx
│   │       ├── ResourceMonitor.tsx
│   │       ├── CapabilityViewer.tsx
│   │       ├── NetworkRules.tsx
│   │       └── ExecutionHistory.tsx
│   ├── tailwind.config.js
│   └── vite.config.ts
├── deploy/
│   ├── kubernetes/
│   │   └── cri-integration.yaml
│   └── docker/Dockerfile
├── tests/
├── benchmarks/
│   └── perf_comparison.rs
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
└── Makefile
```

## Key Requirements:
1. Real Linux namespace and cgroup management in Rust
2. Working FUSE filesystem with capability tokens
3. eBPF XDP firewall with HTTP parsing
4. seccomp-bpf profile generation
5. Resource governor with compute budgets
6. Professional systems-engineering focused dashboard
