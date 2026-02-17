# Contributing to FORGE

Thank you for your interest in contributing to FORGE. This guide covers everything you need to get started.

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Development Setup](#development-setup)
- [Project Structure](#project-structure)
- [Code Style](#code-style)
- [Commit Convention](#commit-convention)
- [Pull Request Process](#pull-request-process)
- [Issue Guidelines](#issue-guidelines)
- [Testing](#testing)
- [Security](#security)

---

## Prerequisites

Before contributing, ensure you have the following installed:

| Requirement | Minimum Version | Purpose |
|---|---|---|
| Linux kernel | 5.15+ | BPF, cgroups v2, user namespaces |
| Rust | 1.75+ | Core sandbox, filesystem, networking components |
| Node.js | 18+ | Dashboard development |
| clang/llvm | 14+ | eBPF program compilation |
| make | any | Build orchestration |
| git | 2.30+ | Version control |

Additional tools (installed via `cargo install` or your package manager):

- `rustfmt` -- Rust code formatting
- `clippy` -- Rust linting
- `bpftool` -- eBPF program inspection and debugging
- `llvm-objdump` -- eBPF bytecode inspection

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/milyas2001/forge.git
cd forge

# Build all Rust components
make build

# Build eBPF programs (requires clang/llvm 14+)
make ebpf

# Build the dashboard (requires Node.js 18+)
make dashboard

# Run the full test suite
make test

# Run Rust tests only
cargo test --workspace

# Run with verbose logging
RUST_LOG=debug cargo test --workspace
```

### Verifying Your Setup

After building, verify everything works:

```bash
# Check that binaries were built
ls -la target/debug/forge-*

# Verify eBPF programs compiled
ls -la ebpf/out/*.o

# Run a quick smoke test
make test
```

---

## Project Structure

```
forge/
  sandbox/          # Rust -- OCI-compatible container runtime
  capability-fs/    # Rust -- FUSE-based capability filesystem
  network-firewall/ # Rust -- Per-agent API-level network firewall
  code-executor/    # Rust -- MicroVM launcher
  resource-governor/# Rust -- CPU/memory/IO rate limiter
  ebpf/             # C    -- seccomp-BPF, XDP firewall, LSM programs
  dashboard/        # TS   -- React monitoring dashboard
  deploy/           # Deployment manifests and scripts
```

---

## Code Style

### Rust (sandbox, capability-fs, network-firewall, code-executor, resource-governor)

- **Formatter**: `rustfmt` with the project `.rustfmt.toml` (if present) or defaults
- **Linter**: `clippy` with `#![deny(clippy::all)]`
- Run before committing:

```bash
cargo fmt --all --check
cargo clippy --workspace -- -D warnings
```

- Use `thiserror` for library error types, `anyhow` for binaries
- Prefer strong types over raw primitives (e.g., `MemoryLimit(u64)` over `u64`)
- Document all public APIs with `///` doc comments
- Keep `unsafe` blocks minimal, well-documented, and justified

### eBPF C (ebpf/)

- Follow Linux kernel coding style (tabs, K&R braces)
- Use `SEC("...")` annotations for all program sections
- Keep programs small and verifier-friendly
- Comment all map definitions and helper calls
- Run through `clang-format` with kernel style:

```bash
clang-format -style=file -i ebpf/src/*.c
```

### TypeScript (dashboard/)

- ESLint + Prettier with the project configuration
- Functional React components with hooks
- Type all props and state explicitly

```bash
cd dashboard && npm run lint && npm run format:check
```

---

## Commit Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/) for all commit messages.

### Format

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Description |
|---|---|
| `feat` | A new feature |
| `fix` | A bug fix |
| `docs` | Documentation changes only |
| `style` | Code style changes (formatting, no logic change) |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `test` | Adding or correcting tests |
| `build` | Build system or dependency changes |
| `ci` | CI/CD configuration changes |
| `chore` | Other changes that do not modify source or tests |

### Scopes

Use the component directory name as scope: `sandbox`, `capability-fs`, `network-firewall`, `code-executor`, `resource-governor`, `ebpf`, `dashboard`.

### Examples

```
feat(sandbox): add cgroup v2 CPU bandwidth throttling
fix(capability-fs): prevent token reuse after TTL expiry
docs(readme): update benchmark table with Firecracker comparison
perf(ebpf): reduce XDP program instruction count below verifier limit
test(network-firewall): add integration tests for HTTP inspection
ci: add eBPF build step to GitHub Actions workflow
```

---

## Pull Request Process

1. **Fork** the repository and create your branch from `main`
2. **Name your branch** descriptively: `feat/cgroup-bandwidth`, `fix/token-expiry`
3. **Write tests** for any new functionality
4. **Ensure all checks pass**: `make build && make ebpf && make test`
5. **Update documentation** if your change affects public APIs or user-facing behavior
6. **Fill out the PR template** completely
7. **Request review** from at least one maintainer
8. **Address feedback** with additional commits (do not force-push during review)

### PR Requirements

- All CI checks must pass
- At least one maintainer approval
- No unresolved review comments
- Commit messages follow the conventional commits format
- No decrease in test coverage for modified code

---

## Issue Guidelines

- **Search existing issues** before creating a new one
- Use the provided issue templates (Bug Report or Feature Request)
- Include reproduction steps for bug reports
- For security vulnerabilities, do NOT open a public issue -- see [SECURITY.md](SECURITY.md)

---

## Testing

### Unit Tests

Each Rust crate has unit tests alongside the source code:

```bash
# Run all tests
cargo test --workspace

# Run tests for a specific crate
cargo test -p forge-sandbox
cargo test -p forge-capability-fs
```

### Integration Tests

Integration tests that require Linux kernel features:

```bash
# Run integration tests (requires root or user namespace support)
make test-integration
```

### eBPF Tests

```bash
# Verify eBPF programs load correctly
make ebpf-test
```

---

## Security

If you discover a security vulnerability, please do **NOT** open a public issue. Instead, follow the process described in [SECURITY.md](SECURITY.md).

---

## Questions?

If you have questions about contributing, open a [Discussion](https://github.com/milyas2001/forge/discussions) on GitHub.

Thank you for helping make FORGE better.
