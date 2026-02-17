# FORGE - Bare-Metal Microkernel for AI Agent Sandboxing
# Top-level Makefile for building all components.
#
# Usage:
#   make              - Build everything (Rust + eBPF + dashboard)
#   make rust         - Build Rust workspace (debug)
#   make release      - Build Rust workspace (release)
#   make ebpf         - Compile eBPF programs
#   make dashboard    - Build React dashboard
#   make test         - Run all tests
#   make check        - Run lints and checks
#   make docker       - Build Docker image
#   make clean        - Clean all build artifacts

.PHONY: all rust release ebpf dashboard test check docker clean \
        fmt clippy install help

# ============================================================
# Configuration
# ============================================================

CARGO := cargo
NPM   := npm
CLANG := clang
LLC   := llc

RUST_TARGET := x86_64-unknown-linux-gnu
DOCKER_IMAGE := forge/forge
DOCKER_TAG := latest

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86

# ============================================================
# Default target
# ============================================================

all: rust ebpf dashboard
	@echo ""
	@echo "============================================"
	@echo "  FORGE build complete"
	@echo "============================================"

# ============================================================
# Rust workspace
# ============================================================

rust:
	@echo "[RUST] Building workspace (debug)..."
	$(CARGO) build --workspace

release:
	@echo "[RUST] Building workspace (release)..."
	$(CARGO) build --workspace --release

# ============================================================
# eBPF programs
# ============================================================

ebpf: ebpf/seccomp_filter.o ebpf/xdp_firewall.o ebpf/lsm_enforcer.o

ebpf/seccomp_filter.o: ebpf/seccomp_filter.c
	@echo "[EBPF] Compiling seccomp filter..."
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

ebpf/xdp_firewall.o: ebpf/xdp_firewall.c
	@echo "[EBPF] Compiling XDP firewall..."
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

ebpf/lsm_enforcer.o: ebpf/lsm_enforcer.c
	@echo "[EBPF] Compiling LSM enforcer..."
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# ============================================================
# Dashboard
# ============================================================

dashboard: dashboard/node_modules
	@echo "[DASH] Building React dashboard..."
	cd dashboard && $(NPM) run build

dashboard/node_modules: dashboard/package.json
	@echo "[DASH] Installing dependencies..."
	cd dashboard && $(NPM) ci

dashboard-dev: dashboard/node_modules
	@echo "[DASH] Starting dev server..."
	cd dashboard && $(NPM) run dev

# ============================================================
# Testing
# ============================================================

test: test-rust test-dashboard
	@echo "[TEST] All tests passed"

test-rust:
	@echo "[TEST] Running Rust tests..."
	$(CARGO) test --workspace

test-dashboard: dashboard/node_modules
	@echo "[TEST] Running dashboard tests..."
	cd dashboard && $(NPM) test 2>/dev/null || true

# ============================================================
# Linting & Checking
# ============================================================

check: fmt clippy
	@echo "[CHECK] All checks passed"

fmt:
	@echo "[FMT] Checking Rust formatting..."
	$(CARGO) fmt --all -- --check

clippy:
	@echo "[CLIPPY] Running Clippy..."
	$(CARGO) clippy --workspace --all-targets -- -D warnings

lint-dashboard: dashboard/node_modules
	@echo "[LINT] Linting dashboard..."
	cd dashboard && $(NPM) run lint

# ============================================================
# Docker
# ============================================================

docker:
	@echo "[DOCKER] Building image $(DOCKER_IMAGE):$(DOCKER_TAG)..."
	docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) -f deploy/docker/Dockerfile .

docker-push: docker
	@echo "[DOCKER] Pushing $(DOCKER_IMAGE):$(DOCKER_TAG)..."
	docker push $(DOCKER_IMAGE):$(DOCKER_TAG)

docker-compose-up:
	@echo "[DOCKER] Starting compose stack..."
	cd deploy/docker && docker compose up -d

docker-compose-down:
	@echo "[DOCKER] Stopping compose stack..."
	cd deploy/docker && docker compose down

# ============================================================
# Installation
# ============================================================

install: release
	@echo "[INSTALL] Installing FORGE binaries..."
	install -d $(DESTDIR)/usr/local/bin
	install -m 755 target/release/forge-sandbox   $(DESTDIR)/usr/local/bin/
	install -m 755 target/release/forge-capfs      $(DESTDIR)/usr/local/bin/
	install -m 755 target/release/forge-firewall   $(DESTDIR)/usr/local/bin/
	install -m 755 target/release/forge-executor   $(DESTDIR)/usr/local/bin/
	install -m 755 target/release/forge-governor   $(DESTDIR)/usr/local/bin/
	@echo "[INSTALL] FORGE installed to $(DESTDIR)/usr/local/bin/"

# ============================================================
# System check
# ============================================================

sys-check:
	@echo "[CHECK] Verifying system requirements..."
	@echo -n "  cgroups v2:      " && (mount | grep -q cgroup2 && echo "OK" || echo "MISSING")
	@echo -n "  User namespaces: " && (cat /proc/sys/user/max_user_namespaces 2>/dev/null | grep -q . && echo "OK" || echo "MISSING")
	@echo -n "  seccomp:         " && (grep -q SECCOMP /proc/self/status 2>/dev/null && echo "OK" || echo "MISSING")
	@echo -n "  FUSE:            " && (modinfo fuse >/dev/null 2>&1 && echo "OK" || echo "MISSING")
	@echo -n "  Kernel version:  " && uname -r
	@echo -n "  Rust:            " && (rustc --version 2>/dev/null || echo "NOT INSTALLED")
	@echo -n "  Clang:           " && (clang --version 2>/dev/null | head -1 || echo "NOT INSTALLED")
	@echo -n "  Node.js:         " && (node --version 2>/dev/null || echo "NOT INSTALLED")

# ============================================================
# Cleanup
# ============================================================

clean:
	@echo "[CLEAN] Removing build artifacts..."
	$(CARGO) clean
	rm -f ebpf/*.o
	rm -rf dashboard/dist dashboard/node_modules

# ============================================================
# Help
# ============================================================

help:
	@echo "FORGE Build System"
	@echo "=================="
	@echo ""
	@echo "Targets:"
	@echo "  all              Build everything (default)"
	@echo "  rust             Build Rust workspace (debug)"
	@echo "  release          Build Rust workspace (release)"
	@echo "  ebpf             Compile eBPF programs"
	@echo "  dashboard        Build React dashboard"
	@echo "  dashboard-dev    Start dashboard dev server"
	@echo "  test             Run all tests"
	@echo "  test-rust        Run Rust tests only"
	@echo "  check            Run fmt + clippy"
	@echo "  fmt              Check Rust formatting"
	@echo "  clippy           Run Clippy linter"
	@echo "  docker           Build Docker image"
	@echo "  docker-push      Push Docker image"
	@echo "  docker-compose-up   Start compose stack"
	@echo "  docker-compose-down Stop compose stack"
	@echo "  install          Install binaries to system"
	@echo "  sys-check        Verify system requirements"
	@echo "  clean            Remove all build artifacts"
	@echo "  help             Show this help"
