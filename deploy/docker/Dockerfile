# FORGE - Multi-stage build for all Rust components
# Produces a minimal runtime image with sandbox, capability-fs,
# network-firewall, code-executor, and resource-governor binaries.

# ============================================================
# Stage 1: Build Rust binaries
# ============================================================
FROM rust:1.78-bookworm AS builder

RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libelf-dev \
    linux-headers-generic \
    pkg-config \
    libfuse3-dev \
    libseccomp-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY sandbox/ sandbox/
COPY capability-fs/ capability-fs/
COPY network-firewall/ network-firewall/
COPY code-executor/ code-executor/
COPY resource-governor/ resource-governor/

# Build all workspace members in release mode
RUN cargo build --release --workspace

# ============================================================
# Stage 2: Build eBPF programs
# ============================================================
FROM builder AS ebpf-builder

COPY ebpf/ ebpf/

RUN cd ebpf && \
    clang -O2 -g -target bpf \
      -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c seccomp_filter.c -o seccomp_filter.o && \
    clang -O2 -g -target bpf \
      -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c xdp_firewall.c -o xdp_firewall.o && \
    clang -O2 -g -target bpf \
      -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c lsm_enforcer.c -o lsm_enforcer.o

# ============================================================
# Stage 3: Build dashboard
# ============================================================
FROM node:20-slim AS dashboard-builder

WORKDIR /dashboard
COPY dashboard/package.json dashboard/package-lock.json* ./
RUN npm ci --production=false
COPY dashboard/ .
RUN npm run build

# ============================================================
# Stage 4: Minimal runtime image
# ============================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y \
    libfuse3-3 \
    libseccomp2 \
    iptables \
    iproute2 \
    ca-certificates \
    python3 \
    nodejs \
    && rm -rf /var/lib/apt/lists/*

# Create forge user and directories
RUN groupadd -r forge && useradd -r -g forge -d /opt/forge forge
RUN mkdir -p /opt/forge/bin /opt/forge/ebpf /opt/forge/dashboard /opt/forge/config /var/log/forge
RUN chown -R forge:forge /opt/forge /var/log/forge

# Copy Rust binaries
COPY --from=builder /build/target/release/forge-sandbox /opt/forge/bin/
COPY --from=builder /build/target/release/forge-capfs /opt/forge/bin/
COPY --from=builder /build/target/release/forge-firewall /opt/forge/bin/
COPY --from=builder /build/target/release/forge-executor /opt/forge/bin/
COPY --from=builder /build/target/release/forge-governor /opt/forge/bin/

# Copy eBPF objects
COPY --from=ebpf-builder /build/ebpf/*.o /opt/forge/ebpf/

# Copy dashboard build
COPY --from=dashboard-builder /dashboard/dist /opt/forge/dashboard/

# Add binaries to PATH
ENV PATH="/opt/forge/bin:${PATH}"

# Default configuration
COPY deploy/docker/forge.toml /opt/forge/config/forge.toml

EXPOSE 9090 9091 9092 3000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD forge-governor metrics default --format json || exit 1

ENTRYPOINT ["forge-sandbox"]
CMD ["--help"]
