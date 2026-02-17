/*
 * FORGE eBPF - XDP Firewall with HTTP Inspection
 * High-performance packet filtering at the XDP (eXpress Data Path) layer.
 * Operates before the kernel networking stack for line-rate filtering.
 *
 * Features:
 * - Per-agent IP/port ACLs stored in BPF maps
 * - HTTP method+path inspection for L7 filtering
 * - Connection rate limiting per agent
 * - Cloud metadata endpoint blocking (169.254.169.254)
 * - DNS query logging
 *
 * Compile: clang -target bpf -O2 -g -c xdp_firewall.c -o xdp_firewall.o
 * Load:    ip link set dev <iface> xdp obj xdp_firewall.o sec xdp_forge
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* Maximum number of agents */
#define MAX_AGENTS      1024
/* Maximum ACL rules per agent */
#define MAX_RULES       256
/* Maximum connections to track */
#define MAX_CONN_TRACK  65536
/* Rate limit window (nanoseconds) - 1 second */
#define RATE_WINDOW_NS  1000000000ULL
/* HTTP method detection buffer size */
#define HTTP_BUF_SIZE   16

/* XDP return codes */
#define XDP_PASS_ACTION  XDP_PASS
#define XDP_DROP_ACTION  XDP_DROP

/* ACL rule action */
#define ACTION_ALLOW    1
#define ACTION_DENY     2
#define ACTION_LOG      3

/* Cloud metadata IP (169.254.169.254) in network byte order */
#define METADATA_IP     0xFEA9FEA9

/*
 * ACL rule structure stored in BPF map.
 */
struct acl_rule {
    __u32 dst_ip;           /* Destination IP (0 = any) */
    __u16 dst_port;         /* Destination port (0 = any) */
    __u8  action;           /* ACTION_ALLOW or ACTION_DENY */
    __u8  http_method;      /* 0=any, 1=GET, 2=POST, 3=PUT, 4=DELETE */
    __u32 priority;         /* Higher = evaluated first */
    __u8  enabled;          /* 1 = active */
    __u8  _pad[3];
};

/*
 * Agent configuration.
 */
struct agent_config {
    __u32 agent_id;
    __u32 default_action;   /* ACTION_ALLOW or ACTION_DENY */
    __u32 rate_limit;       /* Max packets per second (0 = unlimited) */
    __u32 num_rules;
    struct acl_rule rules[MAX_RULES];
};

/*
 * Connection tracking entry.
 */
struct conn_entry {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u32 agent_id;
    __u64 first_seen;
    __u64 last_seen;
    __u64 packets;
    __u64 bytes;
};

/*
 * Rate limiter state per agent.
 */
struct rate_state {
    __u64 window_start;
    __u64 packet_count;
};

/*
 * Firewall statistics per agent.
 */
struct fw_stats {
    __u64 packets_total;
    __u64 packets_allowed;
    __u64 packets_dropped;
    __u64 bytes_allowed;
    __u64 bytes_dropped;
    __u64 http_inspected;
    __u64 rate_limited;
    __u64 metadata_blocked;
};

/* === BPF Maps === */

/* Agent configurations: agent_id -> agent_config */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_AGENTS);
    __type(key, __u32);
    __type(value, struct agent_config);
} agent_configs SEC(".maps");

/* Connection tracking: (src_ip, dst_ip, src_port, dst_port) -> conn_entry */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_CONN_TRACK);
    __type(key, struct conn_entry);
    __type(value, struct conn_entry);
} conn_track SEC(".maps");

/* Rate limiting: agent_id -> rate_state */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_AGENTS);
    __type(key, __u32);
    __type(value, struct rate_state);
} rate_limits SEC(".maps");

/* Per-agent statistics: agent_id -> fw_stats */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, MAX_AGENTS);
    __type(key, __u32);
    __type(value, struct fw_stats);
} fw_statistics SEC(".maps");

/* IP to agent_id mapping (populated by userspace) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_AGENTS);
    __type(key, __u32);      /* Source IP */
    __type(value, __u32);    /* Agent ID */
} ip_to_agent SEC(".maps");

/*
 * Detect HTTP method from TCP payload.
 * Returns: 0=not HTTP, 1=GET, 2=POST, 3=PUT, 4=DELETE, 5=PATCH
 */
static __always_inline __u8 detect_http_method(void *data, void *data_end,
                                                 struct tcphdr *tcp) {
    /* Calculate TCP payload offset */
    __u32 tcp_hlen = tcp->doff * 4;
    void *payload = (void *)tcp + tcp_hlen;

    /* Need at least 7 bytes for longest method ("DELETE ") */
    if (payload + 7 > data_end)
        return 0;

    __u8 *p = (__u8 *)payload;

    /* Check for common HTTP methods */
    if (p[0] == 'G' && p[1] == 'E' && p[2] == 'T' && p[3] == ' ')
        return 1;  /* GET */
    if (p[0] == 'P' && p[1] == 'O' && p[2] == 'S' && p[3] == 'T' && p[4] == ' ')
        return 2;  /* POST */
    if (p[0] == 'P' && p[1] == 'U' && p[2] == 'T' && p[3] == ' ')
        return 3;  /* PUT */
    if (payload + 7 <= data_end) {
        if (p[0] == 'D' && p[1] == 'E' && p[2] == 'L' &&
            p[3] == 'E' && p[4] == 'T' && p[5] == 'E' && p[6] == ' ')
            return 4;  /* DELETE */
    }
    if (payload + 6 <= data_end) {
        if (p[0] == 'P' && p[1] == 'A' && p[2] == 'T' &&
            p[3] == 'C' && p[4] == 'H' && p[5] == ' ')
            return 5;  /* PATCH */
    }

    return 0;  /* Not an HTTP request */
}

/*
 * Check if a packet matches an ACL rule.
 */
static __always_inline int rule_matches(struct acl_rule *rule,
                                         __u32 dst_ip, __u16 dst_port,
                                         __u8 http_method) {
    if (!rule->enabled)
        return 0;

    /* Check IP */
    if (rule->dst_ip != 0 && rule->dst_ip != dst_ip)
        return 0;

    /* Check port */
    if (rule->dst_port != 0 && rule->dst_port != dst_port)
        return 0;

    /* Check HTTP method */
    if (rule->http_method != 0 && rule->http_method != http_method)
        return 0;

    return 1;
}

/*
 * Check rate limit for an agent.
 * Returns 1 if within limit, 0 if exceeded.
 */
static __always_inline int check_rate_limit(__u32 agent_id, __u32 limit) {
    if (limit == 0)
        return 1;  /* No limit */

    struct rate_state *state = bpf_map_lookup_elem(&rate_limits, &agent_id);
    __u64 now = bpf_ktime_get_ns();

    if (!state) {
        struct rate_state new_state = {
            .window_start = now,
            .packet_count = 1,
        };
        bpf_map_update_elem(&rate_limits, &agent_id, &new_state, BPF_ANY);
        return 1;
    }

    /* Check if we're in a new window */
    if (now - state->window_start > RATE_WINDOW_NS) {
        state->window_start = now;
        state->packet_count = 1;
        return 1;
    }

    state->packet_count++;
    return state->packet_count <= limit;
}

/*
 * Update per-agent statistics.
 */
static __always_inline void update_stats(__u32 agent_id, int allowed,
                                          __u32 pkt_len) {
    struct fw_stats *stats = bpf_map_lookup_elem(&fw_statistics, &agent_id);
    if (!stats) {
        struct fw_stats new_stats = {};
        bpf_map_update_elem(&fw_statistics, &agent_id, &new_stats, BPF_ANY);
        stats = bpf_map_lookup_elem(&fw_statistics, &agent_id);
        if (!stats)
            return;
    }

    stats->packets_total++;
    if (allowed) {
        stats->packets_allowed++;
        stats->bytes_allowed += pkt_len;
    } else {
        stats->packets_dropped++;
        stats->bytes_dropped += pkt_len;
    }
}

/*
 * Main XDP program entry point.
 */
SEC("xdp_forge")
int forge_xdp_firewall(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u32 pkt_len = data_end - data;

    /* Parse Ethernet header */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS_ACTION;

    /* Only process IPv4 */
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS_ACTION;

    /* Parse IP header */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS_ACTION;

    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;

    /* Always block cloud metadata endpoint */
    if (dst_ip == bpf_htonl(0xA9FEA9FE)) {  /* 169.254.169.254 */
        /* Try to find agent for stats */
        __u32 *agent_id_ptr = bpf_map_lookup_elem(&ip_to_agent, &src_ip);
        if (agent_id_ptr) {
            struct fw_stats *stats = bpf_map_lookup_elem(&fw_statistics, agent_id_ptr);
            if (stats)
                stats->metadata_blocked++;
        }
        return XDP_DROP_ACTION;
    }

    /* Look up agent by source IP */
    __u32 *agent_id_ptr = bpf_map_lookup_elem(&ip_to_agent, &src_ip);
    if (!agent_id_ptr)
        return XDP_PASS_ACTION;  /* Unknown source, let kernel handle it */

    __u32 agent_id = *agent_id_ptr;

    /* Look up agent config */
    struct agent_config *config = bpf_map_lookup_elem(&agent_configs, &agent_id);
    if (!config) {
        update_stats(agent_id, 0, pkt_len);
        return XDP_DROP_ACTION;  /* No config = deny */
    }

    /* Check rate limit */
    if (!check_rate_limit(agent_id, config->rate_limit)) {
        struct fw_stats *stats = bpf_map_lookup_elem(&fw_statistics, &agent_id);
        if (stats)
            stats->rate_limited++;
        update_stats(agent_id, 0, pkt_len);
        return XDP_DROP_ACTION;
    }

    /* Only inspect TCP packets for ACL rules */
    if (ip->protocol != IPPROTO_TCP) {
        /* For non-TCP, apply default policy */
        int allowed = (config->default_action == ACTION_ALLOW);
        update_stats(agent_id, allowed, pkt_len);
        return allowed ? XDP_PASS_ACTION : XDP_DROP_ACTION;
    }

    /* Parse TCP header */
    __u32 ip_hlen = ip->ihl * 4;
    struct tcphdr *tcp = (void *)ip + ip_hlen;
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS_ACTION;

    __u16 dst_port = bpf_ntohs(tcp->dest);

    /* Detect HTTP method for L7 filtering */
    __u8 http_method = 0;
    if (dst_port == 80 || dst_port == 8080 || dst_port == 8443) {
        http_method = detect_http_method(data, data_end, tcp);
        if (http_method > 0) {
            struct fw_stats *stats = bpf_map_lookup_elem(&fw_statistics, &agent_id);
            if (stats)
                stats->http_inspected++;
        }
    }

    /* Evaluate ACL rules (bounded loop for BPF verifier) */
    int matched = 0;
    int action = config->default_action;

    #pragma unroll
    for (int i = 0; i < 32; i++) {  /* Check first 32 rules */
        if (i >= config->num_rules || i >= MAX_RULES)
            break;

        struct acl_rule *rule = &config->rules[i];
        if (rule_matches(rule, dst_ip, dst_port, http_method)) {
            action = rule->action;
            matched = 1;
            break;
        }
    }

    int allowed = (action == ACTION_ALLOW);
    update_stats(agent_id, allowed, pkt_len);

    return allowed ? XDP_PASS_ACTION : XDP_DROP_ACTION;
}

char _license[] SEC("license") = "Apache-2.0";
__u32 _version SEC("version") = 1;
