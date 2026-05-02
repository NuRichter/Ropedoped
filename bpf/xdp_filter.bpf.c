// SPDX-License-Identifier: GPL-2.0
// RopeDoped XDP pre-filter — compiled with clang + bpf target.
// Drops or marks packets from known-bad source IPs before they hit userspace.
// Runs on Arch Linux (linux-headers) and Kali Linux (kali-linux-headers).
//
// Build:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
//     -I/usr/include/x86_64-linux-gnu \
//     -c xdp_filter.bpf.c -o xdp_filter.bpf.o

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_BLACKLIST 65536
#define MARK_SUSPICIOUS 0x52 // 'R' for RopeDoped

// map: u32 src_ip -> u8 action (1=drop, 2=mark)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_BLACKLIST);
    __type(key, __u32);
    __type(value, __u8);
} ip_blacklist SEC(".maps");

// perf ring buffer for alerts to userspace
struct event {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u32 seq;
    __u8  reason;
    __u8  _pad[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); // 4 MB
} events SEC(".maps");

// stats counter map
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *val = bpf_map_lookup_elem(&stats, &idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

static __always_inline int process_tcp(
    struct xdp_md *ctx,
    void *data_end,
    __u32 src_ip,
    __u32 dst_ip,
    void *tcp_start
) {
    struct tcphdr *tcp = tcp_start;
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    __u8 *action = bpf_map_lookup_elem(&ip_blacklist, &src_ip);
    if (action) {
        if (*action == 1) {
            inc_stat(1); // dropped
            return XDP_DROP;
        }
        if (*action == 2) {
            // submit alert event to userspace ring buffer
            struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (e) {
                e->src_ip   = src_ip;
                e->dst_ip   = dst_ip;
                e->src_port = bpf_ntohs(tcp->source);
                e->dst_port = bpf_ntohs(tcp->dest);
                e->seq      = bpf_ntohl(tcp->seq);
                e->reason   = MARK_SUSPICIOUS;
                bpf_ringbuf_submit(e, 0);
            }
            inc_stat(2); // marked
        }
    }

    inc_stat(0); // total seen
    return XDP_PASS;
}

SEC("xdp")
int xdp_ropedoped(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 h_proto = eth->h_proto;

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return XDP_PASS;
        if (ip->protocol != IPPROTO_TCP)
            return XDP_PASS;
        void *tcp = (void *)ip + (ip->ihl * 4);
        return process_tcp(ctx, data_end, ip->saddr, ip->daddr, tcp);
    }

    if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;
        if (ip6->nexthdr != IPPROTO_TCP)
            return XDP_PASS;
        void *tcp = (void *)(ip6 + 1);
        // use lower 32 bits of src addr as key for IPv6 (simplified)
        __u32 src4;
        __builtin_memcpy(&src4, &ip6->saddr.s6_addr[12], 4);
        __u32 dst4;
        __builtin_memcpy(&dst4, &ip6->daddr.s6_addr[12], 4);
        return process_tcp(ctx, data_end, src4, dst4, tcp);
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
