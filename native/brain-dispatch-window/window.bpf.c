// SPDX-License-Identifier: GPL-2.0
// #143-a natural window measurement (oracle_kind=natural). Not the D2b-2 primitive: the verdict below is the
// verdict-only control from ADR 0006, so a late first byte is an expected observation, never a defect here.
//
// Per trial (one fresh loopback socket, keyed by its local port):
//   verdict_only  sk_msg verdict: PASS while bpf_ktime_get_ns() < deadline, else DROP. Records t_pass.
//   push_entry    fentry tcp_bpf_push: first entry time and tp->write_seq before the copy.
//   push_exit     fexit  tcp_bpf_push: first exit time and tp->write_seq after the copy.
// bpf_ktime_get_ns() is CLOCK_MONOTONIC, the same clock userspace uses for the deadline.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct trial {
  __u64 deadline;
  __u64 t_pass;
  __u64 t_push_entry;
  __u64 t_exit;
  __u32 seq_before;
  __u32 seq_after;
  __u32 verdicts;
  __u32 passes;
  __u32 pushes;
  __u32 exits;
};

struct {
  __uint(type, BPF_MAP_TYPE_SOCKHASH);
  __uint(max_entries, 8);
  __type(key, __u32);
  __type(value, __u64);
} socks SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, __u32); // local port, host order
  __type(value, struct trial);
} trials SEC(".maps");

SEC("sk_msg")
int verdict_only(struct sk_msg_md *msg) {
  __u64 now = bpf_ktime_get_ns();
  __u32 port = msg->local_port;
  struct trial *t = bpf_map_lookup_elem(&trials, &port);
  if (!t) return SK_DROP;
  __sync_fetch_and_add(&t->verdicts, 1);
  if (now < t->deadline) {
    if (t->t_pass == 0) t->t_pass = now;
    __sync_fetch_and_add(&t->passes, 1);
    return SK_PASS;
  }
  return SK_DROP;
}

static __always_inline struct trial *trial_of(struct sock *sk) {
  __u32 port = BPF_CORE_READ(sk, __sk_common.skc_num);
  return bpf_map_lookup_elem(&trials, &port);
}

SEC("fentry/tcp_bpf_push")
int BPF_PROG(push_entry, struct sock *sk) {
  __u64 now = bpf_ktime_get_ns();
  struct trial *t = trial_of(sk);
  if (!t) return 0;
  if (t->t_push_entry == 0) {
    t->t_push_entry = now;
    t->seq_before = BPF_CORE_READ((struct tcp_sock *)sk, write_seq);
  }
  __sync_fetch_and_add(&t->pushes, 1);
  return 0;
}

SEC("fexit/tcp_bpf_push")
int BPF_PROG(push_exit, struct sock *sk) {
  __u64 now = bpf_ktime_get_ns();
  struct trial *t = trial_of(sk);
  if (!t) return 0;
  if (t->t_exit == 0) {
    t->t_exit = now;
    t->seq_after = BPF_CORE_READ((struct tcp_sock *)sk, write_seq);
  }
  __sync_fetch_and_add(&t->exits, 1);
  return 0;
}
