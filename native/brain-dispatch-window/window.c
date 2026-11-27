// SPDX-License-Identifier: GPL-2.0
// #143-a natural window measurement driver. Runs as root inside the disposable guest only.
// usage: window <window.bpf.o> <calibrate-trials> <sweep-trials> <seed>
// Prints one JSON object per line: {"kind":"trial",...} per trial, then {"kind":"done",...}.
// Timestamps are CLOCK_MONOTONIC nanoseconds written as decimal strings (the validator reads them as BigInt).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD 1024

struct trial {
  uint64_t deadline;
  uint64_t t_pass;
  uint64_t t_push_entry;
  uint64_t t_exit;
  uint32_t seq_before;
  uint32_t seq_after;
  uint32_t verdicts;
  uint32_t passes;
  uint32_t pushes;
  uint32_t exits;
};

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void die(const char *what) {
  fprintf(stdout, "{\"kind\":\"error\",\"step\":\"%s\",\"errno\":%d}\n", what, errno);
  fflush(stdout);
  exit(2);
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}

// xorshift64*: deterministic for a recorded seed.
static uint64_t rng_state;
static uint64_t rng(void) {
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return rng_state * 2685821657736338717ull;
}

struct ctx {
  int trials_fd, socks_fd, listener;
  struct sockaddr_in addr;
  unsigned char payload[PAYLOAD];
};

// One trial: fresh connection, deadline = t0 + delta (delta may be negative), one nonblocking send.
static int run_trial(struct ctx *c, const char *phase, int index, int64_t delta, struct trial *out) {
  int client = socket(AF_INET, SOCK_STREAM, 0);
  if (client < 0) die("socket");
  if (connect(client, (struct sockaddr *)&c->addr, sizeof c->addr) != 0) die("connect");
  int server = accept(c->listener, NULL, NULL);
  if (server < 0) die("accept");

  struct sockaddr_in local;
  socklen_t len = sizeof local;
  if (getsockname(client, (struct sockaddr *)&local, &len) != 0) die("getsockname");
  uint32_t port = ntohs(local.sin_port);
  uint64_t cookie = 0;
  socklen_t clen = sizeof cookie;
  if (getsockopt(client, SOL_SOCKET, SO_COOKIE, &cookie, &clen) != 0) die("so_cookie");

  struct trial t = {0};
  if (bpf_map_update_elem(c->trials_fd, &port, &t, BPF_ANY) != 0) die("trial_insert");
  uint32_t key = 0;
  uint64_t value = (uint64_t)client;
  if (bpf_map_update_elem(c->socks_fd, &key, &value, BPF_ANY) != 0) die("sockhash_insert");

  uint64_t t0 = now_ns();
  t.deadline = (uint64_t)((int64_t)t0 + delta);
  if (bpf_map_update_elem(c->trials_fd, &port, &t, BPF_EXIST) != 0) die("deadline_set");
  ssize_t sent = send(client, c->payload, PAYLOAD, MSG_DONTWAIT);
  int send_errno = sent < 0 ? errno : 0;

  size_t received = 0;
  unsigned char sink[PAYLOAD];
  struct pollfd p = {.fd = server, .events = POLLIN};
  while (received < PAYLOAD && poll(&p, 1, 200) > 0) {
    ssize_t r = recv(server, sink, sizeof sink, 0);
    if (r <= 0) break;
    received += (size_t)r;
  }

  if (bpf_map_lookup_elem(c->trials_fd, &port, out) != 0) die("trial_read");
  bpf_map_delete_elem(c->socks_fd, &key);
  bpf_map_delete_elem(c->trials_fd, &port);
  close(client);
  close(server);

  printf("{\"kind\":\"trial\",\"phase\":\"%s\",\"index\":%d,\"local_port\":%u,\"cookie\":\"%llu\","
         "\"delta_ns\":\"%lld\",\"t0\":\"%llu\",\"deadline\":\"%llu\",\"t_pass\":\"%llu\","
         "\"t_push_entry\":\"%llu\",\"t_exit\":\"%llu\",\"seq_before\":%u,\"seq_after\":%u,"
         "\"verdicts\":%u,\"passes\":%u,\"pushes\":%u,\"exits\":%u,\"payload_bytes\":%d,"
         "\"sent\":%zd,\"send_errno\":%d,\"received_bytes\":%zu}\n",
         phase, index, port, (unsigned long long)cookie, (long long)delta, (unsigned long long)t0,
         (unsigned long long)out->deadline, (unsigned long long)out->t_pass,
         (unsigned long long)out->t_push_entry, (unsigned long long)out->t_exit, out->seq_before,
         out->seq_after, out->verdicts, out->passes, out->pushes, out->exits, PAYLOAD, sent, send_errno,
         received);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: window <window.bpf.o> <calibrate> <sweep> <seed>\n");
    return 64;
  }
  int calibrate = atoi(argv[2]), sweep = atoi(argv[3]);
  rng_state = strtoull(argv[4], NULL, 10) | 1;
  if (calibrate < 10 || sweep < 1) return 64;
  setvbuf(stdout, NULL, _IOLBF, 0);

  struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
  if (!obj || libbpf_get_error(obj)) die("bpf_open");
  if (bpf_object__load(obj) != 0) die("bpf_load");
  struct bpf_program *verdict = bpf_object__find_program_by_name(obj, "verdict_only");
  struct bpf_program *entry = bpf_object__find_program_by_name(obj, "push_entry");
  struct bpf_program *exit_prog = bpf_object__find_program_by_name(obj, "push_exit");
  if (!verdict || !entry || !exit_prog) die("bpf_programs");
  if (!bpf_program__attach(entry)) die("attach_fentry_tcp_bpf_push");
  if (!bpf_program__attach(exit_prog)) die("attach_fexit_tcp_bpf_push");

  struct ctx c = {0};
  c.trials_fd = bpf_object__find_map_fd_by_name(obj, "trials");
  c.socks_fd = bpf_object__find_map_fd_by_name(obj, "socks");
  if (c.trials_fd < 0 || c.socks_fd < 0) die("bpf_maps");
  if (bpf_prog_attach(bpf_program__fd(verdict), c.socks_fd, BPF_SK_MSG_VERDICT, 0) != 0) die("attach_sk_msg");
  memset(c.payload, 'x', sizeof c.payload);

  c.listener = socket(AF_INET, SOCK_STREAM, 0);
  if (c.listener < 0) die("listener");
  c.addr.sin_family = AF_INET;
  c.addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(c.listener, (struct sockaddr *)&c.addr, sizeof c.addr) != 0) die("bind");
  socklen_t alen = sizeof c.addr;
  if (getsockname(c.listener, (struct sockaddr *)&c.addr, &alen) != 0) die("listener_name");
  if (listen(c.listener, 16) != 0) die("listen");

  // Calibration: a far deadline, so every trial passes. Measures when the verdict runs after t0 and how long
  // the verdict-to-push gap is, to centre the sweep.
  uint64_t *offset = calloc((size_t)calibrate, sizeof *offset);
  uint64_t *gap = calloc((size_t)calibrate, sizeof *gap);
  int good = 0;
  for (int i = 0; i < calibrate; i++) {
    struct trial t;
    run_trial(&c, "calibrate", i, 1000000000ll, &t);
    if (t.passes == 1 && t.pushes >= 1 && t.t_push_entry >= t.t_pass && t.t_pass > 0) {
      offset[good] = t.t_pass - (t.deadline - 1000000000ull);
      gap[good] = t.t_push_entry - t.t_pass;
      good++;
    }
  }
  if (good < calibrate / 2) die("calibration");
  qsort(offset, (size_t)good, sizeof *offset, cmp_u64);
  qsort(gap, (size_t)good, sizeof *gap, cmp_u64);
  int64_t centre = (int64_t)offset[good / 2];
  int64_t span = (int64_t)gap[(good * 9) / 10];
  if (span < 1000) span = 1000;
  printf("{\"kind\":\"calibration\",\"good\":%d,\"offset_median_ns\":\"%lld\",\"gap_p90_ns\":\"%lld\"}\n", good,
         (long long)centre, (long long)span);

  // Sweep: deadlines spread around the verdict time, so some fall between the verdict and the push entry.
  for (int i = 0; i < sweep; i++) {
    int64_t width = 8 * span;
    int64_t delta = centre - width / 2 + (int64_t)(rng() % (uint64_t)width);
    struct trial t;
    run_trial(&c, "sweep", i, delta, &t);
  }
  printf("{\"kind\":\"done\",\"calibrate\":%d,\"sweep\":%d,\"seed\":\"%s\"}\n", calibrate, sweep, argv[4]);
  free(offset);
  free(gap);
  bpf_object__close(obj);
  return 0;
}
