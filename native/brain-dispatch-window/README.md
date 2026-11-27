# #143-a verdict-to-push window measurement

Measurement tooling, not the D2b-2 transport primitive. ADR 0006 keeps the factory refusing to arm; F-05 and
#141 stay open.

- `window.bpf.c`: the verdict-only control from ADR 0006 (`sk_msg` PASS while `bpf_ktime_get_ns() < deadline`),
  plus `fentry`/`fexit` on `tcp_bpf_push`, the PASS-path function that copies the payload into the TCP write
  queue on kernel `6.8.0-151-generic` (standalone `t` symbol, no clones; checked in the guest via `/proc/kallsyms`).
- `window.c`: libbpf driver. One fresh loopback socket per trial, deadline `t0 + delta`, one nonblocking send.
  Calibration centres the sweep so some deadlines fall between the verdict and the push entry.
- Built and run as root only inside the disposable guest that `.github/workflows/brain-dispatch-window.yml`
  boots from `tools/brain-dispatch/approved-guest.json` (stock Noble image + pinned kernel debs + toolchain from
  the apt snapshot). The measuring boot has no network device.

Output (ttyS1, framed by `WINDOW-BEGIN` / `WINDOW-END ok|fail`): a `tuple` record, a `calibration` record, one
`trial` record per send, a `done` record. `tools/brain-dispatch-window-evidence.ts` validates it.

`oracle_kind` is `natural`: nothing forces a pause between the verdict and the copy, so the barrier outcome is
always `not-proved` (Astra rulings D3/D5). `t_pass` is the guard's clock read, taken before it returns `SK_PASS`,
so the deadline can already pass inside the guard. The summary therefore reports only the interval from that
clock read to `tcp_bpf_push` entry, and how many entries happened at or after the deadline, per phase. It does not
claim that a payload passed after expiry.

Runs (all by dispatch from `develop`; the workflow refuses an unapproved manifest before booting anything):
1. **Inventory**: `archives` is `null`. Boot 1 downloads the pinned kernel and toolchain, installs nothing, and
   reports every archive (package, version, sha256). The Owner reviews it and pins it in the manifest.
2. **Measurement**: boot 1 downloads, checks every archive against the pinned inventory, then installs offline
   and powers off. Boot 2 has no network device and measures. It counts as evidence only from `develop` with an
   approved manifest whose build ID and BTF SHA-256 pins match the observed tuple. A candidate records both
   observed values for Owner review. Both phases must have zero invalid samples and zero DROP leaks for evidence.
