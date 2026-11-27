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
  the apt snapshot). Network links are down while it measures.

Output (ttyS1, framed by `WINDOW-BEGIN` / `WINDOW-END ok|fail`): a `tuple` record, a `calibration` record, one
`trial` record per send, a `done` record. `tools/brain-dispatch-window-evidence.ts` validates it.

`oracle_kind` is `natural`: nothing forces a pause between the verdict and the copy, so the barrier outcome is
always `not-proved` (Astra rulings D3/D5). `push_entry_at_or_after_deadline > 0` shows a deadline that fell after
`SK_PASS` and at or before `tcp_bpf_push` entry, i.e. the verdict-only control would let that payload through
after its deadline. A run counts as evidence only when dispatched from `develop` with an Owner-approved manifest
that pins the archive inventory, build ID and BTF digest; the first run supplies those values (inventory mode).
