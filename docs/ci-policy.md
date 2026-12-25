# CI policy: pull request hygiene and flaky tests

Owner decision 2026-12-10 (issue #430). This page states how changes move through CI so that a red
run is cheap to diagnose and never ignored. It does not replace Trusted Admission or the review
rules; it decides what a contributor (human or agent) does before and after CI runs.

## Why CI was red so often

An audit of roughly thirty red runs on V2 pull requests between 2026-12-06 and 2026-12-10 found five
causes, in this order of frequency:

1. Hand-maintained registries edited in several places per change: migration lists, history slices,
   manifest digests, recovery cuts, the S5/RLS policy matrix, slot minimums and protected case names.
   Missing one edit fails CI. Tracked by #424, #425 and #426.
2. Parallel pull requests colliding at merge time on the same migration number and the same
   registries, followed by conflict resolutions that introduced regressions. Tracked by #427.
3. Integration tests that seed state with raw `INSERT`s instead of the production path, which break
   when authority tightens and can hide real gaps. Tracked by #428.
4. CI environment limits: the then-current 18-minute guest cap per slot, KVM access per runner,
   port collisions and shallow checkouts.
5. Real concurrency defects that only appear under the slower guest (for example #418, #422).

Local machines cannot run the PostgreSQL and Temporal integration suites, so CI was usually the first
real execution and each round exposed only the next failure.

Owner Directive 2026-12-21 (#537) sets the QEMU guest cap at 30 minutes per slot. CI allows
30 minutes for the Temporal and G5 steps, and the on-demand integration lane allows 30 minutes
for its slot step. Both integration jobs allow 36 minutes. The Trusted Admission suite job allows
45 minutes for the guest, host work, image download and job overhead. Additional runtime headroom
is a P2 objective and does not gate merge. Future timeout increases require Owner approval.

## Before opening or updating a pull request

- **One task, one branch, small diff.** Split refactors, registry churn and behaviour changes.
- **Rebase onto `develop` before review**, and again before Trusted Admission when `develop` moved.
  Resolve conflicts in registries by recomputing them (see the generators once #424/#426 land), not
  by picking one side.
- **Run the narrow integration check first.** Use the on-demand lane (#429) for the slot your change
  touches before asking for full CI. It runs the whole slot with the same TAP gate as CI, on commits
  that already contain the lane (Owner 2026-12-10: no test-name filter):

  ```bash
  gh workflow run integration-one.yml -R GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2 --ref develop \
    -f ref=<full sha> -f slot=<integration slot from tools/ci-shards.ts>
  ```

- **Never shape a test to pass a gate.** Do not nest a new case under a protected one, lower a
  minimum, remove a protected name or raise a timeout to get green. Fix the cause or ask the Owner.
- **A slot minimum equals its real case count** (Owner 2026-12-10, #426). A PR that adds an
  integration case raises that slot's minimum in `tools/trusted-admission/policy.json` and
  `tools/ci-shards.ts` in the same PR (and adds a new pilot case to the protected list); never lower it,
  except through the standing retirement rule below.
- **Retiring tests of deleted code** (Owner 2026-12-25, #578). A PR that deletes whole V2 unit test files
  (`test:v2:a` / `test:v2:b`) together with a `src/` or `tools/` module they import for a value may lower
  that slot's minimum by at most the cases those files report; new cases added in the same PR keep counting.
  Conditions: the module is gone (not moved or renamed, not left as a directory, not just a re-export of a
  surviving module), the slot command only drops those files, and skip expectations do not change. TA counts
  the cases itself by running each deleted file alone on the base commit with the slot command; a file with a
  skip, TODO, failure or protected case earns nothing. Run
  `node --import tsx tools/trusted-admission/retire-ledger.ts <base sha>` after committing the deletions and
  commit the ledger it writes (`retired-cases.json`, append-only). Retired names stay banned in that slot for
  every later PR, with no exemption: rename a surviving case that shares a retired name.
- **Register migrations with the generator** (#424): `npm run migrations:add -- <file>`; `npm run check`
  runs `check:migrations`.
- **Seed through production code.** New integration fixtures call the real command or CLI path;
  direct writes to authority tables in tests need a reviewed reason.

## When CI is red

1. Read the first failing assertion in the TAP log (CI `--log-failed`, or the guest-like lane for
   guest-only failures; Trusted Admission hides TAP by design).
2. Classify it: product defect, test defect, registry drift, environment limit, or flake.
3. Fix the cause. A fix carries a regression that fails on the old code for the intended reason.

## Flaky tests

A test that fails without a code change, or passes and fails on the same commit, is a flake.

- **Open an issue immediately** with the run IDs, slot, test name and the first failing line. Do not
  wait for a second occurrence.
- **Do not rerun until green** and treat the green run as evidence. A green rerun proves only that the
  failure is intermittent.
- **Reproduce deterministically** (repeat the case, inject the suspected timing, capture
  `pg_stat_activity`/`pg_locks` or the Temporal pending activities at the failure point).
- **Add a fail-fast bound** so a recurrence fails quickly with the waiting party named, instead of a
  silent timeout.
- Quarantining a test requires an Owner decision with the issue linked; the test keeps running in the
  on-demand lane until fixed.

## Merging

Merge order follows readiness: a pull request that has passed review, CI and Trusted Admission merges
before others, one at a time, because each merge moves the protected `develop` tip that admissions
bind to. Record base, tested head, CI run and merge SHA in the issue.
