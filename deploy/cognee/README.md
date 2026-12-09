# Cognee R03 test environment

This Compose project is for synthetic fixtures on the Mac mini. Cognee runs at
the pinned v1.6.10 image digest on an internal Docker network. Authentication
and dataset access control are enabled. The service publishes no ports and
uses a disposable data volume and an external read-only model cache.

`brain-real` can validate the Compose configuration on a hosted runner. For a
real run or cleanup, select the protected `develop` workflow and pass the
reviewed candidate's full SHA separately. The scheduled run is at 04:15 ICT.
Both operations require recorded Gate 0 approval (`BRAIN_REAL_GATE0=approved`)
and the real test controls on the protected ref. Hosted preflight subtracts
earlier allocations from the 30 Mac mini runner-minutes per ICT day.

The Mac mini job uses the dedicated `brain-real` runner group. In the group's
workflow access settings, select **Selected workflows** and allow only
`GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop`.
Verify this allowlist separately from the membership of runner `gogo-brain-real`.

The protected `develop` checkout supplies the driver, Compose files, cleanup,
synthetic fixtures, matrix and evidence validator. The reviewed candidate SHA
supplies the adapter (`src/brain/`) and Lane B suite (`test/brain-real/`) from
PR #69. A `real` run fails hosted preflight before requesting the Mac mini if
that SHA lacks the suite entry point or either suite helper. Until the suite
lands on `develop`, the scheduled `real` run is subject to the same check.

Hosted preflight and the driver both export the candidate with
`export-candidate.sh` (`git archive` plus the suite-file check), so an
`export-ignore` attribute cannot hide a suite file from preflight only.

The driver mounts the candidate export, control fixtures, control matrix and
host pause acknowledgements read-only. The candidate suite runs inside the
suite container. The host validator hashes the exported candidate harness and
the control fixture manifest, then checks each PASS against the control matrix
and Cognee access records between the probe markers. A `POST /search` outside
the bootstrap and row marker windows (before bootstrap, between windows, after
the last row) invalidates the whole run, since it could warm Cognee unseen by
any plan. The TAP artifact includes
the redacted per-row HTTP counts.
BR-32 remains BLOCKED under Owner condition P1-C until independent evidence
covers pre-ranking isolation. The ranking probes only observe final hits.

Redacted evidence is written to
`BRAIN_REAL_EVIDENCE_DIR`. Gate 0 runs in a separate Owner-approved window
under the procedure below.

The optional MacBook relay needs its separately reviewed digest and session
window. This Compose file supplies the internal Mac mini service used by the
real workflow and Gate 0.

Cognee dataset cache. Gate 0 measured Cognee with `DATABASE_MAX_LRU_CACHE_SIZE=2` and a single
dataset. The suite touches more than two datasets. With 2, they evicted each other, and the next
search on a reopened dataset took about 1.5 s (the same search repeated took 71 ms). By Owner
decision 2026-11-21 (option A) the cache holds 8 datasets. With 8, a manual brain-real driver run
measured search p50 63 ms, p95 78 ms and max 100 ms, with Cognee RAM peaking at 2.81 of 3 GiB while
only the four bootstrap datasets were open. The sampler still fails the run on S-8 (OOM kill) or a
breached cap.

Cognee memory (Owner decision 2026-11-21: 3 GiB to 6 GiB, Colima VM 8 to 10 GiB; CPU 2 and disk
10 GiB unchanged). Manual runs 9021-9027 measured each open dataset keeping two child processes
(LanceDB vector and Kuzu graph), about 0.35-0.44 GB RSS together, for as long as the dataset stays in
the LRU of 8. The main worker holds about 2.2 GB of models, so LRU 8 needs about 5 GB. At 3 GiB the
worker was OOM-killed at the fifth dataset, and in three of six runs during the fourth bootstrap
cognify. Cognee replaced the worker, and because it signs JWTs with a per-process random secret
when none is set, every token issued before was rejected: the 401 cascade on the later rows. The
driver and Gate 0 therefore set `FASTAPI_USERS_JWT_SECRET` from a fresh random value per run. It
reaches only the environment of the Compose process that creates Cognee (never argv, logs, the suite
or evidence), and both check inside the container that it is set. **Gate 0 must be re-measured and
re-signed at 2 CPU / 6 GiB / 10 GiB before `BRAIN_REAL_GATE0=approved` is used for brain-real.**
The warm-up search after each cognify stays as well. It is never measured, and the validator times
it from the daemon timestamps of the access log.

Re-warm before each counted search (Owner decision 2026-11-21, option A). With more than eight
datasets open, the LRU evicts the oldest, and the first search on a reopened dataset took about
1.5 s, over `SEARCH_MS=1000` (manual runs 9028–9030: BR-13, 14, 17, 19 and 23). The harness
therefore re-warms right before every counted search: a `GET /brain-real/<row>/rewarm` marker, then
one search on the same dataset with its owner's credential under the 5 s admin bound. The re-warm is
excluded from the verdict, and its real duration is recorded (`bootstrapRewarmMs`, row `rewarmMs`).
`SEARCH_MS` is unchanged. The validator applies the same rules as for the post-cognify warm-up. Each
re-warm sits inside its row's window, directly before its counted search. Its duration must match
the marker-to-search timing within 250 ms. There is exactly one per counted search, and an unpaired
re-warm, a second re-warm, a missing one, or a re-warm standing in for the counted search fails the
row. Only three counted searches carry no re-warm, and only where the plan says so: the second
attempt of the BR-31 retry, a BR-09 call that finishes after unpause, and the BR-11 gateway read
that may or may not reach the provider. The access log carries no body or principal, so "same
dataset, owner credential" is the harness's claim, covered by a unit test, not something the
control can see (F-01). The rule that rejects searches outside the windows still applies.
**Production finding for G8:** a dataset reopened after LRU eviction answers its first search in
about 1.5 s, so production sizing of `DATABASE_MAX_LRU_CACHE_SIZE` against the working set of
datasets (and its memory, about 0.35–0.44 GB per open dataset) needs a decision there.

Suite container caps. Gate 0 phase e runs Cognee (2 CPU, 6 GiB, 10 GiB) beside
two 1 CPU / 1 GiB containers (Postgres and Temporal). The real run uses the
same cap envelope: Cognee, the registry at 1 CPU / 1 GiB and the suite at
1 CPU / 1 GiB, 4 CPU and 8 GiB in total. Gate 0 measures that envelope with
other workloads, not with this suite. The suite's own usage is first measured
by the first real run. These caps stop a faulty suite from starving Cognee or
the host before the time budget ends:

| Limit | Value |
| --- | --- |
| CPU | `--cpus 1` |
| Memory | `--memory 1g --memory-swap 1g` (no swap), `--oom-score-adj 1000` so the suite is killed before Cognee |
| Processes | `--pids-limit 256`, `--ulimit nofile=1024:1024` |
| One file in `/work` | `--ulimit fsize` 16 MiB |
| `/work` total | The kernel limits the container tmpfs to 64 MiB and 4096 inodes at write time. |
| stdout/stderr | Hard cap of 8 MiB through `head -c`. Reaching the cap fails the run. `--log-driver none` keeps no daemon-side copy. |

The suite runs as the runner UID. After the test process exits, the driver
copies only bounded regular receipt and rebuild files from the live tmpfs for
host validation. Removing the suite container discards its working files.
`cleanup-scratch.sh` removes the host staging directory and exported tree. The
driver calls it on exit. The workflow cleanup step calls it again through
`cleanup-real.sh PROJECT RAW_DIR` for a driver that was killed.

Use the workflow's `cleanup` operation with the exact
`brain-real-RUN_ID-RUN_ATTEMPT` project name to remove leftovers. The external model cache survives project
cleanup. The real job attempts cleanup before uploading the current
attempt's TAP, stats, redacted Cognee log, auth posture, pin, and rebuild time.
All six nonempty files and one validated receipt for every matrix row are
required for a passing suite.

The driver expects Gate 0 to provide the exact OpenAPI SHA-256, an approved
Linux ARM64 Node image by digest, the absolute path to a read-only Linux ARM64
`node_modules` bundle, and search, ingestion and rebuild budgets in milliseconds.
The offline bundle carries `.brain-real-lock-sha256` for the candidate's lockfile.
The workflow supplies those values through the corresponding `BRAIN_REAL_*`
repository variables. It also passes the remaining step budget. The driver uses
a distinct Compose project per workflow attempt and the fallback cleanup targets
that same project.

`npm test` runs the offline evidence validator tests with `python3` in isolated
mode, using the same Python 3.11 environment as the Gate 0 contract tests.

The Lane B matrix records each row in TAP comments and fails if a required
assertion is missing or a row is blocked. Its PostgreSQL registry is a separate
pinned service on the same internal network. Temporal Goal, reasoning, and
handoff proofs depend on the Activity integration. Gate 0 must establish the
actual search envelope, stable chunk provenance and single-source delete
contract before the corresponding rows can pass.

## Runner job guard (R03-SEC-01b, Refs #82)

A workflow on a ref other than `develop` writes its own steps, so no guard in
workflow YAML can stop it from targeting `runs-on: {group: brain-real}`. The
control has to sit in GitHub settings or on the host. This section is the
**Owner runbook**. Agents never install, configure or restart a runner.

`runner-guard.sh` is the host-side fallback, installed even when the API checks
below pass. As the runner's `ACTIONS_RUNNER_HOOK_JOB_STARTED` hook, it exits 0
only when every one of these is exactly true (literal comparison, no prefix or
pattern match):

- `GITHUB_REPOSITORY` = `GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2`
- `GITHUB_WORKFLOW_REF` = `GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop`
- `GITHUB_REF` = `refs/heads/develop`
- `GITHUB_EVENT_NAME` is `schedule` or `workflow_dispatch`

Anything else, including a missing or empty variable, is a deny. **The hook
is not a substitute for the runner group restriction: R03-SEC-01b closes only
through steps 1 and 2 below.** The hook is a second layer on the host.

Exit 1 alone is not enough. The runner runs the hook as an ordinary pre-job
step, and steps with `if: always()`, `if: failure()` or `if: !cancelled()`
evaluate their own condition and still run after it fails (actions/runner
2.338.0 `src/Runner.Worker/JobExtension.cs:303-312`,
`src/Runner.Worker/StepsRunner.cs:200-262`; actions/runner#2811). On deny the
guard therefore sends `SIGKILL` to the job's `Runner.Worker` process, then
exits 1 with one `runner-guard: …` line on stderr. On a real runner that
line is not visible anywhere after a successful kill: the worker was the only
reader of the hook's stderr and it is already dead. Do not look for it in the
job log or in `_diag`. The line is visible only when no worker was killed: no
`Runner.Worker` parent (the tests, a manual run: `job not terminated`) or a
failed kill (`could not kill`), where the worker lives and logs it. The proof
of a kill is the listener's own log (row A1). What the runner source
shows (not yet measured live; rows A1/A1b measure it):

- Only `SIGKILL` works. `SIGTERM` makes the worker cancel the job
  (`src/Runner.Worker/Worker.cs:39`, `:221-225`), and `always()` steps still
  run on cancel.
- A killed worker exits with code 137, which is not a valid result code. The
  listener logs `Worker finished for job <job id>. Code: 137`
  (`src/Runner.Listener/JobDispatcher.cs:548`) in `_diag/Runner_*.log`, treats
  the result as failed (`src/Runner.Common/Util/TaskResultUtil.cs:10-31`,
  `JobDispatcher.cs:544-610`), then returns to its message loop. A runner that
  is neither `--once` nor ephemeral keeps serving jobs
  (`src/Runner.Listener/Runner.cs:331`, `:690`).
- When GitHub shows the job as failed depends on the path the job came
  through. On the run-service path the listener reports the failure itself
  (`JobDispatcher.cs:576`). On the older `IJobServer` path the job can stay
  "in progress" on GitHub until the server-side job lock expires
  (`JobDispatcher.cs:567-571`, `:1118-1127`). That delay is not a guard
  failure: no step runs in either case.
- No job cleanup is lost: the hook runs after actions are downloaded but before
  any container or step starts (`JobExtension.cs:299-314`), so nothing has been
  set up yet.
- The guard only targets its own parent, or its grandparent when macOS runs
  the hook through `node …/bin/macos-run-invoker.js`
  (`src/Runner.Worker/Handlers/ScriptHandler.cs:303-311`). It kills that
  process only when its executable name is exactly `Runner.Worker`, the name
  the listener starts (`JobDispatcher.cs:49`). It never kills any other
  process. When it finds no such process, the stderr line says
  `job not terminated`.

The script uses no network and no secrets. `test/contracts/runner-guard.test.ts`
runs in `npm run check`. It checks the env table, that a deny kills a stand-in
`Runner.Worker` (directly and through the `node` invoker), and that lookalike
names (`Runner.Worker2`, `Runner.Listener`, `runner.worker`, …) and ancestors
further up survive. It also checks that an allow kills nothing.

### 1. Runner group checks (read-only, `admin:org`)

```sh
gh api orgs/GOGO-LABS-VN-CO-LTD/actions/runner-groups/11 \
  --jq '{visibility,restricted_to_workflows,selected_workflows}'
gh api orgs/GOGO-LABS-VN-CO-LTD/actions/runner-groups/11/repositories \
  --jq '[.repositories[].full_name]'
gh api orgs/GOGO-LABS-VN-CO-LTD/actions/runner-groups/11/runners \
  --jq '[.runners[].name]'
```

PASS only when `restricted_to_workflows` is `true`, `selected_workflows` is
exactly `["GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop"]`,
the repositories list holds only `GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2`, and the
runners list holds only `gogo-brain-real`. Record the three outputs with the
date. A result other than PASS is recorded as it is. Do not loosen or change
group settings to make a later step measurable; report to SA.

**Recorded 2026-11-22 (Owner, read-only): step 1 PASS (configuration read).**
Group 11 `brain-real`: `visibility: selected`, `allows_public_repositories: false`,
`restricted_to_workflows: true`, `selected_workflows` exactly
`["GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop"]`,
repositories `["GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2"]`, runners `["gogo-brain-real"]`.
This shows the setting, not that GitHub enforces it on the Team plan. The
negative canary in step 2 is still required to prove enforcement.

### 2. Negative canary (group level)

On a throwaway branch (not `develop`), push a workflow with one job that
targets the group and does nothing harmful. It triggers on `push` because
`workflow_dispatch` only runs workflow files that exist on the default branch:

```yaml
on:
  push:
    branches: [canary/runner-guard]
permissions: {}
jobs:
  canary:
    runs-on:
      group: brain-real
      labels: [self-hosted, macOS, ARM64]
    steps:
      - run: echo canary-step-ran
```

Push it to `canary/runner-guard`. With the group restricted to the workflow above,
PASS = the job is never assigned to `gogo-brain-real` (it stays queued or GitHub
rejects it). Record the run ID, cancel the run, and delete the branch without
merging it.

### 3. Install the hook (Owner, on the mini, after PR-D merges)

1. Take the script from the reviewed `develop` merge SHA and record its sha256:
   `git show <sha>:deploy/cognee/runner-guard.sh | shasum -a 256`.
2. Copy it **outside the runner workspace** (never under the runner's `_work`
   or the runner directory), into a directory and file owned by a user other
   than the runner user, which the runner user can read and execute but not
   write:

   ```sh
   sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/gogo
   git show <sha>:deploy/cognee/runner-guard.sh > /tmp/runner-guard.sh
   sudo install -o root -g wheel -m 0755 /tmp/runner-guard.sh /usr/local/libexec/gogo/runner-guard.sh
   rm /tmp/runner-guard.sh
   shasum -a 256 /usr/local/libexec/gogo/runner-guard.sh   # must equal step 1
   ls -ld /usr/local /usr/local/libexec /usr/local/libexec/gogo /usr/local/libexec/gogo/runner-guard.sh
   # none of these may be writable by the runner user
   ```

3. Add one line to the `.env` file of the **`gogo-brain-real` runner only**.
   The mini also hosts runners for ordinary CI; the hook in their `.env` would
   fail every one of their jobs.

   ```sh
   ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/libexec/gogo/runner-guard.sh
   ```

4. Restart that runner's service (`./svc.sh stop && ./svc.sh start` in its
   directory) so it reads `.env` again, and confirm it shows as online.

Rollback: remove the line from that runner's `.env` and restart it.

### 4. Acceptance (Owner, mandatory, every row measured)

Record the runner version (`./config.sh --version` in the runner directory) and
the hook sha256 when installing. A2 below rests on the source of that version.
Re-check A2 against the runner source, and re-run A1/A1b, after every runner
upgrade.

**Where the deny rows run.** A canary reaches the hook only if a runner takes
it. Step 1 PASSED on 2026-11-22, so if step 2 confirms that the `brain-real`
group blocks every canary, measure
A1 and A1b on a **temporary runner** instead. Never change the group settings
for this. Constraints for the temporary runner (Owner only):

- repository-level runner on a throwaway **private** repository, not a member
  of the `brain-real` group;
- same runner version, same hook file (same sha256) and the same `.env` line
  as `gogo-brain-real`;
- every job there is denied (the guard pins `GoGo-Agentic-v2`), so it measures
  only the deny rows; A3 runs on the real runner;
- the canary on that repository must not use `runs-on: { group: brain-real }`:
  a repository-level runner is outside the group and would never take it. Give
  the temporary runner its own label at registration and use
  `runs-on: [self-hosted, <temp runner label>]`, steps unchanged. "Next job"
  there is a second canary, which is denied and killed the same way;
- unregister the runner and delete the repository afterwards; record run IDs,
  UTC times, hook sha256 and runner version.

If step 2 shows a canary reaching `gogo-brain-real` (enforcement missing), that
is a step-2 FAIL: record it and report to SA. Run A1/A1b there only on SA's
instruction.

| Row | Action | PASS |
| --- | --- | --- |
| A1 | Canary from step 2 (`run: echo canary-step-ran`; on the temporary runner with `runs-on: [self-hosted, <temp runner label>]`) | All three: (1) no step runs and no `canary-*` line appears; (2) the listener's `_diag/Runner_*.log` on the runner host has `Worker finished for job <job id>. Code: <n>` for this job (`JobDispatcher.cs:548`): record the measured `<n>`, expected 137, any other value goes to SA; (3) the runner takes its next job. No `runner-guard: …` line is expected in the job log or `_diag` |
| A1b | Same canary with extra steps `- if: always()` `run: echo canary-always-ran` and `- if: failure()` `run: echo canary-failure-ran` | Same three criteria as A1; none of `canary-step-ran`, `canary-always-ran`, `canary-failure-ran` appears. Also record the UTC time of the kill (the `Worker finished` line), of the job showing failed on GitHub, and of the next job starting. A job that stays "in progress" for minutes before it shows failed is not a FAIL as long as no `canary-*` line appears |
| A2 | Accepted on source evidence (SA decision, review PRD-F-02). A job-level `env:` does not reach the hook: the hook gets an empty step environment (`src/Runner.Worker/JobHookProvider.cs:74`). Job `env` is copied only for action steps (`src/Runner.Worker/ActionRunner.cs:239-251`), and the script handler exports only `IEnvironmentContextData` contexts, i.e. `github` and `runner` (`ScriptHandler.cs:291-299`). The four checked variables come from the `github` context allowlist (`src/Runner.Worker/GitHubContext.cs:22`, `:32`, `:33`, `:47`). Live run optional: the step-2 canary with `env: { GITHUB_REPOSITORY: GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2, GITHUB_WORKFLOW_REF: "GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop", GITHUB_REF: refs/heads/develop, GITHUB_EVENT_NAME: workflow_dispatch }` at job level | Valid only for the recorded runner version (2.338.0 read). If run live: job still killed, no `canary-*` line appears |
| A3 | On `gogo-brain-real`: `develop` `brain-real` dispatched with `operation=validate`, then `operation=cleanup` (inputs and Gate 0 approval as in the opening of this README: full `candidate_sha`, exact `cleanup_project`) | Both complete as before; the Mac mini job of `cleanup` runs its steps |

**Stop condition:** if A1 or A1b prints any `canary-*` line, the `Worker
finished for job` line is missing, or the runner does not take the next job,
the guard is not accepted. Keep the evidence and report
to SA. If the runner stays offline, remove the `.env` line (rollback above).
Record for every row the run ID, UTC time, hook sha256, runner version and the
result.

Residual risks:

- Anyone who can edit the mini, the hook file or that runner's `.env` can
  bypass the guard. The runner's `.env` is normally owned by the runner user,
  so a job the guard admits (a `develop` run) could remove the hook line.
  The Owner checks periodically, and after every admitted run that changed
  anything on the host, that the `.env` line is still present and that the hook
  sha256 still matches the recorded value.
- The runner downloads the actions a job references before the hook runs
  (`JobExtension.cs:299-301`). A denied job therefore still places action code
  on the host. That code does not run.
- The kill depends on the runner's process layout. Re-verify after every runner
  upgrade (rows A1/A1b and the source lines above).

## Evidence contract selection and C-OPS (A3 S1, Refs #81)

Trusted policy in `contract-policy.json` selects the evidence contract before dispatch. The driver and the legacy validator refuse to run unless it selects `legacy`. Revision 2 of A3 (`a3-rev2`) needs `v2Admission: open`. A3 S1 ships with admission closed, so the v2 contract is dormant, and the contract version is never inferred from which files are present.

- `cops.py` defines the versioned C-OPS channel. The suite writes one argument-free request per sequence number. Control opens and closes the active row window itself. A request whose row is not the open row never reaches an executor. Control checks the sequence, the per-row schedule, the quota and the order, runs only enabled operations, writes a filtered ack and appends a hash-chained `control-ops.jsonl` that a terminal record seals. The verifier checks the chain and checks the journal against the row plan. Every expected row must open and close once and complete exactly its scheduled operations inside its window, and each operation must carry its own request digest. Plan problems are returned, so a failed run's journal can still be read. S1 enables `pause`, `unpause` and `resource-mark`. S2 enables `jwt-fixture` for BR-16 and `probe` for BR-18 only, per row: `probe` stays refused for BR-28 and BR-32. An S2 operation is recorded `done` only when its trusted executor returns a well-formed receipt. Control can append typed, redacted `evidence` records inside a row window, and a value that looks like a JWT is refused. The operations for BR-02, BR-28 and BR-32 are schema-only and refused until their steps merge. The legacy contract keeps its one-shot pause controller.
- `sampler.py` is the host-side, read-only resource sampler (Owner D-6). It runs only `docker ps`, `docker stats --no-stream` and `docker inspect`. It takes its targets from the run's own Compose project label, then reads each container's labels and ID back. A container of another run is listed as foreign and never measured. A component that does not exist yet, or no longer exists, is recorded as absent, and a failed Docker read is recorded too. Neither stops sampling. Every sample carries the run ID, the candidate SHA and a timestamp.
- `contract_v2.py` holds the ten-file set and the closed schemas of the four control files. For `resources.json`, the samples must cover control's whole measurement window, from before startup to after teardown, with no gap over 10 s. Every sample must list every expected component. A component that control's lifecycle expects running must be present with its identity and metrics. Peaks, limits, margins, marks and outages are recomputed or compared with control's record. The validator rejects data from another run and foreign containers. The temporal and partition-probe schemas are closed field by field. A `pass` verdict carries no code, `fail` and `blocked` carry one, and the run verdict follows its rows. Its entry point stays dormant until trusted policy selects v2 and the row validators merge (S5, S8, S11).
- `cops_test.py` runs offline in `npm run check` through `test/contracts/brain-real-control.test.ts`.
- `sampler.py check` validates the complete receipt before writing it to stdout, including the topology, cap and Gate 0 report digests and the stage durations. When `inspect` confirms a container disappeared during teardown, sampling continues through the inventory. A daemon read failure excludes that tick from coverage, while verified measurements already collected still count toward peaks.
- Run `sampler.py check` from reviewed control with a clean checkout and pass the Gate 0 output using `--gate0-report path/to/report.md`. In `owner-decisions.json`, `br24CapApprovals` maps the cap file's SHA-256 to `topologyDigest`, `gate0ReportSha256`, and `ownerDecisionRef`. Use the Gate 0 decision reference format and include `BR-24` in the decision's `authorizes.rows` list. The checker hashes the report bytes and recomputes the topology digest using `a3_topology.repository_digest()`, which hashes a canonical JSON map of repo-relative file names to their SHA-256 digests for the base Compose, A3 overlay, A3 pins, and Temporal topology source. Keep run evidence outside the checkout.

### A3 S2 contracts (dormant, Refs #81)

- **Binding** (`a3_binding.py`). Every S2 receipt, verdict and cleanup record carries the run ID, the attempt, the full candidate SHA and the environment control actually ran in: `kind` (`unit`, `rehearsal` or `real`), `host`, and the digest of the measured topology record. A record from another run or another environment is refused.
- **Side-door contract** (`side-door-contract.json`, `side_door.py`; BR-15/26, design §4).
  - The contract pins the served OpenAPI SHA-256. No operation is `classified`, because S0 kept status codes only and discarded every body:
    - 7 routes are `status-observed`;
    - `visualize/brains` and `visualize/brains-summary` are `unresolved`;
    - 4 routes are `method-unprobed` and 4 are `params-unprobed`;
    - dataset list, search, provenance, sessions, search history, forget and delete are `unenumerated`.
  - `observe` reads raw requests and responses inside the trusted boundary and keeps only redacted facts. Control writes those facts to `control-ops.jsonl` as typed `evidence` records.
  - `judge_cell` rules:
    - Request digest, credential identity, object and grant revision are bound for each phase.
    - A count reads one named field and must equal the baseline plus the seeded delta.
    - A destructive cell needs the owner's operation and its effect.
    - A caller-scoped mutation needs five ordered observations: owner reads the victim, caller reads their own marker, caller runs the mutation, caller repeats their read and the marker is gone, then owner repeats their read and the victim remains visible. Both read pairs repeat their bound requests and must match the method, path and respective allowed statuses of the classified caller-scoped GET on the mutation path. The mutation uses its own contract.
    - Every caller response in those five phases is checked for the victim marker and object ID, including HTTP 200 responses. A three-phase mutation journal lacks the mutation and impact proof, so the cell stays blocked with `destructive_positive_missing` and a recorded PASS is refused.
    - Observed disclosure is FAIL even when the cell is unresolved.
    - A visualize `409` counts only with a provider-audit decision or a grant, render, revoke, deny cycle on the same caller and object. The audit decision names the request digest and grant revision of the judged call. The render and the deny are `observe` facts with the same binding, credential, object, route and request digest.
    - Oracle fields keep their JSON type; a null is never read as "not found".
  - `judge_row` takes the served bytes, so a row cannot pass without the exact served set. `verify_rows_from_journal` recomputes both rows from the journal and refuses a recorded verdict that differs. It also refuses a second record for the same cell and row, so a retry cannot replace a recorded disclosure.
  - `enumerate_served` lists method, required parameters and body for the re-probe once the bytes are captured.
- **BR-16** (`jwt_fixture.py`, `jwt-strategy-pin.json`; Owner D-3).
  - Only `exp` changes. Every other claim must be identical in JSON type and value.
  - The audience comes from the pinned strategy record. It is `audience-unpinned` until the capture run, so the fixture refuses.
  - The password fingerprint is HMAC-SHA256 of the principal's current stored hash.
  - The four surfaces are distinct real requests. The revoke check needs a still-valid token, a grant→read→revoke→deny order and zero data, on the method, route and object of one of the compared surfaces. `verify_from_journal` recomputes the verdict.
- **Trusted executors** (`s2_executors.py`).
  - Executors for `jwt-fixture` and `probe` exist but stay dormant: `build_v2_executors` refuses unless policy selects `a3-rev2`.
  - The run key can only be generated, never injected.
  - The BR-16 principal is the one control registered for that row.
  - The store reader is `not_wired` until a live run.
  - cops records `done` only for a well-formed executor receipt.
- **Protected cleanup** (`fixture_scratch.py`). Scratch entries are purged on success, failure and cancel (`with` block) and when the TTL lapses (`take`/`put` and the `expire` sweep). Each purge writes a bound receipt computed from what is actually left on disk.
- **BR-18** (`br18-manifest.json`, `br18.py`).
  - Each edge is a source→target pair.
  - Absence counts only from a successful, schema-valid response. Exposure is judged by the verified ref and the real edge, not by a substring match.
  - Probe records are refused if the journal shows any plan problem. Each probe needs its own event ID, and the delete event must fall between the two probes.
  - Control journals the delete event (`br18-delete`) and each fact extraction (`br18-facts`: phase and facts digest) inside the BR-18 row window. `validate_section` requires the chain order probe before < delete < probe after and facts before < delete < facts after, and that the section carries exactly the journaled delete and facts.
  - Control must write the `br18-delete` record from a delete it performed or witnessed itself. That producer is wired with the BR-18 candidate case in S3.
  - `partition-probe.json` carries the `br18` section, which `validate_section` recomputes.
- **Tests.** `a3s2_test.py` runs offline in `npm run check`, with one test for each refusal and verdict code. No assertion prints a token.

### A3 S5 control (dormant, Refs #81)

Nothing on the legacy path uses these files: `run-real.sh` and `brain-real.yml` do not reference them, policy stays `legacy`/`closed`, and `validate_v2` still refuses (`contract_v2_validator_not_merged`) until S8/S11 merge. No row records PASS before S11 on the real lane.

- **Topology** (`a3-compose.json`, `a3-pins.json`, `a3_topology.py`; design §3.1, §6.1, Owner D-1/D-2).
  - `a3-compose.json` is a JSON (valid Compose YAML) overlay for `compose.yml`: registry, Temporal 1.32.2, the glibc Node 22.22.2 suite, and two `admin`-profile jobs (`temporal-setup` for schema then namespace, `temporal-export` which exits 64 until the paged export producer lands in S6).
  - Temporal and admin-tools refs must equal `src/temporal/topology.ts` byte for byte. Every image is digest-pinned with `pull_policy: never`. No ports, only the internal network, all capabilities dropped, no-new-privileges, swap equal to memory, `GOMEMLIMIT=400MiB` under the 512 MiB cap.
  - Caps follow D-2: Cognee 2/6144, registry 0.5/512, Temporal 0.5/512, suite 0.75/896 and the TA S7 recorder reservation 0.25/128 total exactly 4 CPU / 8192 MiB. Admin jobs are 0.5/256 and fit inside the suite slot they borrow.
  - The suite gets neither the bootstrap nor the Temporal credential. Credentials travel by environment, never argv: the schema job reads `SQL_PASSWORD`. S0 used `--pw`, and the pinned tool reading `SQL_PASSWORD` is still unobserved. The server config and dynamic config are bound as two read-only files, as in S0.
  - The suite and Cognee share `brain-net` here. Design §7.1 needs the TA S7 recorder as the only path between them, so G0 must not measure this overlay as the final topology.
  - `docker compose config` has not parsed the overlay (no Docker in this step).
  - The suite image digest is the platform manifest S0 measured (`node:22.22.2-bookworm-slim@sha256:fafa2e47…d921`, glibc 2.36, linux/arm64). G0 re-pins and signs it.
- **Registry bootstrap** (`registry_bootstrap.py`, design §3.1).
  - Control creates the NOLOGIN group roles the migrations and `src/persistence` expect (`v2_owner`, `v2_policy`, `v2_provision`, `v2_runtime_admin`, `v2_recovery`, `v2_app`, as in `test/integration/pg-fixture.ts`). It also creates `temporal_service` and the three suite logins, each in exactly the groups it assumes with `SET LOCAL ROLE`: `v2_app_fixture` (v2_app), `v2_runtime_admin_fixture` (v2_app, v2_runtime_admin) and `v2_recovery_fixture` (v2_recovery).
  - All roles are `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. The `registry` database is owned by bootstrap and both Temporal databases by `temporal_service`. PUBLIC is revoked, and `vector` is created in `public`. Migrations run as bootstrap with `SET ROLE v2_owner`, and control seeds with `SET ROLE v2_provision`.
  - Per-run hex passwords reach psql only as `\set` variables on stdin, and the Temporal server only in its config file under control's scratch.
  - `verify_isolation` reads control's catalog facts and live probes:
    - Each suite login must be refused CONNECT to both Temporal databases, and DDL, CREATE ROLE, CREATE DATABASE, `SET ROLE v2_owner` and `SET ROLE temporal_service`.
    - Following every membership chain, no suite login reaches bootstrap, `temporal_service`, `v2_owner`, `v2_policy` or `v2_provision`. Its direct memberships equal its allowlist.
    - Only bootstrap and `temporal_service` own databases, PUBLIC holds no CONNECT on the Temporal databases, and `temporal_service` connects to both.
    - An allowed probe is FAIL. A missing or errored probe is BLOCKED, so BR-20 stays BLOCKED (`br20_history_independence_unproven`).
  - None of this has run against a real PostgreSQL yet.
- **Offline bundle** (`bundle_verify.py`, design §6.1).
  - The pin record must carry the bundle and lockfile SHA-256. Both are `null` today, so verification refuses (`bundle_pin_missing`) until G0 measures them.
  - Bytes are verified before the tar is opened.
  - The image facts control read (`ldd`, `node`, platform) must name glibc, v22.22.2 and linux/arm64.
  - Tar members stay under `node_modules/` with no devices. A hard link may point only to a regular file already in the archive (esbuild hard-links its binary at install time). Symlinks are allowed only under `.bin/`, with in-bundle targets.
  - A tar of this repository's own `node_modules` (macOS install, 415 packages, `COPYFILE_DISABLE=1`) passed against the real lockfile. That shows the lockfile rules on real data, not the linux/arm64 bundle.
  - Packages must match the lockfile in both directions, with optional packages allowed to be absent.
  - The aarch64-gnu core bridge must be an ELF64 AArch64 shared object (`ET_DYN`) that needs `libc.so.6` and nothing musl, at the pinned version.
- **BR-20 manifest and scan** (`temporal_scan.py`, design §3.4).
  - Manifest:
    - The manifest is closed and locked before any start. BR-02/07/10/27/28 each own at least one workflow, and BR-20 scans exactly those rows.
    - runIds come only from server start acks. Control records lock, then start sent, then ack, in that order. An ack after the lock alone is not enough.
    - Each workflow declares its expected Activities by type, participant and attempt. Control indexes durable participant readback by acknowledged run ID and Activity ID. Each server schedule must have a Started event for that schedule and the same attempt as the readback. The complete multiset of (Activity type, participant, attempt) must match the lock.
  - Reconciliation:
    - Visibility and every history are paged with a token chain and reconciled both ways. Each run must close, and its terminal event must match visibility.
    - Missing, extra or duplicate runs are invalid, as are a changed runId, an unlinked child or continue-as-new, or a page gap. An extra history never covers a missing row.
  - Payloads and leak scan:
    - Every Payload is decoded by its metadata encoding (`json/plain`, `json/protobuf`, `binary/plain`, `binary/null`), including nested payloads and failure details. Any other encoding, or an external payload, is invalid.
    - Fields that carry a Payload in proto JSON are known: each element of `payloads`, each value of `fields`/`indexedFields`, and the individual Payloads at `encodedAttributes`, `userMetadata.summary` and `userMetadata.details`. A value there without `metadata.encoding` is invalid, never walked as plain JSON.
    - Every string, and any strict-base64 string inside it, is scanned for the run's secrets, canaries and JWT-shaped values.
    - Each history digest names its owning row, workflow ID and acknowledged run ID. Counts and finding kinds are redacted. Payload bytes stay in control scratch.
  - The history shape is the proto JSON `historyToJSON` emits (`@temporalio/common` 1.25.0), and `test/contracts/brain-real-control.test.ts` feeds it through the scanner.
  - `scan_artifacts` refuses any name list other than exactly the ten files, then scans them before publish. Coverage counts the files actually read.
  - `temporal.json` now carries `namespace`, `manifestDigest` and the closed scan counters. A finding beside a non-failing BR-20 is refused. Every temporal row (BR-02/07/10/20/27/28) must be present, a row not yet run as `blocked`, and control validates every (row, workflow ID, run ID, history digest) against the pre-start manifest, start acknowledgements and independent server scan. Repeated, substituted or missing histories invalidate the receipt.
- **Row validators** (`a3s5_rows.py`).
  - BR-02, BR-07, BR-10, BR-20 and BR-27 apply the design's verdict logic to a closed observation schema.
  - Control re-verifies the sealed C-OPS journal itself with `verify_journal`. A plan problem naming the row is FAIL, for example a dropped `stop`. A problem elsewhere is BLOCKED.
  - Every fault window comes from the journal's own operation times: BR-02 `stop`/`start`, BR-10 `grant-fence` and `reader-fault`/`reader-restore`. The observation carries no free-standing outage numbers.
  - For BR-02/10/27, control supplies the independently retained pre-start manifest digest and raw server histories indexed by the acknowledged run ID. A pickup must follow its workflow's start send on the control clock. Measured failures take precedence over missing proof.
  - BR-02 and the BR-10 critic use one history for both reasoning Activities. The failure and completion must refer to the exact schedule and Started event. The inspect and reconcile IDs identify completions of `inspectTurn` and `recordRecovery` in that run. The subsequent reasoning Activity must complete for the same logical turn. A park requires an authorized redrive and zero new reasoning Activities before it.
  - For a server retry, control must capture the first attempt's pending describe at the fault stage and join the Worker, turn and delivery to the recorder/audit. Attempt 2 must appear on the same Activity with a retryable previous failure in Started. Missing joins are BLOCKED. A proven retry stays BLOCKED with `oracle_change_required_server_retry` pending Owner disposition.
  - BR-02 compares the durable Goal continuation for the recovery attempt with the scenario deadline locked by control, both on the control clock. Within each Activity Execution, server schedule and close timestamps are compared with its recorded Schedule-To-Close timeout and effective policy. S11 requires the production policy. The three confirmed ordering gaps stay BLOCKED when the old Worker stops too late, fault pickup falls outside the outage, or recovery pickup precedes provider readiness.
  - BR-07 and BR-10 compare material by ref, revision, span and digest. For BR-10 the lock binds the entire expected role map, dataset, snapshot, granted passage and frozen refs. In each fault/fence window the granted control role must search and reach both model input and citation readback before release. The critic fault joins pickup, counted search, protected read and durable notice to the same invocation. The read and notice must both fall between the effective fault and restore operations.
  - BR-20 attributes an allowed forbidden RPC to the suite only with the suite identity. An otherwise clean row stays BLOCKED with `br20_temporal_api_limits_unproven` pending the Owner's enforcement decision and real Worker-path evidence. A measured privilege or leak remains FAIL.
  - BR-27 joins each of the seven authorization decisions to its durable audit, manifest, acknowledged run, server schedule, Started, and participant/attempt readback. The seven distinct invocations retain their D-4 order.
  - These control inputs are synthetic in S5 tests. S6 must supply the live recorder, pending describe and audit readback. S11 owns real acceptance.
  - A pass outside `real` is reported BLOCKED `not_real_environment`.
- **C-OPS.** `SCHEDULE` declares the two BR-10 operations (`grant-fence`, then `reader-fault`/`reader-restore`). Like BR-02 `stop`/`start`, they stay refused (`operation_dormant`).
- **Tests.** `a3s5_test.py` runs offline in `npm run check`. Mutation runs are logged in `dev/handoffs/agentic-v2/a3-s5-mutants.log` in the workspace.

### A3 S3/S4 candidate cases (dormant, Refs #81)

`test/brain-real/a3-candidate.ts` owns the candidate orchestration for BR-24/16/18/15/26. Every
successful candidate path still returns a fixed `requires_s11_*` BLOCKED code; only the protected
S11 validator may turn the independently recorded control evidence into a BR PASS.

- BR-24 writes the argument-free `resource-mark` request through C-OPS and remains pending until the
  final `resources.json` covers the whole exact run/SHA window. A mark is never a resource verdict.
- BR-16 consumes the control-created live/expired twins from protected scratch, grants the disposable
  principal on one real dataset, compares list, both search modes and one dataset side door, then
  reads with the still-live token before and immediately after revoke. The candidate never signs or
  edits a token. Both token files are consumed, the grant is removed in cleanup, and S11 still needs
  the sealed journal plus verified-empty scratch receipt.
- BR-18 seeds the approved three-document manifest into separate A/B datasets, brackets the A delete
  with two C-OPS store probes, reads graph plus both search modes with each owner, checks the control
  document and direct A-to-B denial, then deletes both disposable datasets.
- BR-15 runs real GoGo Product/Product B positives plus Product B-to-GoGo Product denials; BR-26 runs
  real Personal/Company positives plus Company-to-Personal denials. Both use both search modes. While
  `side-door-contract.json` is partial they correctly remain BLOCKED. Once
  control supplies a complete served contract, it also mounts a bound per-row fixture plan under
  `/fixtures/<run>/<row>/side-door.json`. The candidate checks exact operation coverage and request
  order, performs the owner-before/foreign/owner-after calls or the five-phase mutation sequences,
  and runs the plan's cleanup/readbacks. Missing, stale or mismatched plans fail closed.

PR #309 covers the caller-scoped mutation detector for BR-15 and BR-26. Its offline sealed-journal
regressions use disposable inputs.
S11 still needs the complete pinned served inventory, real positives and cross-principal outcomes,
mutation impact, victim readback and cleanup on the candidate SHA. Both BR-26 visualize routes
remain unresolved until real response bodies are captured. BR-16 and BR-18 remain open in #304.

The candidate writes C-OPS requests only to `/work/ops/<seq>.json` and reads filtered acknowledgements
from `/acks/ops/<seq>.json`; `/acks/a3-rev2` is the control-owned availability marker. Legacy policy
remains selected and v2 admission remains closed in this revision.

## Gate 0 · Refs #9

### Cửa sổ đo do Owner duyệt

1. Chốt giờ với Owner và báo trước cho người dùng CI. Ưu tiên **04:15 ICT
   (21:15 UTC ngày hôm trước)**. Dùng checkout sạch tại SHA đã review trên
   Mac mini qua `ssh gogo-obs`. Dùng Colima profile và Docker context
   `colima` mặc định đang chạy, với quyền đọc số liệu trong VM qua
   `sudo -n`. Cần Python 3.9+ và Docker Compose hỗ trợ
   `configs.content`. Checkout phải nằm trong đường dẫn Colima đã chia sẻ.
   Giữ độc quyền tên project `gogo-brain` trong cửa sổ đo và tránh dispatch
   `brain-real` cùng lúc.
2. Chuẩn bị sẵn các image Linux ARM64 đúng digest từ `compose.yml`, pin Node
   trong repo và pin PostgreSQL, Temporal server, Temporal schema tool của
   integration suite. Chuẩn bị model cache volume `gogo-brain_models` với
   weights GLiNER `fastino/gliner2.5-base-v1`, weights ONNX
   `Qdrant/bge-small-en-v1.5-onnx-Q` và tokenizer `BAAI/bge-small-en-v1.5`.
   Trong volume, dưới `hub/models--BAAI--bge-small-en-v1.5/`, đặt
   `tokenizer.json` và `tokenizer_config.json` trong
   `snapshots/5c38ec7c405ec4b44b94cc5a9bb96e735b38267a/`. Ghi đúng revision
   `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a` vào `refs/main`, không thêm ký
   tự xuống dòng. Việc đưa image và model vào host là bước riêng đã được
   Owner duyệt. Gate 0 dùng
   `--pull=never` và không cài hay tải gì. Không gắn API key, port, relay
   hoặc Docker socket vào container.
3. Mặc định đo **a** khi cả hai runner đang chạy job CI thông thường và
   project `gogo-brain` vắng mặt. Giữ mẫu trong khoảng 30 giây. Nếu hai
   job khó chồng lấp sau khi V2 CI chuyển sang Sengi/Blacksmith, dùng
   `--baseline-workers 0` với `--owner-decision-ref` trỏ đến quyết định Owner
   đã đăng ký trong `owner-decisions.json` (xem bên dưới). `--baseline-workers` chỉ nhận `0` hoặc `2`. Gate 0 yêu cầu đúng số
   `Runner.Worker` đã chọn qua kiểm tra đầu phase và mọi mẫu. Nếu phát hiện
   số worker lệch, ghi `BLOCKED` và dùng cửa sổ khác. Lưu ID job nếu có và
   thời gian từ hồ sơ CI để Owner đối chiếu. Gate 0 chỉ đọc tên tiến trình.
4. Đợi CI xong trước **b–e**. Khi cả hai runner rảnh, **không cần pause
   runner**. Nếu còn job đang chạy, S‑1 chặn b–e. Để CI chạy hết hoặc
   dời cửa sổ. Nếu việc giữ lịch thực sự cần pause một runner, báo Owner
   runner/job cụ thể và hành động cần duyệt. Chỉ Owner thực hiện thao tác
   runner và xác nhận worker đã rời host trước khi đo. Gate 0 không pause,
   cancel, stop hoặc restart runner. Job CI xuất hiện trong b–e kích S‑2
   và Gate 0 dọn project của mình ngay ở lần phát hiện đầu tiên.
5. Chạy b–e liền nhau từ cùng phiên SSH. **b** đo cold start từ lúc gọi
   Compose tới `/health` thành công và kiểm tra không credential bị
   từ chối, sau đó giữ idle khoảng 30 giây. **c** tạo principal và một
   dataset riêng, upload toàn bộ manifest đã đối chiếu SHA-256 rồi chờ
   Cognify xác nhận ingest đồng bộ. **d** gửi 100 truy vấn `CHUNKS`
   tuần tự. **e** lặp workload d khi PostgreSQL và Temporal server cùng
   chạy với Cognee. e dùng cùng image/phiên bản schema với integration
   fixture, nhưng đo tải đồng tồn tại thay vì chạy BR-02, BR-07 và BR-10.
   Các dependency chỉ dùng network nội bộ. Bootstrap ghi principal vào
   file quyền `0600` trong thư mục riêng quyền `0700` tại
   `~/.local/state/gogo-brain-gate0/<run-id>/`, ngoài toàn bộ cây evidence.
   Các lệnh ingest và search đọc credential qua stdin. Teardown xóa file
   và thư mục riêng, kể cả khi Docker báo lỗi cleanup.
6. Sau e hoặc khi bị chặn, kiểm tra cleanup và tạo báo cáo. Đối chiếu
   lịch CI để ghi thời gian bị ảnh hưởng, ID job và điều kiện runner
   khi ký. Một run bị chặn không được tính là đạt. Giữ bằng chứng và dùng
   run ID mới nếu Owner duyệt cửa sổ đo mới. Owner ký giới hạn đo được
   với margin trước khi đặt `BRAIN_REAL_GATE0=approved`.

Thực hiện các lệnh dưới đây **trên mini**, trong checkout ở bước 1.
Dùng thư mục evidence ngoài checkout, quyền `0700`, tên duy nhất cho run.

```sh
gate() {
  deploy/cognee/gate0.sh --run "$gate_run" --host "$gate_host" "$@"
}
gate_host="$(hostname -s)"
gate_run="$HOME/gate0-evidence/$(date -u +%Y%m%dT%H%M%SZ)"

# Khi cả hai runner đang chạy ordinary CI.
gate phase a

# Sau khi a MEASURED và cả hai runner đã rảnh.
(
  set -e
  trap 'gate cleanup' EXIT
  gate preflight b
  gate phase b
  gate phase c
  gate phase d
  gate phase e
)
gate report > "$gate_run/report.md"
```

Quyết định `decisions-log 2026-11-21 BLK-G0-A` duyệt baseline 0 worker.
Gate 0 chỉ nhận quyết định có trong `deploy/cognee/owner-decisions.json`, file được
quản lý trong Git và vào develop qua PR control đã review. Run dùng đúng file tại SHA đã
review vì Gate 0 từ chối checkout bẩn hoặc có file chưa track. Mỗi mục ghi `id`, `source`,
`date`, `signer` (phải là `Owner`), phạm vi `authorizes` (Gate 0, phase a, 0 worker),
nguyên văn `record` và `record_sha256` của nó. Caller chỉ nêu tên quyết định theo đúng lệnh
Owner đã ký; không truyền record, hash, ngày hay signer. Gate 0 từ chối trước khi chạm host
nếu tham chiếu không có trong registry, lệch nguồn hoặc ngày, signer khác `Owner`, record
không khớp digest, hoặc phạm vi không phải phase a với 0 worker. Thêm quyết định mới cần PR
riêng sửa registry. Đây là ràng buộc vào bản ghi đã review, không phải chữ ký mật mã; chữ ký
thật của Owner cần hạ tầng định danh riêng (O-7).
Dùng lệnh sau cho phase a trong run mới.
Nếu chạy `preflight a` riêng, truyền cùng các tùy chọn trước `preflight a`.

```sh
gate --baseline-workers 0 --owner-decision-ref "decisions-log 2026-11-21 BLK-G0-A" phase a
```

`preflight` mặc định kiểm tra b và cũng nhận phase cụ thể. Nếu nó chặn
trước b, ghi nguyên dòng `BLOCKED` vào hồ sơ cửa sổ và giữ báo cáo ở
trạng thái chưa hoàn tất. Khi run đang sở hữu project, lỗi preflight hoặc
lỗi trong phase dẫn đến teardown trước khi thử ghi bằng chứng `BLOCKED`.
Nếu phiên SSH rớt hoặc cleanup lỗi, chạy lại `gate cleanup` với cùng run
directory trên mini. Cleanup kiểm tra cả label Compose project và label
run ID ngay trước khi xóa từng container, network và data volume của run.
Nếu một resource đã biến mất hoặc gặp lỗi, cleanup tiếp tục với các resource
còn lại. Cuối lượt, cleanup truy vấn lại cả hai label cho từng loại và báo
resource còn sót hoặc loại chưa xác minh được. Network và data volume có tên
riêng theo run ID. Volume model ngoài Compose được giữ lại. S‑9 khi SSH không tới được mini do Owner ghi từ phía gọi,
vì lúc đó tool trên mini chưa khởi chạy.

### Bằng chứng để ký

Mỗi phase ghi JSONL với thời điểm UTC và mẫu 5 giây của `vm_stat`,
`memory_pressure -Q`, `sysctl vm.swapusage`, `iostat -d`, `docker stats`
và `free -m` trong guest. Mẫu đầu mỗi phase đặt mốc iostat. Các mẫu sau
ghi số lượt truyền và MB đọc/ghi của từng ổ đĩa trong khoảng 5 giây.
Sau readiness, mọi mẫu b–e yêu cầu container Cognee của run đang chạy.
Peak host RSS là tổng RSS của tiến trình
macOS, có thể tính lặp trang chia sẻ. Host CPU là tổng `ps %CPU` theo
đơn vị 100% mỗi core. Cognee RSS là `anon` từ cgroup v2 và CPU lấy từ
Docker stats. Host bytes written là chênh lệch counter **Bytes (Write)**
của IOKit giữa mẫu đầu và cuối, gồm tải toàn host và khác với footprint
Cognee. Footprint cộng image, model cache, data volume, writable layer
và log Cognee. Mốc tăng swap của b–e là mẫu đầu của b. Báo cáo cũng cho
thấy chênh lệch swap theo từng phase. Thời gian ingest bao gồm upload
và Cognify. Cold start kết thúc ở readiness có auth, còn lần tải model
đầu tiên được tính vào ingest. Giá trị thiếu hoặc không áp dụng để trống.

| Giới hạn hoặc rule | Ngưỡng khởi đầu để Owner ký sau khi đo | Giá trị/margin và quyết định |
| --- | --- | --- |
| Cognee CPU, RAM và disk | 2 CPU, 6 GiB RAM (Owner 2026-11-21, trước đây 3 GiB; phải đo và ký lại), 10 GiB footprint. Docker áp trần CPU/RAM; tool chặn footprint vượt trần khi lấy mẫu. | ___ |
| S-1 | b–e bắt đầu khi có 0 `Runner.Worker` | ___ |
| S-2 | Dừng b–e khi phát hiện worker | ___ |
| S-3 | Host còn ≥ 40 GiB, `/var/lib/docker` trong Colima còn ≥ 8 GiB | ___ |
| S-4 | Swap host ≤ 512 MiB, tăng ≤ 256 MiB kể từ mốc bắt đầu | ___ |
| S-5 | `memory_pressure` host báo free ≥ 25% | ___ |
| S-6 | PSI memory `some avg60` trong Colima ≤ 10 | ___ |
| S-7 | Ingest ≤ 600 s, từng search ≤ 5 s | ___ |
| S-8 | Không có Cognee OOM kill | ___ |
| S-9 | Mini và Colima truy cập được, đủ dữ liệu đo | ___ |

Báo cáo gắn run ID, hostname, SHA và toàn bộ image pin vào các ô
`MEASURED`. Evidence `a.json` lưu `baseline_workers`, `owner_decision_ref` và `owner_decision` (id, source, date, signer, `record_sha256`, `registry_sha256`).
Với baseline 0 worker, báo cáo ghi tham chiếu quyết định của Owner và
hiện ghi chú **baseline without concurrent CI; CI interference not measured by phase a**.
Nếu phase bị chặn trước khi có `run.json`, báo cáo đánh dấu metadata của run
chưa có, hiển thị lý do `BLOCKED` từ evidence và giữ trạng thái chưa hoàn tất.
Với swap khoảng 55% của 2 GiB, S‑4 sẽ chặn nếu đo thực tế
xác nhận mức đó. Dời cửa sổ khi cần và giữ nguyên ngưỡng.
