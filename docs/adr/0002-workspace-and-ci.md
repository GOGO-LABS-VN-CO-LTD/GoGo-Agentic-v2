# ADR 0002 · TypeScript workspace and CI

The repository root is the NodeNext TypeScript workspace. `src/` contains runtime modules, `tools/` contains TypeScript ESM check commands, and `test/` contains the suites. The private package `@gogo/agentic-v2` pins Node `22.22.2`, npm `10.9.7`, and its direct dependency versions. DEV normalizes the ported `package-lock.json` with the pinned npm. CI installs from that lockfile with `npm ci`. The build emits to ignored `dist/` and rewrites relative TypeScript imports to JavaScript extensions.

## Check commands

Run from the repository root with the pinned Node and npm.

```sh
npm install
npm run check
npm run test:it
npm run test:temporal:it
```

`npm run check` runs typecheck, typed ESLint, the language lock, AC and parity reconciliation, the serial Node test suite through `tsx`, and the emitting build. Lint checks final newlines and trailing whitespace and rejects inline overrides and TypeScript suppression directives under #3. `npm run test:it` runs the PostgreSQL suite and `npm run test:temporal:it` runs the Temporal lifecycle and workflow suites sequentially on a DEV host with Docker. The integration matrix runs with fail-fast disabled. The shard registry in `tools/ci-shards.ts` supplies a single Blacksmith matrix. Each shard serializes repeat runs of the same candidate SHA and reuses a successful verification for its own shard. Billed minutes need measurement on the first eligible CI run. See the [persistence instructions](../persistence.md) and [Temporal instructions](../temporal.md) for configuration and evidence requirements.

## Pull request scope

The `scope` job runs with full Git ancestry and the dependency-free TypeScript classifier from the PR's merge base. Its ordered path rules live in [tools/ci-scope.ts](../../tools/ci-scope.ts). A `.md` file under `docs/adr/` or `dev/`, or at the root apart from `README.md`, can skip both checks if each existing side of the raw Git diff is a regular, non-executable UTF-8 text blob without a shebang. Other docs, Markdown that fails this check and unit-test-only changes run at least `v2`. Runtime code, shared fixtures, build inputs, workflow or classifier changes and unknown paths run both. The three-dot diff counts deleted paths and both paths of each rename. An empty diff, more than 3,000 paths or a scope computation error runs both checks.

On `pull_request`, GitHub loads the workflow YAML from the PR merge commit. The candidate therefore controls the CI checks, including how they consume receipts. The trust boundary is Trusted admission, whose `pull_request_target` controller runs the workflow from the protected base.

The required `integration` check accepts an explicit scope skip. Otherwise the matrix must succeed. For PRs targeting `develop` or `master`, the minimum shard roster and its gate names come from the event's base SHA. Each base shard and each additional matrix shard needs a successful job with a completed, successful gate named for the candidate SHA, or a successful job with a validated receipt for that shard and SHA. If that base has no roster, verification fails closed. Pushes to `develop` or `master` and manual dispatches select the full suite. Feature branches run CI only through their pull request (2026-11-22).

Place Temporal workflow code in a `workflows/` directory under `src/`. Within that tree, workflow value imports may use `@temporalio/workflow` and local modules below the importing module's directory. Standalone `workflows.ts` and `*.workflow.ts` files may import values from the Temporal workflow SDK. Type-only imports can cross the boundary. Put runtime I/O, activities, workers and other host code outside workflow directories.

## Language lock and offline records

The Git-index check requires zero tracked handwritten JS/JSX/MJS/CJS and zero tracked suffixless Node scripts on every candidate. It checks Node shebangs, executable or suffixless JavaScript, tracked build artifacts, effective compiler options and workspace TypeScript coverage. `npm run check:lock -- --release` runs the same guard. Negative tests stage violations in disposable Git indexes and exercise the same command CI uses.

The pinned Temporal 1.25.0 client publishes two schedule declaration constraints that fail under `exactOptionalPropertyTypes`. The workspace enables `skipLibCheck` to consume the published SDK types while TypeScript fully checks first-party implementation files and their use of those types. The language lock still requires every strict flag, rejects `noCheck` and `skipDefaultLibCheck`, and rejects first-party declaration files covered by `skipLibCheck`. Reassess the exception when updating the SDK.

The [V1 tree snapshot](../inputs/v1-tree.json) contains every path, blob SHA and mode at A1 rev1 baseline `0072f72`. It includes metadata extracted from the pinned blobs for line anchors, role identities and the Telegram command catalog. The [V1 first-parent snapshot](../inputs/v1-first-parent.json) records the six A1 seed commits and the registered commits through the watermark in the [delta register](../v1-delta-register.md). Both register checks run with only the committed inputs under `docs/`.

Run `npm run advise:v1-deltas -- /path/to/GoGo-Agentic` at each group gate and before the final review. The advisory uses the supplied V1 clone's local `origin/master`. Update the first-parent snapshot, delta rows and both watermark fields together after reviewing incoming changes. Refresh issue snapshots and their register digests together when the Owner synchronizes issue text.

## Runner and evidence

When selected (S4 fixture), `v2` checks out the exact event head and runs the root package in the pinned Linux `node:22.22.2` image on Blacksmith (TA-HOST-132). Installation needs registry access in CI. Candidate jobs have `contents: read`. Receipt lookup and aggregate verification use `actions: read` on Blacksmith. The trusted admission `request`, `plan`, `collect`, `verify` and E2E jobs run on the Mac mini in the dedicated runner group `gogo-admission-control`, restricted by the Owner to this repository and its develop workflows (TA-HOST-132).

Receipt lookup runs before the per-SHA job lock. If two runs miss the same receipt, both can execute the gate in sequence and spend extra runner minutes. Rechecking under that lock would require Actions API access in a candidate job or moving the lock around both lookup and execution. The duplicate gate still has to pass. A reuse hit logs the original run ID. Preserve the verification run and record reuse, cancellation and retry outcomes. Where branch protection is unavailable, verify and record the exact-head job manually.

The V2 timeout and Part A forecast are **PROVISIONAL / OWNER DECISION PENDING**. At G1 DEV records per-SHA durations, tested revision, runner and reasons for canceled, skipped or retried jobs. Track runner minutes per job. Book the GOGO-LABS-VN-CO-LTD/GoGo-Agentic#164 readiness regression repetitions on the mini outside CI hours and record the 20 outcomes. Capture the V1 Linux regression in the V1 repository at baseline, after relevant V1/config/compatibility changes, and before final parity. G1 and release acceptance require their own recorded evidence.

## Dispositions

| Decision record | PM | Architect | Security | Owner |
| --- | --- | --- | --- | --- |
| ADR 0002, TypeScript workspace and CI | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 |

The Owner signed all four roles on 2026-11-19 after reviewing the record (decisions-log entry "ADR 0001–0003 ký").
