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

`npm run check` runs typecheck, typed ESLint, the language lock, AC and parity reconciliation, the serial Node test suite through `tsx`, and the emitting build. Lint checks final newlines and trailing whitespace and rejects inline overrides and TypeScript suppression directives under #3. `npm run test:it` runs the PostgreSQL suite and `npm run test:temporal:it` runs the Temporal lifecycle and workflow suites on a DEV host with Docker. Blacksmith runs `integration-postgres` (`npm run test:it`), `integration-temporal` (`npm run test:temporal:it`) and `integration-launcher` (`npm run test:launcher:it`) in a suite matrix with fail-fast disabled on PR heads and pushes to `develop` and `master`. The aggregate `integration` check succeeds only when the matrix succeeds. Each shard serializes repeat runs of the same candidate SHA and reuses a successful verification for its own shard. The suites and runner size are unchanged. The npm cache offsets repeated setup, and billed minutes need measurement on the first eligible CI run. See the [persistence instructions](../persistence.md) and [Temporal instructions](../temporal.md) for configuration and evidence requirements.

Place Temporal workflow code in a `workflows/` directory under `src/`. Within that tree, workflow value imports may use `@temporalio/workflow` and local modules below the importing module's directory. Standalone `workflows.ts` and `*.workflow.ts` files may import values from the Temporal workflow SDK. Type-only imports can cross the boundary. Put runtime I/O, activities, workers and other host code outside workflow directories.

## Language lock and offline records

The Git-index check requires zero tracked handwritten JS/JSX/MJS/CJS and zero tracked suffixless Node scripts on every candidate. It checks Node shebangs, executable or suffixless JavaScript, tracked build artifacts, effective compiler options and workspace TypeScript coverage. `npm run check:lock -- --release` runs the same guard. Negative tests stage violations in disposable Git indexes and exercise the same command CI uses.

The pinned Temporal 1.25.0 client publishes two schedule declaration constraints that fail under `exactOptionalPropertyTypes`. The workspace enables `skipLibCheck` to consume the published SDK types while TypeScript fully checks first-party implementation files and their use of those types. The language lock still requires every strict flag, rejects `noCheck` and `skipDefaultLibCheck`, and rejects first-party declaration files covered by `skipLibCheck`. Reassess the exception when updating the SDK.

The [V1 tree snapshot](../inputs/v1-tree.json) contains every path, blob SHA and mode at A1 rev1 baseline `0072f72`. It includes metadata extracted from the pinned blobs for line anchors, role identities and the Telegram command catalog. The [V1 first-parent snapshot](../inputs/v1-first-parent.json) records the six A1 seed commits and the registered commits through the watermark in the [delta register](../v1-delta-register.md). Both register checks run with only the committed inputs under `docs/`.

Run `npm run advise:v1-deltas -- /path/to/GoGo-Agentic` at each group gate and before the final review. The advisory uses the supplied V1 clone's local `origin/master`. Update the first-parent snapshot, delta rows and both watermark fields together after reviewing incoming changes. Refresh issue snapshots and their register digests together when the Owner synchronizes issue text.

## Runner and evidence

Pull requests and pushes to `develop`, `master` and `feature/GOGO-*-v2-*` trigger the `v2` job. It checks out the exact event head and runs the root package in the pinned Linux `node:22.22.2` image through Colima on `gogo-pool` with labels `self-hosted`, `macOS`, `ARM64` and `gogo-shared`. Installation needs registry access in CI. Checkout uses `contents: read` and the job uses `actions: read` for receipt lookup.

A concurrency key serializes runs for the same candidate SHA. After a completed successful verification step for that exact SHA, subsequent jobs log the original run ID and reuse its receipt. Preserve the verification run and record reuse, cancellation and retry outcomes. Where branch protection is unavailable, verify and record the exact-head job manually.

The V2 timeout and Part A forecast are **PROVISIONAL / OWNER DECISION PENDING**. At G1 DEV records per-SHA durations, tested revision, runner and reasons for canceled, skipped or retried jobs. Track self-hosted occupancy and billed minutes separately. The approved mini cap is two simultaneous jobs total. Book the GOGO-LABS-VN-CO-LTD/GoGo-Agentic#164 readiness regression repetitions on the mini outside CI hours and record the 20 outcomes. Capture the V1 Linux regression in the V1 repository at baseline, after relevant V1/config/compatibility changes, and before final parity. G1 and release acceptance require their own recorded evidence.

## Dispositions

| Decision record | PM | Architect | Security | Owner |
| --- | --- | --- | --- | --- |
| ADR 0002, TypeScript workspace and CI | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 | Accepted — Owner, 2026-11-19 |

The Owner signed all four roles on 2026-11-19 after reviewing the record (decisions-log entry "ADR 0001–0003 ký").
