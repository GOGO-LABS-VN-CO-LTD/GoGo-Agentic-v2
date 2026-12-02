# GoGo-Agentic V2

Production rewrite of GoGo-Agentic as a TypeScript multi-agent software-engineering platform (Epic #1).

- V1 keeps running from [GoGo-Agentic](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic) `master` until an Owner-approved cutover.
- Plan: PlanVersion v2 (sha256 `33ac171df3bb3e3c61dfef6f009c01cac94606e04195985ff0c6bd01458190fe`), Owner-approved CORE ONLY, with addenda on Epic #1.
- Branches: `develop` integrates group PRs; `master` changes only by an Owner-approved release merge.
- Status: **NOT PRODUCTION READY**.

The [foundation records](docs/README.md) cover the TypeScript workspace, offline V1 parity inputs and verification commands.

Blacksmith runs candidate CI, including `scope`, `v2`, the eight shards in `tools/ci-shards.ts` and the `integration` aggregate.
On pull requests, CI uses the changed paths to select checks for the candidate SHA. ADRs, `dev/` and root Markdown other than `README.md` can skip both checks. Other docs and unit-test-only changes run `v2`. Runtime, CI and unclassified changes also run all integration shards. The `integration` check reports success for a scope-approved skip. Pushes to `develop` or `master` and manual dispatches select the full suite. See [ADR 0002](docs/adr/0002-workspace-and-ci.md).

### G4 Telegram cursor recovery

A trusted host preload configures the Telegram binding for the Owner. Use
`once` for polling and `reset <expected-offset> <target-offset> "<reason>"`
to recover a lane in `conflict` after checking the cause and target offset.
For an abandoned `open` request (process death or an ambiguous transport reply),
use the current offset for both arguments. PostgreSQL takes the bot's advisory
lock before reset. Retrying at that offset preserves the committed prefix and
does not acknowledge unseen updates. Normal completion requires the original
request nonce, epoch and offset.

```sh
NODE_OPTIONS="--import=tsx --import=/path/to/trusted-telegram-deployment.mjs" \
  npm run telegram -- reset 102 89 "Verified Telegram update ID rollover"
```

The reset records the Owner identity, timestamp, offsets and reason, and bumps
the poll epoch. A lower target in `conflict` starts a new update ID generation.

For each new update, malformed input, binding misses, unsupported commands or
buttons, and missing, consumed, expired or superseded review tickets (including
session, topic, epoch, revision or plan digest mismatches) produce a `rejected` receipt with null Goal, command and event IDs. The receipt
and cursor advance commit together. Grant, policy and host topic or product
denials block the lane, as do database, network and authority lookup failures.
Redelivery of a committed command rechecks authorization and correlation. A
correlation mismatch marks the cursor as conflicted.

### G5 sandbox execution on the executor host

Run the execution entry as `gogo-exec`. A trusted Node preload registers an
`ExecutionHostDeployment` through `configureExecutionDeployment` in
`src/entry/execution-config.ts`. The preload supplies the database, principal
verifier, approved request, workspace binding and pinned runtime. The request
JSON supplies only the invocation to match against that binding.

```sh
export G5_GITHUB_APP_ID=5992876
export G5_GITHUB_INSTALLATION_ID=187497840
export G5_GITHUB_REPOSITORY_ID=1476144936
export G5_GITHUB_PRIVATE_KEY_PATH=/Users/gogo-exec/.config/gogo/sandbox-app.pem
export G5_DOCKER_SOCKET=unix:///Users/gogo-exec/.colima/g5/docker.sock
node --import tsx --import /path/to/trusted-g5-deployment.mjs src/entry/execution.ts /path/to/request.json
```

Keep the PEM at mode `0600` on the host outside the Colima mount. The entry
keeps its default deny policy until the preload, host settings and key are
available.
