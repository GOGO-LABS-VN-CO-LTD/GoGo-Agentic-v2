# GoGo-Agentic V2

Production rewrite of GoGo-Agentic as a TypeScript multi-agent software-engineering platform (Epic #1).

- V1 keeps running from [GoGo-Agentic](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic) `master` until an Owner-approved cutover.
- Plan: PlanVersion v2 (sha256 `33ac171df3bb3e3c61dfef6f009c01cac94606e04195985ff0c6bd01458190fe`), Owner-approved CORE ONLY, with addenda on Epic #1.
- Branches: `develop` integrates group PRs; `master` changes only by an Owner-approved release merge.
- Status: **NOT PRODUCTION READY**.

The [foundation records](docs/README.md) cover the TypeScript workspace, offline V1 parity inputs and verification commands.

## CI

Blacksmith runs candidate CI, including `scope`, `v2`, the eight shards in `tools/ci-shards.ts` and the `integration` aggregate.
On pull requests, CI uses the changed paths to select checks for the candidate SHA. ADRs, `dev/` and root Markdown other than `README.md` can skip both checks. Other docs and unit-test-only changes run `v2`. Runtime, CI and unclassified changes also run all integration shards. The `integration` check reports success for a scope-approved skip. Pushes to `develop` or `master` and manual dispatches select the full suite. See [ADR 0002](docs/adr/0002-workspace-and-ci.md).

See the [Owner runbook for CI Guest-like](docs/ci-guest-like-runbook.md) for image approval, dispatch and Blacksmith acceptance.
See the [CI policy](docs/ci-policy.md) for pull request hygiene, the on-demand integration lane and the flaky-test rules.

## Goal CLI on the managed host

In the staged release directory, run the following command as the host release owner.

```sh
npm run release:goal -- /path/to/host-binding.mts
```

This atomically installs the host module as `src/entry/goal-deployment.mts` and builds
the staged release. Both `npm run goal` and the compiled entry
`node dist/production/src/entry/goal.js` then use the installed binding.

The host module exports a default factory returning `GoalCliDeployment`. Call
`openGoalDeployment` from `./goal-services.ts` with the app PostgreSQL URI, Temporal address
and namespace, pinned Ed25519 session public key, deployment policy, denial journal,
grant resolver, artifact intake and the command authority for Owner approvals.
Never embed a password-bearing PostgreSQL URI in the binding source. Read the URI at
runtime from a host-owned secret file outside the release tree with mode `0600`.
The build sets the compiled deployment module to mode `0600`.
Subscribe to the Node diagnostics channel `gogo.goal.failure` in a trusted host
preload and write its records to the host's private diagnostic sink.
The CLI owns its PostgreSQL pool and Temporal connection. The binding's optional
`close` releases resources opened by its factory. Module imports resolve from the
installed location. The host controls the release directory and Node startup environment.

The host session issuer signs the canonical JSON (version 1) of
`{ channel: "cli", environmentId, externalId, sessionId, expiresAt }` for an
authenticated, registered CLI session. Pass its short-lived
`{ claims, signature }` proof on stdin as JSON, with the signature encoded as
base64url. The private key stays with the issuer. The CLI verifies the proof
before `PrincipalBroker` resolves the session against membership in the requested Product.

```sh
npm run goal -- --scope "$PRODUCT_JSON" status "$GOAL_ID" < "$SESSION_PROOF"
```

## G4 Telegram cursor recovery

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

## G5 sandbox execution on the executor host

Run the execution entry as `gogo-exec`. A trusted Node preload registers an
`ExecutionHostDeployment` through `configureExecutionDeployment` in
`src/entry/execution-config.ts`. The preload supplies the database, principal
verifier, approved request, workspace binding and pinned runtime. The request
JSON supplies only the invocation to match against that binding.

```sh
export G5_GITHUB_APP_ID=5992876
export G5_GITHUB_INSTALLATION_ID=187497840
export G5_GITHUB_REPOSITORY_ID=1476144936
unset G5_GITHUB_PRIVATE_KEY_PATH
export G5_GITHUB_TOKEN_PATH=/Users/gogo-exec/.config/gogo/g5-installation.json
export G5_GITHUB_RECEIPT_PUBLIC_KEY=/Users/gogo-exec/.config/gogo/g5-receipt.pub
export G5_DOCKER_SOCKET=unix:///Users/gogo-exec/.colima/g5/docker.sock
node --import tsx --import /path/to/trusted-g5-deployment.mjs src/entry/execution.ts /path/to/request.json
```

Mint on the Owner machine with `tools/g5-owner-mint-token.ts`. The host
uses a private token bundle and an independently provisioned Ed25519 public
key. The entry checks custody, the signed installation binding, remaining TTL,
and the repository scope before launch. See the [G5 host runbook](docs/g5-host-runbook.md).
