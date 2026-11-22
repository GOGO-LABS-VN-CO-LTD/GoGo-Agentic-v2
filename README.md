# GoGo-Agentic V2

Production rewrite of GoGo-Agentic as a TypeScript multi-agent software-engineering platform (Epic #1).

- V1 keeps running from [GoGo-Agentic](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic) `master` until an Owner-approved cutover.
- Plan: PlanVersion v2 (sha256 `33ac171df3bb3e3c61dfef6f009c01cac94606e04195985ff0c6bd01458190fe`), Owner-approved CORE ONLY, with addenda on Epic #1.
- Branches: `develop` integrates group PRs; `master` changes only by an Owner-approved release merge.
- Status: **NOT PRODUCTION READY**.

The [foundation records](docs/README.md) cover the TypeScript workspace, offline V1 parity inputs and verification commands.

CI verifies the same candidate SHA in `v2` and four parallel integration jobs. Blacksmith runs `v2`. Blacksmith runs `integration-postgres`, `integration-launcher`, `integration-temporal-lifecycle` and `integration-temporal-workflow`.
On pull requests, CI uses the changed paths to select checks for the candidate SHA. ADRs, `dev/` and root Markdown other than `README.md` can skip both checks. Other docs and unit-test-only changes run `v2`. Runtime, CI and unclassified changes also run the PostgreSQL, Temporal and launcher integration shards. The `integration` check reports success for a scope-approved skip. Pushes to `develop` or `master` and manual dispatches select the full suite. See [ADR 0002](docs/adr/0002-workspace-and-ci.md).
