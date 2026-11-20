# GoGo-Agentic V2

Production rewrite of GoGo-Agentic as a TypeScript multi-agent software-engineering platform (Epic #1).

- V1 keeps running from [GoGo-Agentic](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic) `master` until an Owner-approved cutover.
- Plan: PlanVersion v2 (sha256 `33ac171df3bb3e3c61dfef6f009c01cac94606e04195985ff0c6bd01458190fe`), Owner-approved CORE ONLY, with addenda on Epic #1.
- Branches: `develop` integrates group PRs; `master` changes only by an Owner-approved release merge.
- Status: **NOT PRODUCTION READY**.

The [foundation records](docs/README.md) cover the TypeScript workspace, offline V1 parity inputs and verification commands.

CI verifies the same candidate SHA in `v2` (Sengi) and the parallel jobs `integration-postgres`, `integration-launcher` (Blacksmith) and `integration-temporal` (Sengi).
