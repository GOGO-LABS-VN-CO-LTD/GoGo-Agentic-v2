#!/usr/bin/env bash
# ACTIONS_RUNNER_HOOK_JOB_STARTED hook for the dedicated brain-real runner
# (R03-SEC-01b, Refs #82). A workflow on any other ref writes its own steps, so
# a YAML guard cannot stop it; this hook runs on the host before the first step.
# It admits only the protected develop brain-real workflow on schedule or
# workflow_dispatch and exits 1 for anything else, with one line on stderr.
# Exact literal comparison only: no globs, regex or prefix matching.
# No network, no secrets. The Owner installs a copy outside the runner
# workspace (deploy/cognee/README.md, "Runner job guard"); agents never do.
set -u

repo='GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2'
workflow="$repo/.github/workflows/brain-real.yml@refs/heads/develop"

deny() {
  printf 'runner-guard: %s\n' "$1" >&2
  exit 1
}

for name in GITHUB_REPOSITORY GITHUB_WORKFLOW_REF GITHUB_REF GITHUB_EVENT_NAME; do
  [ -n "${!name-}" ] || deny "$name is missing or empty"
done

[ "$GITHUB_REPOSITORY" = "$repo" ] || deny "repository is not $repo"
[ "$GITHUB_WORKFLOW_REF" = "$workflow" ] || deny "workflow ref is not $workflow"
[ "$GITHUB_REF" = 'refs/heads/develop' ] || deny 'ref is not refs/heads/develop'
if [ "$GITHUB_EVENT_NAME" != 'schedule' ] && [ "$GITHUB_EVENT_NAME" != 'workflow_dispatch' ]; then
  deny 'event is not schedule or workflow_dispatch'
fi
exit 0
