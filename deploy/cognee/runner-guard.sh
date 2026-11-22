#!/usr/bin/env bash
# ACTIONS_RUNNER_HOOK_JOB_STARTED hook for the dedicated brain-real runner
# (R03-SEC-01b, Refs #82). A workflow on any other ref writes its own steps, so
# a YAML guard cannot stop it; this hook runs on the host before the first step.
# It admits only the protected develop brain-real workflow on schedule or
# workflow_dispatch. Exact literal comparison only: no globs, regex or prefix
# matching. No network, no secrets. The Owner installs a copy outside the
# runner workspace (deploy/cognee/README.md, "Runner job guard"); agents never do.
#
# Deny: the runner runs this hook as an ordinary pre-job step, so exit 1 alone
# still lets `if: always()` / `if: failure()` steps run (actions/runner 2.338.0,
# JobExtension.cs:303-312, StepsRunner.cs:200-262). The guard therefore SIGKILLs
# the job's Runner.Worker before exiting 1. SIGTERM would not do: the worker
# turns it into a cancellation (Worker.cs:39,221-225), and always() steps run on
# cancel. A killed worker exits 137, which the listener reports as a failed job
# and then keeps serving (JobDispatcher.cs:544-610, TaskResultUtil.cs:10-31).
# Only the hook's parent is a candidate, or its grandparent when macOS
# interposes `node .../macos-run-invoker.js` (ScriptHandler.cs:303-311), and
# only when that process is named exactly Runner.Worker. Nothing else is killed.
set -u
PATH=/usr/bin:/bin
export PATH

repo='GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2'
workflow="$repo/.github/workflows/brain-real.yml@refs/heads/develop"

name_of() {
  local comm
  comm=$(ps -o comm= -p "$1" 2>/dev/null) || comm=''
  printf '%s' "${comm##*/}"
}

parent_of() {
  local ppid
  ppid=$(ps -o ppid= -p "$1" 2>/dev/null | tr -d ' ') || ppid=''
  printf '%s' "$ppid"
}

# Prints the Runner.Worker pid that owns this hook, or nothing.
find_worker() {
  local pid name args
  pid=$PPID
  name=$(name_of "$pid")
  if [ "$name" = 'node' ]; then
    args=$(ps -o args= -p "$pid" 2>/dev/null) || args=''
    case $args in
      */macos-run-invoker.js\ *)
        pid=$(parent_of "$pid")
        name=$(name_of "$pid")
        ;;
    esac
  fi
  case $pid in
    '' | *[!0-9]*) return 0 ;;
  esac
  if [ "$pid" -gt 1 ] && [ "$name" = 'Runner.Worker' ]; then
    printf '%s' "$pid"
  fi
  return 0
}

deny() {
  local worker
  worker=$(find_worker)
  if [ -z "$worker" ]; then
    printf 'runner-guard: %s; no Runner.Worker parent, job not terminated\n' "$1" >&2
  elif kill -KILL "$worker" 2>/dev/null; then
    printf 'runner-guard: %s; killed Runner.Worker pid %s\n' "$1" "$worker" >&2
  else
    printf 'runner-guard: %s; could not kill Runner.Worker pid %s\n' "$1" "$worker" >&2
  fi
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
