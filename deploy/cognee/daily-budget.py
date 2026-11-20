"""Reserve the remaining daily Mac mini time using Actions job receipts."""

import json
import os
import subprocess
from datetime import datetime, time, timedelta, timezone


def pages(endpoint):
    result = subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", endpoint], text=True
    )
    return json.loads(result)


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def remaining_minutes(repo, now):
    ict = timezone(timedelta(hours=7))
    start = datetime.combine(now.astimezone(ict).date(), time.min, ict)
    end = start + timedelta(days=1)
    used = timedelta()
    workflow = f"repos/{repo}/actions/workflows/brain-real.yml/runs?per_page=100"
    for page in pages(workflow):
        for run in page["workflow_runs"]:
            # Use updated_at so re-runs created on older dates remain visible.
            if timestamp(run["updated_at"]) < start:
                continue
            jobs = f"repos/{repo}/actions/runs/{run['id']}/jobs?filter=all&per_page=100"
            for job_page in pages(jobs):
                for job in job_page["jobs"]:
                    if job["name"] != "brain-real" or job["runner_id"] is None:
                        continue
                    if not job["started_at"] or not job["completed_at"]:
                        raise ValueError("An earlier Mac mini allocation is unresolved.")
                    overlap = min(end, timestamp(job["completed_at"])) - max(
                        start, timestamp(job["started_at"])
                    )
                    used += max(timedelta(), overlap)
    return max(0, (timedelta(minutes=30) - used) // timedelta(minutes=1))


def main():
    minutes = remaining_minutes(os.environ["GITHUB_REPOSITORY"], datetime.now(timezone.utc))
    if minutes < 3:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write("BLOCKED: Mac mini runner budget is exhausted for this ICT day.\n")
        raise SystemExit(1)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"job_minutes={minutes}\ndriver_minutes={minutes - 2}\n")


if __name__ == "__main__":
    main()
