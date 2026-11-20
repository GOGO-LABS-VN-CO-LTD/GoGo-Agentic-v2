# Cognee R03 test environment

This Compose project is for synthetic fixtures on the Mac mini. Cognee runs at
the pinned v1.6.10 image digest on an internal Docker network. Authentication
and dataset access control are enabled. The service publishes no ports and
uses a disposable data volume and an external read-only model cache.

`brain-real` can validate the Compose configuration on a hosted runner. For a
real run or cleanup, select the protected `develop` workflow and pass the
reviewed candidate's full SHA separately. The scheduled run is at 04:15 ICT.
Both operations require recorded Gate 0 approval (`BRAIN_REAL_GATE0=approved`)
and the real test driver at the candidate SHA. Hosted preflight subtracts
earlier allocations from the 30 Mac mini runner-minutes per ICT day.

The Mac mini job uses the dedicated `brain-real` runner group. In the group's
workflow access settings, select **Selected workflows** and allow only
`GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/.github/workflows/brain-real.yml@refs/heads/develop`.
Verify this allowlist separately from the membership of runner `gogo-brain-real`.

The adapter change supplies `deploy/cognee/run-real.sh`, the resource and
stop checks, and the real test suite. The driver executes only on a reviewed
candidate. It uses the control Compose path in `BRAIN_REAL_COMPOSE` and writes
redacted evidence to `BRAIN_REAL_EVIDENCE_DIR`. Gate 0 itself runs in the
separate owner window when the owner pauses the CI runner.

The optional MacBook relay needs its separately reviewed digest and session
window. This Compose file supplies the internal Mac mini service used by the
real workflow and Gate 0.

Use the workflow's `cleanup` operation to remove leftovers from the
`gogo-brain` Compose project. The external model cache survives project
cleanup. The real job attempts cleanup before uploading the current
attempt's TAP, stats, redacted Cognee log, auth posture, pin, and rebuild time.
All six nonempty files are required for a passing suite.
