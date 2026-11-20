# Cognee R03 test environment

This Compose project is for synthetic fixtures on the Mac mini. Cognee runs at
the pinned v1.6.10 image digest on an internal Docker network. Authentication
and dataset access control are enabled. The service publishes no ports and
uses a disposable data volume and an external read-only model cache.

`brain-real` can validate the Compose configuration on a hosted runner. Select
the candidate ref and provide its full commit SHA. The scheduled run is at
04:15 ICT. A real run requires the recorded Gate 0 approval
(`BRAIN_REAL_GATE0=approved`) and the real test driver on that same commit.
The adapter change supplies `deploy/cognee/run-real.sh`, the resource and
stop checks, and the real test suite. Keep real runs gated until the owner
has approved the measurements. Gate 0 itself runs in the separate owner
window when the owner pauses the CI runner.

The optional MacBook relay needs its separately reviewed digest and session
window. This Compose file supplies the internal Mac mini service used by the
real workflow and Gate 0.

Use the workflow's `cleanup` operation to remove leftovers from the
`gogo-brain` Compose project. The external model cache survives project
cleanup. The standard real job always attempts cleanup before uploading
redacted evidence from the driver.
