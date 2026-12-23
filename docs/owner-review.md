# Owner plan review

V2-011 uses the G1 approval contract and the ordered Goal inbox for both CLI and Telegram replay. A review presents the immutable PlanVersion, its full digest and revision, its critique manifest, and its scope epoch. The nine card fields use stored facts. The branch field shows the pinned base revisions, the reviewer field shows the recorded independent critiques, and the note carries the successor diff, risks, rollback, estimate, and unresolved assumptions or questions. The short code is for display.

## Entry points

- The CLI host authenticates the Owner session before calling `gogoGoal`. Use `gogo-goal review GOAL` to issue a review and `gogo-goal status GOAL` to read the current digest. Use `gogo-goal approve GOAL REVIEW FULL_DIGEST` or the corresponding `reject`, `request-changes`, `question`, or `answer` command. Request changes and questions take one quoted text argument. `answer` takes the original option ID and `answer-text` takes one quoted reply. For a reasoning wait before the first plan, use `-` in the digest position.
- Use `gogo-goal review-node GOAL TASK` and `gogo-goal approve-node GOAL REVIEW CONFIRMATION_DIGEST` for a separate high-risk task decision. The confirmation digest binds the task and plan together. G1 still checks the task authorization at effect dispatch.
- The Telegram gateway verifies update provenance and resolves the Owner principal and Goal from the configured bot, chat, topic, and sender. The adapter uses the same ordered commands through `/goal-review`, `/goal-status`, `/goal-review-node`, decision commands, and callback data. It accepts a one-use callback token for each action or original option. Render card text and option labels as plain text. For a text response, retain its callback token when collecting the reply.
- When the trusted execution policy reports eligible capacity, the workflow automatically attempts admission. When it reports queued capacity, the durable approval records the distinct Run requirement. Once the scheduler offers a slot, issue a review to present the Run confirmation and use `gogo-goal run GOAL REVIEW FULL_DIGEST` or its Telegram equivalent. The trusted scheduler owns the headless cap, queue facts, and GoGo Topic requirements for high-risk, Infra, and review Goals. `reviewExecution` fails closed for card-based admission when the composition root has no policy.

`verifyReviewTopic` checks the current route and ACL on each interaction and relay. Telegram tickets bind the verified actor and principal, session, membership epoch, and bot, chat, topic, and numeric sender as well as the Goal, action, digest, revision, scope epoch, and expiry. The gateway can reconstruct the same verified session after restart. Product B uses CLI/API. Telegram credentials and polling belong to the later gateway integration.

Apply `0021_owner_review_repair.sql` through the migration runner. Plan and wait cards are issued from their durable source event. A queued approval records the same separate **Run** confirmation through direct commands and cards. **Ask a question** records the question on the exact plan and accepts a separately verified answer. **Request changes** records an Owner constraint, and **Reject** records the rejection.

When the replan limit is reached, use `gogo-goal repair GOAL TRIGGER_DIGEST PLAN_DIGEST` to authorize one more material repair or `gogo-goal end GOAL TRIGGER_DIGEST PLAN_DIGEST` to start cancellation with reconciliation. Both digests are available in the escalation notice and Goal status.

## Waits and replan

The first unresolved question on a published plan creates an ordered V2-005 wait. The Owner can answer the exact question or reject/request changes to the candidate. An answer records its original question and starts a replan request so a successor can incorporate it. The successor needs current independent critique and another explicit approval. If the wait expires, the Owner can still request a replan of the incomplete candidate.

For a reasoning question, use `ReasoningStore.reviewQuestion` to resolve the original, authorized encrypted checkpoint and retain its exact wording and option IDs. The composition root uses `captureReviewInput` to store free text and reasoning answers as protected artifacts, and `bindAnswer` to verify the evidence before resuming the existing wait. Persist the input idempotently by response ID in that storage. The command journal and workflow history carry references, digests, and bounded control data. Rejections and plan answers keep their linked request in `owner_replan_requests`. Request changes records the captured Owner constraint through the replan trigger ledger. Material replacement advances the Goal scope epoch, fences affected tasks, and retains immutable approvals and their evidence.

## Replay and recovery

Migration `0019_owner_review.sql` adds scoped append-only review, response, and replan-request tables and an outbox channel. The relay claims the oldest pending record, sends with the committed event ID, and acknowledges with the fencing token. A send timeout leaves the decision intact. Retry using the same event ID and receiver dedupe or readback. Correlate the review's event, the response's receipt, the audit actor/principal, and the Goal sequence when diagnosing delivery or admission. A stale card can be replaced by issuing a fresh review of the current Goal. Migration replay is forward-only. Before software rollback, quiesce the relay and reconcile pending sends and Goal admission. Keep the decision history for readback.

`npm run check` covers the offline replay adapter and workflow projections. The `integration-postgres-a` slot (`npm run test:it:a`) covers duplicate and forged callback denial, lost send recovery, exact approval, rejection and successor, durable questions, revocation, and queued Run confirmation. E-07 requires at least 42 passing database cases in that suite. `npm run test:it` also runs slot B's suite as part of the [aggregate PostgreSQL run](persistence.md#running-the-checks). Live GoGo Telegram card evidence remains an M gate in a later Owner-authorized window with exclusive token ownership.

## Known limits

Telegram outbound PR #559 delivers the `plan_ready` card and ordered outbox for #355. The Owner's pinned CLI ticket produces a text-only card. Live decision buttons belong to PR 2. The completion producer belongs to #516. The `status` and `pr_verified` producers require follow-up issues. Four-notification ordering remains open under #355.

An obsolete ticket or revoked read grant ends the queued attempt as `obsolete` and allows the next sequence to proceed. An unconfirmed send becomes `delivery_unknown` and blocks later rows pending reconciliation.
