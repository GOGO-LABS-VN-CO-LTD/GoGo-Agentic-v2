-- 0095 routed terminal events even for goals without an active Telegram binding.
ALTER TABLE v2.outbox NO FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.goals NO FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_bindings NO FORCE ROW LEVEL SECURITY;

UPDATE v2.outbox AS o
SET delivery_channel='events', claimant_id=NULL, claim_token=NULL, claim_expires_at=NULL
FROM v2.goals AS g
WHERE (o.scope_id,o.goal_id)=(g.scope_id,g.goal_id)
  AND o.delivery_channel='telegram-terminal' AND o.delivered_at IS NULL AND o.telegram_send_started_at IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM v2.telegram_bindings b
    WHERE (b.scope_id,b.goal_id)=(g.scope_id,g.goal_id)
      AND b.environment_id=g.body->>'environmentId' AND b.active
  );

ALTER TABLE v2.telegram_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.goals FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.outbox FORCE ROW LEVEL SECURITY;
