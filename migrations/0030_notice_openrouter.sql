-- OpenRouter turns record durable notices under their own provider instead of the Codex bucket.
-- migrate() runs this in one transaction, so the lock from DROP CONSTRAINT is held until commit;
-- the table is small. Roll forward only: see docs/reasoning.md for the manual reverse steps.
ALTER TABLE v2.reasoning_notices DROP CONSTRAINT reasoning_notices_provider_check;
ALTER TABLE v2.reasoning_notices ADD CONSTRAINT reasoning_notices_provider_check
  CHECK (provider IN ('codex','claude','openrouter')) NOT VALID;
ALTER TABLE v2.reasoning_notices VALIDATE CONSTRAINT reasoning_notices_provider_check;
