-- OpenRouter turns record durable notices under their own provider instead of the Codex bucket.
-- Widen the check without a long lock: add the new constraint unvalidated, then validate it.
ALTER TABLE v2.reasoning_notices DROP CONSTRAINT reasoning_notices_provider_check;
ALTER TABLE v2.reasoning_notices ADD CONSTRAINT reasoning_notices_provider_check
  CHECK (provider IN ('codex','claude','openrouter')) NOT VALID;
ALTER TABLE v2.reasoning_notices VALIDATE CONSTRAINT reasoning_notices_provider_check;
