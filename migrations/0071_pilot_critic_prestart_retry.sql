-- Allow the authenticated readback transaction to retire a critic whose provider never started.
CREATE OR REPLACE FUNCTION v2.guard_pilot_dispatch_state() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,v2 AS $$
BEGIN
  IF current_user <> 'v2_app' THEN RETURN NEW; END IF;
  IF TG_OP='UPDATE' AND TG_TABLE_NAME='pilot_critic_turns' THEN
    IF OLD.dispatch_state IS DISTINCT FROM 'absent' AND NEW.dispatch_state='absent'
        AND OLD.lease_closed AND OLD.observation IS NOT NULL AND OLD.session_id IS NULL
        AND NEW.attempt=COALESCE(OLD.attempt,1) AND NEW.granted_at=COALESCE(OLD.granted_at,OLD.started_at)
        AND EXISTS (SELECT 1 FROM v2.usage_ledger u
          WHERE (u.scope_id,u.invocation_id,u.kind)=(OLD.scope_id,OLD.invocation_id,'settlement')
            AND u.body->>'outcome'='failed' AND u.body->>'providerRequestId' IS NULL
            AND u.body->'raw' @> '[{"source":"unavailable","reason":"not_reported"}]'::jsonb) THEN
      RETURN NEW;
    END IF;
  END IF;
  IF (TG_OP='INSERT' AND NEW.dispatch_state IS DISTINCT FROM 'pending' AND NEW.dispatch_state IS NOT NULL)
      OR (TG_OP='UPDATE' AND (
        (OLD.attempt,OLD.granted_at) IS DISTINCT FROM (NEW.attempt,NEW.granted_at)
        OR (OLD.dispatch_state IS DISTINCT FROM NEW.dispatch_state AND (
          OLD.dispatch_state IS DISTINCT FROM 'pending'
            OR NEW.dispatch_state IS NULL OR NEW.dispatch_state NOT IN ('dispatched','absent')
            OR (NEW.dispatch_state='dispatched' AND (OLD.lease_expires_at <= clock_timestamp()
                OR OLD.observation IS NOT NULL))
            OR (NEW.dispatch_state='absent' AND (OLD.lease_expires_at > clock_timestamp()
                OR OLD.observation IS NOT NULL))))))
      OR (NEW.dispatch_state = 'absent' AND NEW.observation IS NOT NULL
        AND (TG_OP='INSERT' OR OLD.dispatch_state IS DISTINCT FROM 'absent')) THEN
    RAISE EXCEPTION 'pilot_dispatch_state_conflict' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
GRANT UPDATE (attempt,granted_at) ON v2.pilot_critic_turns TO v2_app;
