-- Claim writers may enter together. Window close takes the exclusive Goal lock.
CREATE OR REPLACE FUNCTION v2.lock_g3_goal_work() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,v2,pg_temp AS $$
BEGIN
  PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.scope_id || '/' || NEW.goal_id, 38002));
  RETURN NEW;
END $$;
