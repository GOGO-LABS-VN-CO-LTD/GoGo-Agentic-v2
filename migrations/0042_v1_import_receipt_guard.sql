CREATE FUNCTION v2.guard_v1_import_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF jsonb_typeof(NEW.receipt) <> 'object'
      OR (NEW.receipt->>'disposition' IN ('eligible', 'history_only')) IS NOT TRUE
      OR NEW.receipt - 'disposition' IS DISTINCT FROM OLD.receipt - 'disposition' THEN
    RAISE EXCEPTION 'v1_import_receipt_immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER guard_v1_import_receipt BEFORE UPDATE OF receipt ON v2.v1_import_history
  FOR EACH ROW EXECUTE FUNCTION v2.guard_v1_import_receipt();
