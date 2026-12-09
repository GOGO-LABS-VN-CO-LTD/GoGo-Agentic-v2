-- Only invocation-bound usage allows name a ledger record. The writer inserts the receipt first.
ALTER TABLE v2.policy_decisions
  ADD COLUMN usage_record_id v2.id GENERATED ALWAYS AS (
    CASE WHEN outcome = 'allow' AND binding_kind = 'invocation' AND operation = 'usage.append' THEN correlation_id END
  ) STORED,
  ADD CONSTRAINT builder_usage_record_link FOREIGN KEY (scope_id, invocation_id, usage_record_id)
    REFERENCES v2.usage_ledger (scope_id, invocation_id, record_id) DEFERRABLE INITIALLY DEFERRED;
