ALTER TABLE v2.caller_grant_reissue_receipts
  ALTER COLUMN transition_receipt_id DROP NOT NULL,
  ADD CONSTRAINT caller_grant_reissue_receipt_mode CHECK ((
    (transition_receipt_id IS NOT NULL AND NOT (body ? 'mode') AND (body #> '{claims,mode}') IS NULL)
    OR
    (transition_receipt_id IS NULL AND body->>'mode' = 'same-deployment'
      AND body #>> '{claims,mode}' = 'same-deployment' AND (body #> '{claims,transitionReceiptId}') IS NULL
      AND predecessor_create IS NOT NULL)
  ) IS TRUE);
