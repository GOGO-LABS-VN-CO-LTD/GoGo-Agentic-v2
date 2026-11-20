ALTER TABLE v2.plan_versions ADD COLUMN canonical_bytes text;

ALTER TABLE v2.plan_versions ADD CONSTRAINT candidate_canonical_bytes CHECK (
  (body ? 'planning') = (canonical_bytes IS NOT NULL)
  AND (canonical_bytes IS NULL OR (
    canonical_bytes::jsonb = body
    AND encode(sha256(convert_to(canonical_bytes, 'UTF8')), 'hex') = digest
  ))
);
