-- Only the definer can read Product rows from Company context. The app retains scoped RLS.
CREATE POLICY company_finance_reservations ON v2.usage_reservations FOR SELECT TO v2_policy
  USING (v2.setting('root_kind') = 'organization'
    AND v2.setting('workspace') IS NULL AND v2.setting('product') IS NULL
    AND split_part(scope_id, '|', 1) = 'organization'
    AND split_part(scope_id, '|', 2) = v2.setting('root_id') AND split_part(scope_id, '|', 4) <> '');
CREATE POLICY company_finance_settlements ON v2.usage_ledger FOR SELECT TO v2_policy
  USING (v2.setting('root_kind') = 'organization'
    AND v2.setting('workspace') IS NULL AND v2.setting('product') IS NULL
    AND split_part(scope_id, '|', 1) = 'organization'
    AND split_part(scope_id, '|', 2) = v2.setting('root_id') AND split_part(scope_id, '|', 4) <> ''
    AND kind = 'settlement');
GRANT SELECT (scope_id, invocation_id, account_id, kind, body) ON v2.usage_ledger TO v2_policy;

-- Authorization and meter reads share one statement snapshot. Only the inputs to
-- usage/cost totals leave this function, without invocation or task metadata.
CREATE FUNCTION v2.company_finance_totals() RETURNS TABLE (allowed boolean, measurements jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  WITH access AS (
    SELECT v2.setting('root_kind') = 'organization'
      AND v2.setting('workspace') IS NULL AND v2.setting('product') IS NULL
      AND v2.setting('purpose') = 'metering' AND v2.setting('action') IN ('read', 'export')
      AND v2.binding('finance') AND v2.binding(v2.setting('action'))
      AND EXISTS (
        SELECT 1 FROM v2.identity_bindings b
        WHERE b.scope_id = v2.selected_scope()
          AND b.actor_id = v2.setting('actor') AND b.principal_id = v2.setting('principal')
          AND b.channel = v2.setting('channel') AND b.active AND b.epoch::text = v2.setting('epoch')
          AND b.external_digest = v2.setting('external_digest')
          AND (v2.setting('role') = 'admin') = (b.named_by IS NOT NULL)
      ) AS allowed
  ), products AS (
    SELECT p.scope_id
    FROM access
    JOIN v2.scopes p ON access.allowed AND p.root_kind = 'organization'
      AND p.root_id = v2.setting('root_id') AND p.product <> ''
    JOIN v2.memberships m ON m.scope_id = p.scope_id AND m.active
      AND m.actor_id = v2.setting('actor') AND m.principal_id = v2.setting('principal')
      AND v2.setting('purpose') = ANY(m.purposes)
      AND m.privileges @> ARRAY['finance', v2.setting('action')]
    WHERE EXISTS (
      SELECT 1 FROM v2.identity_bindings b
      WHERE (b.scope_id, b.principal_id, b.actor_id) = (m.scope_id, m.principal_id, m.actor_id)
        AND b.channel = v2.setting('channel') AND b.active AND b.epoch = m.epoch
        AND b.external_digest = v2.setting('external_digest')
        AND (m.role = 'admin') = (b.named_by IS NOT NULL)
    )
  )
  SELECT access.allowed, COALESCE((
    SELECT jsonb_agg(jsonb_build_object('units', s.body->'units', 'cost', s.body->'cost')
      ORDER BY r.scope_id, r.invocation_id)
    FROM products p
    JOIN v2.usage_reservations r ON r.scope_id = p.scope_id
    LEFT JOIN v2.usage_ledger s ON (s.scope_id, s.invocation_id, s.account_id) = (r.scope_id, r.invocation_id, r.account_id)
      AND s.kind = 'settlement'
  ), '[]'::jsonb)
  FROM access
$$;

GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.company_finance_totals() OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.company_finance_totals() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.company_finance_totals() TO v2_app;
