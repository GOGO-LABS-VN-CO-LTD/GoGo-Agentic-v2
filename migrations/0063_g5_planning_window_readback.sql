-- Provisioning retries compare the approved G3 terms under the same role as the insert.
CREATE POLICY reasoning_g3_window_provision_read ON v2.reasoning_windows
  FOR SELECT TO v2_provision USING (lane = 'g3');
GRANT SELECT (scope_id, window_id, starts_at, ends_at, max_calls, openrouter_cap_micros, lane)
  ON v2.reasoning_windows TO v2_provision;
