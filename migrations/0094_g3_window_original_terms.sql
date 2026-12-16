-- Budget digest readers may see the original deadline of a window visible to their broker.
CREATE POLICY g3_window_close_app_terms ON v2.g3_window_close_receipts FOR SELECT TO v2_app
  USING (EXISTS (SELECT 1 FROM v2.reasoning_windows w
    WHERE (w.scope_id,w.window_id)=(g3_window_close_receipts.scope_id,g3_window_close_receipts.window_id)));
GRANT SELECT (scope_id,window_id,original_ends_at) ON v2.g3_window_close_receipts TO v2_app;
