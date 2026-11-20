ALTER TABLE v2.reasoning_segments DROP CONSTRAINT reasoning_segments_status_check;
ALTER TABLE v2.reasoning_segments ADD CHECK (status IN ('running','complete','reconciled','queued','exhausted'));
