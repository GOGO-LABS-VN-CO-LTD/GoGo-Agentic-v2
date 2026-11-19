-- Retain old records for privileged recovery. Their provenance cannot safely
-- be reconstructed inside a migration, so application readers fail closed.
CREATE TABLE v2.reasoning_legacy_content (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  stage text NOT NULL,
  body jsonb NOT NULL,
  PRIMARY KEY (scope_id,goal_id,sequence,stage)
);
ALTER TABLE v2.reasoning_turns NO FORCE ROW LEVEL SECURITY;
INSERT INTO v2.reasoning_legacy_content SELECT * FROM v2.reasoning_turns WHERE stage IN ('observed','checkpoint');
UPDATE v2.reasoning_turns SET body='{}' WHERE stage IN ('observed','checkpoint');
ALTER TABLE v2.reasoning_turns FORCE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_legacy_content ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_legacy_content FORCE ROW LEVEL SECURITY;

ALTER TABLE v2.reasoning_turns ADD COLUMN invocation_id v2.id NOT NULL DEFAULT 'legacy';
ALTER TABLE v2.reasoning_turns DROP CONSTRAINT reasoning_turns_pkey;
ALTER TABLE v2.reasoning_turns ADD PRIMARY KEY (scope_id,goal_id,sequence,stage,invocation_id);
ALTER TABLE v2.reasoning_turns DROP CONSTRAINT reasoning_turns_stage_check;
ALTER TABLE v2.reasoning_turns ADD CHECK (stage IN ('prepared','observed','checkpoint','retryable'));
CREATE UNIQUE INDEX reasoning_one_checkpoint ON v2.reasoning_turns (scope_id,goal_id,sequence) WHERE stage='checkpoint';

ALTER TABLE v2.reasoning_segments DROP CONSTRAINT reasoning_segments_status_check;
ALTER TABLE v2.reasoning_segments ADD CHECK (status IN ('running','complete','reconciled','queued'));

-- A confirmed unavailable route can wait for a newly provisioned attempt.
-- The original trigger and immutable provider request remain available.
CREATE TABLE v2.reasoning_retries (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal BETWEEN 1 AND 19),
  body jsonb NOT NULL CHECK (jsonb_typeof(body)='object'),
  PRIMARY KEY (scope_id,goal_id,sequence,ordinal),
  FOREIGN KEY (scope_id,goal_id,sequence) REFERENCES v2.reasoning_requests
);
ALTER TABLE v2.reasoning_retries ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_retries FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_retry_read ON v2.reasoning_retries FOR SELECT TO v2_app
  USING (v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_retry_provision ON v2.reasoning_retries FOR INSERT TO v2_provision WITH CHECK (true);
GRANT SELECT ON v2.reasoning_retries TO v2_app;
GRANT INSERT ON v2.reasoning_retries TO v2_provision;

-- Provisioned pre-plan read-only envelopes share #43's immutable plan/task,
-- execution and lease records. They are never installed as the Goal's plan.
CREATE POLICY preplan_envelope_provision ON v2.plan_versions FOR INSERT TO v2_provision WITH CHECK (true);
CREATE POLICY preplan_task_provision ON v2.plan_tasks FOR INSERT TO v2_provision WITH CHECK (true);
GRANT INSERT ON v2.plan_versions,v2.plan_tasks TO v2_provision;

-- The dispatch/start resolver reads the exact committed trigger and reservation
-- from the transaction that already holds #43's Goal and denial locks.
CREATE POLICY reasoning_dispatch_steps ON v2.workflow_steps FOR SELECT TO v2_app USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_dispatch_outbox ON v2.outbox FOR SELECT TO v2_app USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_dispatch_segments ON v2.reasoning_segments FOR SELECT TO v2_app USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_dispatch_requests ON v2.reasoning_requests FOR SELECT TO v2_app USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_dispatch_turns ON v2.reasoning_turns FOR SELECT TO v2_app
  USING (stage='prepared' AND v2.owned(scope_id,'dispatch'));
CREATE POLICY reasoning_dispatch_windows ON v2.reasoning_windows FOR SELECT TO v2_app USING (v2.owned(scope_id,'dispatch'));

CREATE TABLE v2.reasoning_content (
  scope_id text NOT NULL,
  goal_id v2.id NOT NULL,
  sequence v2.counter NOT NULL,
  stage text NOT NULL CHECK (stage IN ('observed','checkpoint')),
  invocation_id v2.id NOT NULL,
  ciphertext bytea NOT NULL,
  PRIMARY KEY (scope_id,goal_id,sequence,stage,invocation_id),
  FOREIGN KEY (scope_id,goal_id,sequence,stage,invocation_id) REFERENCES v2.reasoning_turns
);
ALTER TABLE v2.reasoning_content ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.reasoning_content FORCE ROW LEVEL SECURITY;
CREATE POLICY reasoning_content_read ON v2.reasoning_content FOR SELECT TO v2_app
  USING (v2.setting('purpose') NOT IN ('command','dispatch','jobs','finance')
    AND v2.setting('action') IN ('read','export') AND v2.owned(scope_id,v2.setting('action')));
CREATE POLICY reasoning_content_write ON v2.reasoning_content FOR INSERT TO v2_app
  WITH CHECK (v2.owned(scope_id,'command'));
GRANT SELECT, INSERT ON v2.reasoning_content TO v2_app;

ALTER TABLE v2.outbox ADD COLUMN delivery_channel text NOT NULL DEFAULT 'events'
  CHECK (delivery_channel IN ('events','reasoning-notice'));
CREATE INDEX outbox_channel_pending ON v2.outbox (scope_id,goal_id,delivery_channel,sequence) WHERE delivered_at IS NULL;
ALTER TABLE v2.reasoning_notices ADD COLUMN event_id v2.id;
CREATE UNIQUE INDEX reasoning_notice_event ON v2.reasoning_notices (scope_id,event_id);
CREATE POLICY reasoning_notice_jobs ON v2.reasoning_notices FOR SELECT TO v2_app USING (v2.owned(scope_id,'jobs'));
CREATE POLICY reasoning_notice_link ON v2.reasoning_notices FOR UPDATE TO v2_app
  USING (v2.owned(scope_id,'command') AND event_id IS NULL)
  WITH CHECK (v2.owned(scope_id,'command') AND event_id IS NOT NULL);
GRANT UPDATE (event_id) ON v2.reasoning_notices TO v2_app;
