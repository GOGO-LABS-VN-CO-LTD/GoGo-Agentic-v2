REVOKE INSERT ON v2.owner_question_answers FROM v2_app;
DROP POLICY scoped_insert ON v2.owner_question_answers;
ALTER TABLE v2.owner_question_answers ADD COLUMN verified boolean NOT NULL DEFAULT false;
ALTER TABLE v2.owner_question_answers DROP CONSTRAINT owner_question_answers_pkey;
ALTER TABLE v2.owner_question_answers ADD PRIMARY KEY (scope_id,goal_id,review_id,verified);
ALTER POLICY scoped_read ON v2.owner_question_answers USING (verified AND v2.owned(scope_id,'command'));
CREATE POLICY answer_writer ON v2.owner_question_answers FOR INSERT TO v2_provision
  WITH CHECK (verified AND v2.owned(scope_id,'command'));
GRANT INSERT ON v2.owner_question_answers TO v2_provision;

ALTER TABLE v2.owner_reviews ADD COLUMN replaces_review uuid;
ALTER TABLE v2.owner_reviews ADD FOREIGN KEY (scope_id,goal_id,replaces_review) REFERENCES v2.owner_reviews;
DROP INDEX v2.owner_review_source;
CREATE UNIQUE INDEX owner_review_source ON v2.owner_reviews (scope_id,goal_id,source_sequence) WHERE replaces_review IS NULL;
CREATE UNIQUE INDEX owner_review_replacement ON v2.owner_reviews (scope_id,goal_id,replaces_review) WHERE replaces_review IS NOT NULL;
