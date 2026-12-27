-- TGP-P1b I6 (#574, tgp1b-i6a-decisions.md ruling 4, option C): the claimed critique attester's narrow writer role.
-- The attested write (v2.attest_plan_critique) was reachable only through v2_runtime_admin, which also holds the policy
-- mutation fence, Owner-answer inserts and other control definers. The Telegram attester is a trusted process outside
-- the worker's OS identity: its dedicated NOINHERIT login assumes v2_app to authorize and lock, switches to this role for
-- the one definer call, and returns to v2_app, all in one transaction. The verdict's reviewer, served model and process
-- proof are checked in that process before the call; the worker login is never a member of this role or of
-- v2_runtime_admin. v2_critique_writer holds schema USAGE and EXECUTE on this one function and nothing else. The pilot
-- keeps its v2_runtime_admin path unchanged.

GRANT USAGE ON SCHEMA v2 TO v2_critique_writer;
GRANT EXECUTE ON FUNCTION v2.attest_plan_critique(text,text,text,text,text,jsonb,jsonb,text,jsonb) TO v2_critique_writer;
