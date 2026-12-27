-- #576 B1 (Astra case 7): a positive, exact proof that the bound caller's own Brain credential was revoked under the
-- binding a call was minted with. The runtime projection hides every non-active credential (brain_credential_runtime_read),
-- so an empty projection alone cannot tell a revoke from an outage; this predicate lets the policy transaction classify
-- it. It returns only a boolean and reveals no row: the subject, deployment and caller scope come from the bound
-- transaction settings, never from arguments, so a reader can classify only its own revoke.
--
-- Proof = all of:
--   * the bound session is a live reason/read binding on the selected (caller) scope with the gate open at its watermark;
--   * the registry incarnation is still the one the call was minted under;
--   * a committed, applied credential-revoke denial names exactly this subject, deployment, caller and Brain scopes,
--     Brain, generation, expected (minted) credential epoch and grant tuple;
--   * the held credential row with that tuple is closed (revocation_pending, or revoked with its reconciled ack);
--   * the revoked marker row written by that same denial command exists (brain_registry_marker_matches).
-- Anything else, including a duplicate denial, is no proof and the caller keeps treating the gap as an outage.
GRANT CREATE ON SCHEMA v2 TO v2_policy;

CREATE FUNCTION v2.brain_credential_revoke_proved(
  target_brain_scope text, target_brain text, minted_generation bigint, minted_epoch bigint,
  minted_grant_id text, minted_grant_revision bigint, minted_grant_epoch bigint, minted_incarnation bigint
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT COALESCE(
    v2.setting('purpose') = 'reason' AND v2.setting('action') = 'read' AND v2.binding('read')
    AND v2.brain_registry_current_incarnation() = minted_incarnation
    AND (SELECT count(*) = 1 AND bool_and(
        v2.brain_registry_marker_matches(d.denial, false)
        AND EXISTS (SELECT 1 FROM v2.brain_principal_credentials held WHERE
          (held.environment_id, held.caller_scope_id, held.brain_scope_id, held.brain_id, held.generation,
            held.principal_id, held.actor_id, held.credential_epoch, held.grant_id, held.grant_revision, held.grant_epoch)
          = (v2.setting('environment'), v2.selected_scope(), target_brain_scope, target_brain, minted_generation,
            v2.setting('principal'), v2.setting('actor'), minted_epoch, minted_grant_id, minted_grant_revision,
            minted_grant_epoch)
          AND v2.brain_registry_credential_closed(held)))
      FROM v2.brain_registry_denials d
      WHERE d.kind = 'revoke_brain_principal_credential' AND d.replay_outcome = 'applied'
        AND (d.denial->>'environmentId', d.denial->>'callerScopeId', d.denial->>'brainScopeId', d.denial->>'brainId',
          (d.denial->>'generation')::bigint, d.denial->>'principalId', d.denial->>'actorId',
          (d.denial->>'expectedEpoch')::bigint, d.denial#>>'{grant,grantId}', (d.denial#>>'{grant,revision}')::bigint,
          (d.denial#>>'{grant,revokeEpoch}')::bigint)
        = (v2.setting('environment'), v2.selected_scope(), target_brain_scope, target_brain, minted_generation,
          v2.setting('principal'), v2.setting('actor'), minted_epoch, minted_grant_id, minted_grant_revision,
          minted_grant_epoch)),
    false)
$$;
ALTER FUNCTION v2.brain_credential_revoke_proved(text,text,bigint,bigint,text,bigint,bigint,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.brain_credential_revoke_proved(text,text,bigint,bigint,text,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.brain_credential_revoke_proved(text,text,bigint,bigint,text,bigint,bigint,bigint) TO v2_app;

REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
