// TGP-P1b (#574, tgp1b-intake-design.md §1): the authoritative facts of a claimed direct input, each swapped to a row
// that satisfies every CHECK of its table and differs only in the fact under test, then restored. Run by the superuser
// with triggers off (session_replication_role = replica; CHECK constraints still hold). Shared verbatim by the PG-A lane
// case and the local PGlite rehearsal, so both execute the same SQL text.
export type DirectInputSwap = {
  name: string;
  swap: readonly [string, readonly unknown[]];
  // null: the restore needs a value read before the swap (the document's expiry).
  restore: readonly [string, readonly unknown[]] | null;
  code: string;
};

export function directInputSwaps(input: { scope: string; brain: string; goalId: string; attemptId: string;
  authorization: readonly [string, string, string]; authorizationRow: unknown }): DirectInputSwap[] {
  const doc = [input.scope, input.brain, input.goalId] as const;
  const goal = [input.scope, input.goalId] as const;
  return [
    // The Goal's objective: the rebuilt canonical input no longer hashes to the stored ref.
    { name: 'goal-objective',
      swap: [`UPDATE v2.goals SET body = jsonb_set(body, '{objective}', to_jsonb((body->>'objective') || ' x'))
        WHERE (scope_id, goal_id) = ($1,$2)`, goal],
      restore: [`UPDATE v2.goals SET body = jsonb_set(body, '{objective}', to_jsonb(left(body->>'objective', -2)))
        WHERE (scope_id, goal_id) = ($1,$2)`, goal],
      code: 'claimed_direct_input_digest' },
    // The attempt's request revision: the manifest signs revision 1 only.
    { name: 'attempt-request-revision',
      swap: ['UPDATE v2.telegram_planning_attempts SET request_revision = 2 WHERE attempt_id = $1', [input.attemptId]],
      restore: ['UPDATE v2.telegram_planning_attempts SET request_revision = 1 WHERE attempt_id = $1', [input.attemptId]],
      code: 'claimed_direct_input_denied' },
    // No live authorization record, as for a manifest that never signed one.
    { name: 'authorization-absent',
      swap: ['DELETE FROM v2.telegram_planning_input_authorizations WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)',
        input.authorization],
      restore: [`INSERT INTO v2.telegram_planning_input_authorizations
        SELECT * FROM jsonb_populate_record(NULL::v2.telegram_planning_input_authorizations, $1::jsonb)`, [input.authorizationRow]],
      code: 'claimed_direct_input_denied' },
    // The document moved past the revision the lineage pins.
    { name: 'document-revision',
      swap: ['UPDATE v2.documents SET document_revision = document_revision + 1 WHERE (scope_id, brain_id, document_id) = ($1,$2,$3)', doc],
      restore: ['UPDATE v2.documents SET document_revision = document_revision - 1 WHERE (scope_id, brain_id, document_id) = ($1,$2,$3)', doc],
      code: 'claimed_direct_input_denied' },
    // A new source ACL head (column and body together, as an ACL replacement writes it); the document still names the old.
    { name: 'source-acl-head',
      swap: [`UPDATE v2.sources SET acl_revision = acl_revision + 1, body = jsonb_set(body, '{aclRevision}', to_jsonb(acl_revision + 1))
        WHERE (scope_id, brain_id, source_id) = ($1,$2,$3)`, doc],
      restore: [`UPDATE v2.sources SET acl_revision = acl_revision - 1, body = jsonb_set(body, '{aclRevision}', to_jsonb(acl_revision - 1))
        WHERE (scope_id, brain_id, source_id) = ($1,$2,$3)`, doc],
      code: 'claimed_direct_input_denied' },
    // The document expired.
    { name: 'document-expired',
      swap: [`UPDATE v2.documents SET expires_at = clock_timestamp() - interval '1 second'
        WHERE (scope_id, brain_id, document_id) = ($1,$2,$3)`, doc],
      restore: null,
      code: 'claimed_direct_input_denied' },
    // A tombstone on the document.
    { name: 'document-tombstone',
      swap: [`INSERT INTO v2.denials (sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash)
        SELECT coalesce(max(sequence), 0) + 1, 'tgp1b-direct-input-tombstone', $1::text, 'tombstone_document', $2::text, $3::text, $4::text
        FROM v2.denials`, [...doc, 'd'.repeat(64)]],
      restore: [`DELETE FROM v2.denials WHERE command_id = 'tgp1b-direct-input-tombstone'`, []],
      code: 'claimed_direct_input_denied' },
  ];
}

export const directInputExpiryRead = 'SELECT expires_at FROM v2.documents WHERE (scope_id, brain_id, document_id) = ($1,$2,$3)';
export const directInputExpiryRestore = 'UPDATE v2.documents SET expires_at = $4 WHERE (scope_id, brain_id, document_id) = ($1,$2,$3)';
