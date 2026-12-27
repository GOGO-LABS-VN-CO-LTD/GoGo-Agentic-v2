// I-MTX-1 authored intent (issue #425): one rule per v2 table. Kept free of fixtures so `npm run check:rls-intent`
// can prove offline that every table created by a migration declares its intent before the integration matrix runs.
export const ALL = ['read', 'export', 'goal_read', 'command', 'jobs', 'dispatch', 'finance'] as const;
export type Privilege = typeof ALL[number];
export type Role = 'owner' | 'admin' | 'employee' | 'specialist' | 'service' | 'external_agent';
export const logicalPublishTables = ['g5_logical_publish_effects', 'g5_publish_effect_deliveries', 'g5_publish_effect_dispatches',
  'g5_publish_absences', 'g5_publish_pull_successors', 'g5_publish_quarantines', 'g5_publish_quarantine_resolutions', 'g5_publish_adopted_receipts',
  'g5_publish_push_readbacks', 'g5_publish_pull_readbacks'] as const;
export const criticTables = ['pilot_critic_turns', 'pilot_critique_outbox', 'pilot_critique_runs'] as const;

export type Op = 'select' | 'insert' | 'update' | 'delete';
export type Rows = { readonly kind: 'rows'; readonly privileges: readonly Privilege[]; readonly roles?: readonly Role[];
  readonly goalOwner?: true; readonly actor?: true; readonly acl?: true; readonly referenced?: true };
export type Cell = ({ readonly kind: 'none' } | Rows
  | { readonly kind: 'update'; readonly using: readonly Privilege[]; readonly check: readonly Privilege[]; readonly goalOwner?: true }
  | { readonly kind: 'insert'; readonly privileges: readonly Privilege[]; readonly goalOwner?: true; readonly ownerCommand?: true })
  & { readonly serviceWorker?: true; readonly actor?: true };
export type TableRule = Readonly<Record<Op, Cell>>;
const none: Cell = { kind: 'none' };
const rows = (privileges: readonly Privilege[], extra: Omit<Rows, 'kind' | 'privileges'> = {}): Rows => ({ kind: 'rows', privileges, ...extra });
const insert = (privileges: readonly Privilege[], goalOwner?: true): Extract<Cell, { kind: 'insert' }> => ({ kind: 'insert', privileges, ...(goalOwner && { goalOwner }) });
const update = (using: readonly Privilege[], check: readonly Privilege[] = using): Cell => ({ kind: 'update', using, check });
const rule = (select: Cell, add: Cell = none, change: Cell = none, remove: Cell = none): TableRule =>
  ({ select, insert: add, update: change, delete: remove });
const command = insert(['command']);
const ownerOnly = insert(['command'], true);
const acl = rule(rows(['read'], { acl: true }));
const goalReaders = rows(['goal_read', 'command', 'dispatch']);
const workers = rows(['command', 'dispatch']);
const schedulerRead = { ...rows(['dispatch']), serviceWorker: true } as const;
const schedulerInsert = { ...insert(['dispatch']), serviceWorker: true } as const;
const schedulerUpdate = { ...update(['dispatch']), serviceWorker: true } as const;
export const S5_TABLE_RULES: Readonly<Record<string, TableRule>> = {
  action_intents: rule(workers, command), approvals: rule(goalReaders, ownerOnly),
  artifact_documents: acl, artifacts: acl, audit: rule(rows(['goal_read', 'command']), command),
  benchmark_records: rule(rows(['command']), command), brain_turn_records: rule(rows(['command', 'goal_read']), command),
  brain_turn_snapshots: rule(rows(['command', 'goal_read']), command),
  // D2 exposes only gated functions to v2_app. No principal has direct table access, including for audit.
  brain_first_issuance_inventory: rule(none), brain_inventory_receipts: rule(none), brain_forward_claims: rule(none), brain_jwt_issuances: rule(none),
  brain_read_receipt_bindings: rule(none), brain_read_service_logins: rule(none),
  brain_read_tickets: rule(none), brain_read_worker_logins: rule(none), brain_ticket_consumptions: rule(none),
  brain_registry_denials: rule(none), brain_registry_native_revocations: rule(none),
  brain_registry_recovery_receipts: rule(none),
  // 0130: the artifact key registry; only the commissioning registrar and the owner's seed trigger touch it.
  brain_keys: rule(none),
  brain_principal_credentials: rule(rows([])), brain_provider_events: rule(rows([])),
  brain_route_generations: rule(rows([])), brain_source_registrations: rule(rows([])),
  budget_accounts: rule(none), budget_window_bindings: rule(rows(['command'])), pilot_window_owners: rule(none),
  brains: rule(rows(['read'])), checkpoints: rule(goalReaders, command), chunks: acl,
  delivery_attempts: rule(workers, insert(['dispatch']), update(['dispatch'], [])),
  denials: rule(none), deployment: rule(none), deployment_transition_receipts: rule(none),
  caller_grant_reissue_receipts: rule(none), preplan_close_attestation_key: rule(none), preplan_close_issuances: rule(none), stopped_claim_releases: rule(none), document_acl: rule(none), documents: acl,
  effect_receipts: rule(workers, insert(['dispatch'])), execution_bindings: rule(workers), executions: rule(goalReaders, command),
  findings: rule(goalReaders, command), g3_reservations: rule(workers),
  // Publication evidence is read-only to v2_app. The matrix binds command purpose.
  ...Object.fromEntries(logicalPublishTables.map(table => [table, rule(rows([]))])),
  g5_publish_adoption_proofs: rule(rows(['dispatch'])),
  g5_abandon_decisions: rule(none),
  g5_attempt_cancellations: rule(rows([]), insert([])), g5_publish_dispatches: rule(rows([]), insert([])),
  g5_readback_attestations: rule(schedulerRead),
  // App can read receipts in execution purpose. The isolated ingest login has function access only.
  g5_verification_receipts: rule(rows([])),
  // The named pilot logins are outside the v2_app principal matrix.
  g5_owner_key_pin: rule(none), g5_worker_key_pin: rule(none), g5_stop_authority: rule(none),
  // The command-purpose matrix covers local rows. The Company cell uses a separate live-purpose grant below.
  goal_evidence_bindings: rule(rows(goalReaders.privileges, { acl: true })),
  goal_evidence_origins: rule(rows(['command', 'goal_read']), command),
  goal_reasoning_defaults: rule(workers, { ...schedulerInsert, ownerCommand: true }, schedulerUpdate),
  goal_role_routes: rule(workers, ownerOnly),
  goal_heads: rule(goalReaders, command, update(['command', 'dispatch'])), goals: rule(goalReaders, command),
  grant_epochs: rule(none), grants: rule(none), identity_bindings: rule(none),
  inbox: rule(rows(['command'], { actor: true }), command), leases: rule(goalReaders, command, update(['command', 'dispatch'], ['command'])),
  memberships: rule(none), memory_identities: rule(none), memory_versions: acl,
  outbox: rule(rows(['command', 'jobs', 'dispatch']), command, update(['jobs'])),
  owner_question_answers: rule(rows(['command'])), owner_replan_requests: rule(rows(['command']), ownerOnly),
  owner_review_responses: rule(rows(['command']), ownerOnly), owner_reviews: rule(rows(['command']), ownerOnly),
  owner_run_requirements: rule(rows(['command']), ownerOnly), plan_critique_drafts: rule(workers), plan_critique_entries: rule(workers),
  pilot_critique_runs: rule({ ...schedulerRead, actor: true }, schedulerInsert),
  pilot_critic_turns: rule({ ...schedulerRead, actor: true }, schedulerInsert, { ...schedulerUpdate, actor: true }),
  pilot_critique_outbox: rule({ ...schedulerRead, actor: true }, schedulerInsert, { ...schedulerUpdate, actor: true }),
  pilot_planning_envelopes: rule({ ...schedulerRead, actor: true }, schedulerInsert),
  pilot_planner_turns: rule({ ...schedulerRead, actor: true }, schedulerInsert, { ...schedulerUpdate, actor: true }),
  plan_tasks: rule(goalReaders, command), plan_versions: rule(goalReaders, command),
  policy_decisions: rule(rows(['goal_read'], { roles: ['owner', 'admin'] })),
  // reasoning_content is readable only under a non-control purpose; the matrix binds purpose 'command'.
  reasoning_content: rule(rows([]), command), reasoning_legacy_content: rule(none),
  reasoning_notices: rule(rows(['command', 'jobs']), command, update(['command'])),
  reasoning_requests: rule(workers), reasoning_retries: rule(workers),
  // A seeded reasoning turn references the segment: the reachable DELETE is refused by that FK (23503).
  reasoning_segments: rule(workers, command, update(['command']), rows(['command'], { referenced: true })),
  reasoning_turns: rule(workers, command), reasoning_windows: rule(workers), recovery_gate: rule(none),
  replan_decisions: rule(goalReaders, command), replan_resolutions: rule(rows(['command']), ownerOnly),
  replan_triggers: rule(workers, command),
  request_bindings: rule(rows(['command', 'goal_read']), ownerOnly),
  request_revisions: rule(rows(['command'], { goalOwner: true }), ownerOnly),
  // The matrix binds command purpose, outside an authorized checkpoint read.
  run_checkpoints: rule(rows([]), insert([])), run_checkpoint_outbox: rule(rows([]), insert([])),
  // 0068 grants v2_app nothing on the edge table: definer functions read it as v2_policy inside the selected scope,
  // and only v2.record_run_renewal writes it for the pinned control login.
  run_renewals: rule(none),
  // A command-purpose session cannot read or append a dispatch succession.
  scheduler_claim_successions: rule(rows([]), insert([])),
  scheduler_claims: rule(schedulerRead, schedulerInsert), scheduler_turns: rule(schedulerRead, schedulerInsert, schedulerUpdate),
  scopes: rule(none), skill_versions: rule(workers), source_acl: rule(none), sources: acl,
  task_fences: rule(goalReaders, command), tool_enablement: rule(workers), tool_manifests: rule(workers),
  // Matrix sessions have no Telegram channel or bot binding, so RLS filters every granted operation.
  telegram_bindings: rule(rows([])),
  // 0099: same filter as telegram_bindings; only the commission (v2_provision) writes routes.
  telegram_intake_routes: rule(rows([])), telegram_intake_topics: rule(rows([]), insert([]), update([])),
  telegram_polls: rule(rows([]), insert([]), update([])), telegram_updates: rule(rows([]), insert([])),
  // The matrix has no Telegram seat. Slot C exercises the owner-review Telegram insert.
  telegram_review_feedback: rule(rows(['command'], { roles: ['owner'], goalOwner: true }), insert([])),
  // Only the owner-review reset function writes this audit. v2_app has no direct table privileges.
  telegram_poll_resets: rule(none),
  // #355: v2_app reaches the Topic outbox only through route-fenced definer functions.
  telegram_outbox: rule(none),
  // 0112: the commission (v2_provision) installs planning manifests; v2_app reads the pin only through a definer.
  telegram_planning_manifests: rule(none),
  // 0128: the installer appends and the Owner revokes direct-input authorizations; v2_app reaches them only through a definer.
  telegram_planning_input_authorizations: rule(none),
  // 0114: the worker reads only its own planning claims; only the claim definer (v2_policy) writes them.
  telegram_planning_attempts: rule(rows(['command'], { actor: true })),
  telegram_planning_attempt_grants: rule(rows(['command'], { actor: true })),
  telegram_planning_snapshots: rule(rows(['command'], { actor: true })),
  telegram_planning_turns: rule(rows(['command'], { actor: true })),
  telegram_planning_starts: rule(rows(['command'], { actor: true })),
  telegram_planning_handoffs: rule(rows(['command'], { actor: true })),
  // 0117 (tgp1b-budget.md, tgp1b-cap.md): the route window, the adapter's provider requests, the trusted receipts and stop proofs are written by v2_provision through
  // v2_policy definers; v2_app reads them only through the claimed settle and readback definers.
  telegram_planning_route_windows: rule(none),
  telegram_planning_provider_requests: rule(none),
  telegram_planning_receipts: rule(none),
  telegram_planning_stop_proofs: rule(none),
  telegram_planning_hold_alerts: rule(none),
  telegram_planning_cli_sessions: rule(none),
  usage_ledger: rule(rows(['finance', 'dispatch']), insert(['finance'])),
  usage_reservations: rule(rows(['finance', 'dispatch']), insert(['finance'])),
  v1_import_history: rule(rows(['goal_read', 'command'])),
  v1_import_manifest_pins: rule(none),
  workflow_steps: rule(workers, command),
};

// Issue #425: columns v2_app may SELECT/INSERT/UPDATE on tables where it holds no table-level privilege of that kind.
// Authored from the migrations' GRANT text; the matrix compares it with pg_catalog in both directions, so a
// widened column grant (e.g. UPDATE (scope_id)) fails even when every CRUD cell still matches.
export const S5_COLUMN_GRANTS: Readonly<Record<string, { readonly [privilege in 'INSERT' | 'SELECT' | 'UPDATE']?: readonly string[] }>> = {
  // migrations 0033
  brain_principal_credentials: { SELECT: ['environment_id', 'caller_scope_id', 'brain_scope_id', 'brain_id', 'generation',
    'provider_instance', 'principal_id', 'actor_id', 'credential_epoch', 'grant_id', 'grant_revision', 'grant_epoch',
    'status', 'effective_at', 'revoked_at', 'provision_command_id', 'provision_command_digest'] },
  // migrations 0006
  delivery_attempts: { UPDATE: ['started_at'] },
  // migrations 0003, 0007, 0013, 0015, 0039
  goal_heads: { UPDATE: ['plan_id', 'revision', 'scope_epoch', 'admission_open', 'sequence', 'workflow_key', 'workflow_lineage', 'workflow_sequence', 'workflow_token', 'workflow_phase', 'workflow_wait', 'workflow_approval_requested', 'workflow_wake_sequence', 'workflow_needs_reconciliation', 'workflow_terminal_pending', 'workflow_fenced', 'workflow_block', 'workflow_resume_sequence', 'recovery_generation', 'recovery_readback', 'intake_digest'] },
  // migrations 0090
  goal_reasoning_defaults: { UPDATE: ['critic_sealed'] },
  // migrations 0003, 0044
  leases: { UPDATE: ['state', 'body', 'launch_started'] },
  // migrations 0003, 0005
  outbox: { UPDATE: ['delivered_at', 'claimant_id', 'claim_token', 'claim_expires_at'] },
  // migrations 0062, 0073
  pilot_critic_turns: { INSERT: ['scope_id', 'goal_id', 'actor_id', 'principal_id', 'plan_digest', 'turn_id', 'slot', 'request_digest', 'invocation_id', 'fence_digest', 'lease_id', 'started_at', 'lease_expires_at', 'attempt', 'granted_at', 'dispatch_state'], UPDATE: ['lease_closed', 'observation', 'session_id', 'dispatch_state'] },
  // migrations 0062, 0078
  pilot_critique_outbox: { INSERT: ['scope_id', 'goal_id', 'actor_id', 'principal_id', 'plan_digest', 'turn_id', 'reason', 'event_id', 'plan_id'], UPDATE: ['delivered_at'] },
  // migrations 0062
  pilot_critique_runs: { INSERT: ['scope_id', 'goal_id', 'actor_id', 'principal_id', 'revision', 'envelope_digest', 'manifest_digest', 'plan_digest'] },
  // migrations 0061, 0073
  pilot_planner_turns: { UPDATE: ['observation', 'author', 'dispatch_state'] },
  // migrations 0010
  reasoning_notices: { UPDATE: ['event_id'] },
  // migrations 0007, 0015
  reasoning_segments: { UPDATE: ['status', 'claim_generation'] },
  // migrations 0069, 0072
  scheduler_claim_successions: { INSERT: ['scope_id', 'goal_id', 'plan_id', 'task_id', 'predecessor_request_id', 'successor_request_id', 'checkpoint_digest', 'generation', 'logical_run_id', 'request_revision', 'command_id', 'actor_id', 'principal_id', 'successor_lease_epoch'] },
  // migrations 0056
  scheduler_claims: { INSERT: ['scope_id', 'goal_id', 'plan_id', 'task_id', 'plan_digest', 'scope_epoch', 'approval_id', 'request_id'] },
  // migrations 0045
  scheduler_turns: { UPDATE: ['last_goal_id'] },
  // migrations 0053
  telegram_bindings: { SELECT: ['binding_id', 'environment_id', 'bot_id', 'chat_id', 'topic_id', 'scope_id',
    'goal_id', 'review_ref', 'allowed_user_ids', 'active'] },
  // migrations 0099
  telegram_intake_routes: { SELECT: ['route_id', 'environment_id', 'bot_id', 'chat_id', 'scope_id', 'owner_user_id',
    'repository', 'base_ref', 'allowed_paths', 'active'] },
  // migration 0100: reserved Goal and refusal delivery
  telegram_intake_topics: { SELECT: ['environment_id', 'bot_id', 'chat_id', 'topic_id', 'scope_id', 'route_id', 'generation',
    'update_id', 'message_digest', 'reply_state', 'accepted_at', 'goal_id', 'close_result'], UPDATE: ['reply_state', 'close_result'],
  INSERT: ['environment_id', 'bot_id', 'chat_id', 'topic_id', 'scope_id', 'route_id', 'generation', 'update_id', 'message_digest',
    'goal_id'] },
  // migrations 0052
  telegram_polls: { UPDATE: ['epoch', 'state', 'next_offset', 'confirmed_offset', 'request_digest'] },
};
