import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import {
  compareSets, gate, gates, issueId, javascriptPath, nonblank, parseJson, readJson, sha, unique, v1Repository,
} from './inputs.ts';

const baseline = '0072f727f6265d308c0bf15241d637fa787469d3';
const originalPlanBase = '8b1f01f07d6a492be71cbdb4ca95da319ee046c0';
// A2 keeps the exact A1 baseline and the evidence extracted from its blobs frozen.
const treeSnapshotDigest = 'b35a39d5d96891908298da04ebf9303fb3e11e4f77c1fa6d7d3728082d7dc4c1';
const v1Issue = z.templateLiteral([v1Repository, '#', z.string().regex(/^[1-9]\d*$/)]);
const lineNumber = z.number().int().positive();
const treeSnapshotSchema = z.strictObject({
  baseline: sha,
  tree: sha,
  files: z.record(nonblank, z.strictObject({
    blob: sha, mode: z.enum(['100644', '100755']), lines: lineNumber,
  })),
  role_configs: z.record(nonblank, z.strictObject({
    role: nonblank, id: nonblank, username: nonblank,
  })),
  telegram_command_lines: z.array(lineNumber).length(55),
  agent_manager: z.strictObject({
    path: nonblank, provision_ref: nonblank, lines: z.array(lineNumber).min(1),
  }),
});
const historySchema = z.strictObject({
  plan_base: sha,
  watermark: sha,
  commits: z.array(z.strictObject({ sha, first_parent: sha, issue: v1Issue })),
});

const dispositions = ['port', 'replaced', 'owner-drop-pending'] as const;
const rowSchema = z.object({
  id: nonblank,
  source: nonblank,
  source_kind: z.enum(['tracked', 'open_v1_issue']),
  behavior: nonblank,
  accountable_v2_issue: issueId,
  verification_vector: nonblank,
  acceptance_gate: gate,
  disposition: z.enum(dispositions),
  evidence_source: nonblank,
  evidence_sha: sha.nullable(),
});

const rosterSchema = z.object({
  role: nonblank,
  config_bot_id: nonblank,
  configured_username: nonblank,
  source: nonblank,
  staffing: z.enum(['provisioned_in_facts', 'definition_only_staffing_pending']),
  provision_ref: nonblank.nullable(),
});

const paritySchema = z.object({
  schema_version: z.literal(1),
  plan_version: z.literal('v2'),
  v1_baseline_sha: sha,
  v1_tree_sha: sha,
  source_files: z.record(z.string(), sha),
  counts: z.record(z.string(), z.union([z.number(), z.record(z.string(), z.number())])),
  role_roster: z.array(rosterSchema),
  agent_manager: z.object({
    role: z.literal('AgentManager'),
    source: z.literal('scripts/setup-agent-manager-ssm.sh'),
    staffing: z.literal('provisioned_manager_in_facts'),
    provision_ref: nonblank,
  }),
  rows: z.array(rowSchema),
});

type Parity = z.infer<typeof paritySchema>;

type TreeSnapshot = z.infer<typeof treeSnapshotSchema>;

function readTreeSnapshot(docs: string): TreeSnapshot {
  const path = join(docs, 'inputs/v1-tree.json');
  const bytes = readFileSync(path);
  if (createHash('sha256').update(bytes).digest('hex') !== treeSnapshotDigest) {
    throw new Error('Pinned V1 tree snapshot digest disagrees');
  }
  return parseJson(bytes.toString('utf8'), path, treeSnapshotSchema);
}

function checkRoster(docs: string, inventory: Parity, snapshot: TreeSnapshot): void {
  const staffing = readJson(join(docs, 'inputs/v1-staffing.json'), z.object({
    provisioned_roles: z.array(nonblank).length(14),
    separate_manager: z.literal('agent-manager'),
  }));
  const provisioned = inventory.role_roster.filter((entry) => entry.staffing === 'provisioned_in_facts');
  unique(staffing.provisioned_roles, 'Dated provisioned roles');
  unique(inventory.role_roster.map((entry) => entry.role), 'Role roster identities');
  unique(inventory.role_roster.map((entry) => entry.configured_username.toLowerCase()), 'Role roster usernames');
  unique(inventory.role_roster.map((entry) => entry.source), 'Role roster config files');
  const botName = (entry: Parity['role_roster'][number]) => entry.config_bot_id.replaceAll('_', '-');
  compareSets(provisioned.map(botName), staffing.provisioned_roles, 'Provisioned role roster');
  compareSets(
    inventory.role_roster.map((entry) => entry.source),
    Object.keys(snapshot.files).filter((path) => /^config\/bots\/[^/]+\.json$/.test(path)),
    'V1 role config files',
  );
  compareSets(Object.keys(snapshot.role_configs), inventory.role_roster.map((entry) => entry.source), 'V1 role metadata');
  for (const entry of inventory.role_roster) {
    const config = snapshot.role_configs[entry.source];
    if (!config || entry.role !== config.role || entry.config_bot_id !== config.id || entry.configured_username !== config.username) {
      throw new Error(`V1 role identity does not match its config: ${entry.source}`);
    }
    if (!Object.hasOwn(snapshot.files, `skills/roles/${entry.role}/SKILL.md`)) throw new Error(`Missing V1 skill for ${entry.role}`);
    const ref = entry.staffing === 'provisioned_in_facts' ? tokenReference(botName(entry)) : null;
    if (entry.provision_ref !== ref) throw new Error(`V1 role provisioning or staffing-pending entry disagrees: ${entry.role}`);
  }
  const managerRef = tokenReference(staffing.separate_manager);
  const anchor = snapshot.agent_manager;
  const lineCount = snapshot.files[anchor.path]?.lines ?? 0;
  if (inventory.agent_manager.provision_ref !== managerRef || anchor.provision_ref !== managerRef ||
      anchor.path !== inventory.agent_manager.source || anchor.lines.some((line) => line > lineCount)) {
    throw new Error('Separate AgentManager provisioning disagrees');
  }
}

function tokenReference(role: string): string {
  return `/gogo-agentic/telegram/bots/${role}/token`;
}

export function readDeltaRegister(docs: string) {
  const markdown = readFileSync(join(docs, 'v1-delta-register.md'), 'utf8');
  const value = /^---\r?\nv1_watermark: ([a-f0-9]{40})\r?\n---\r?\n/.exec(markdown)?.[1];
  if (!value) throw new Error('v1-delta-register.md requires a full v1_watermark commit SHA');
  return { markdown, watermark: value };
}

function checkDeltas(docs: string): void {
  const { markdown, watermark } = readDeltaRegister(docs);
  const history = readJson(join(docs, 'inputs/v1-first-parent.json'), historySchema);
  if (history.plan_base !== originalPlanBase || history.commits[5]?.sha !== baseline) {
    throw new Error('Incomplete A1 V1 commit history');
  }
  if (history.watermark !== watermark || history.commits.at(-1)?.sha !== watermark) {
    throw new Error('V1 commit snapshot and register must end at the same watermark');
  }
  unique(history.commits.map((commit) => commit.sha), 'Pinned V1 commits');
  let parent = history.plan_base;
  for (const commit of history.commits) {
    if (commit.first_parent !== parent || commit.sha === history.plan_base) {
      throw new Error(`Incomplete first-parent V1 history at ${commit.sha}`);
    }
    parent = commit.sha;
  }

  const commits: string[] = [];
  for (const line of markdown.split('\n').filter((line) => /^\| (?!V1 PR \/ commit |---)/.test(line))) {
    const [pr, behavior, classification, owner, evidence] = line.slice(2, -2).split(' | ');
    const [issue, revision] = pr?.split(' · `') ?? [];
    const prefix = /^([a-f0-9]{7,40})`/.exec(revision ?? '')?.[1];
    const matches = history.commits.filter((commit) => prefix && commit.sha.startsWith(prefix));
    const recorded = matches.length === 1 ? matches[0] : undefined;
    if (!recorded || issue !== recorded.issue || !behavior?.trim() || !evidence?.trim() ||
        !issueId.safeParse(owner).success ||
        !['already covered', 'must port', 'intentionally replaced', 'owner-approved drop'].includes(classification ?? '') ||
        !/`[a-zA-Z./_-][^\x60]*\.(?:md|js|mjs|sh|yml|json)(?::[^\x60]+)?`/.test(evidence)) {
      throw new Error(`Invalid V1 delta row: ${pr}`);
    }
    if (classification === 'owner-approved drop' &&
        !/\b\d{4}-\d{2}-\d{2}\b.*(?:https:\/\/|\x60[^\x60]+\x60)/.test(evidence)) {
      throw new Error(`V1 drop requires a dated Owner decision link: ${pr}`);
    }
    commits.push(recorded.sha);
  }
  unique(commits, 'V1 delta commits');
  compareSets(commits, history.commits.map((commit) => commit.sha), 'V1 delta commits');
  console.log(`V1 delta register passed. ${commits.length} commits through ${watermark}.`);
}

export function checkParity(docs: string): void {
  const inventory = readJson(join(docs, 'parity/v1-parity-inventory.json'), paritySchema);
  const snapshot = readTreeSnapshot(docs);
  if (snapshot.baseline !== baseline || inventory.v1_baseline_sha !== baseline ||
      snapshot.tree !== inventory.v1_tree_sha) {
    throw new Error('V1 baseline commit or tree identity disagrees');
  }
  const tree = new Map(Object.entries(snapshot.files));
  compareSets(Object.keys(inventory.source_files), tree.keys(), 'V1 source inventory paths');
  for (const [path, { blob }] of tree) {
    if (inventory.source_files[path] !== blob) throw new Error(`V1 source blob differs: ${path}`);
  }
  const archivedIssues = readFileSync(join(docs, 'inputs/v1-all-issues.txt'), 'utf8').split(/\r?\n/);
  const openIssues = archivedIssues.flatMap((line) => {
    const match = /^(\d+) OPEN /.exec(line);
    return match ? [`${v1Repository}#${match[1]}`] : [];
  });
  unique(openIssues, 'Archived V1 open issues');
  for (const issue of [160, 161, 164].map((number) => `${v1Repository}#${number}`)) {
    if (!openIssues.includes(issue)) throw new Error(`Archived V1 issues must retain ${issue} as open`);
  }
  const trackedRows = inventory.rows.filter((row) => row.source_kind === 'tracked');
  const openRows = inventory.rows.filter((row) => row.source_kind === 'open_v1_issue');
  compareSets(trackedRows.map((row) => row.source), tree.keys(), 'V1 parity source coverage');
  compareSets(openRows.map((row) => row.source), openIssues, 'V1 open issue coverage');
  unique(inventory.rows.map((row) => row.id), 'V1 parity IDs');
  unique(inventory.rows.map((row) => JSON.stringify([row.source, row.behavior])), 'V1 parity source and behavior');
  const original = readJson(join(docs, 'inputs/v1-parity-identities.json'),
    z.record(z.string(), z.string().regex(/^[a-f0-9]{64}$/)));
  if (Object.keys(original).length !== 638) throw new Error('Incomplete V2-001 parity identities');
  const currentIds = new Set(inventory.rows.map((row) => row.id));
  for (const id of Object.keys(original)) {
    if (!currentIds.has(id)) throw new Error(`Removed V2-001 parity ID: ${id}`);
  }
  for (const row of inventory.rows) {
    const earlier = original[row.id];
    const identity = createHash('sha256')
      .update(JSON.stringify([row.source, row.behavior, row.accountable_v2_issue])).digest('hex');
    if (earlier && earlier !== identity) {
      throw new Error(`V2-001 parity identity or accountable issue changed: ${row.id}`);
    }
    const anchor = row.evidence_source.split('; ', 1)[0] ?? '';
    const line = /:(\d+)$/.exec(anchor)?.[1];
    const citedLine = line ? Number(line) : undefined;
    if (row.source_kind === 'tracked') {
      const citedPath = line ? anchor.slice(0, -(line.length + 1)) : anchor;
      const count = tree.get(citedPath)?.lines ?? 0;
      if (row.evidence_sha !== baseline || citedPath !== row.source || !count ||
          (citedLine !== undefined && (citedLine < 1 || citedLine > count))) {
        throw new Error(`Invalid baseline anchor: ${row.id} ${row.evidence_source}`);
      }
    } else if (row.evidence_sha !== null || !citedLine ||
        row.evidence_source !== `v1-all-issues.txt:${citedLine}` ||
        !archivedIssues[citedLine - 1]?.startsWith(`${row.source.slice(v1Repository.length + 1)} OPEN `)) {
      throw new Error(`Invalid archived issue anchor: ${row.id} ${row.evidence_source}`);
    }
  }
  checkRoster(docs, inventory, snapshot);
  const catalogLines = snapshot.telegram_command_lines;
  unique(catalogLines, 'V1 Telegram command lines');
  const commandPath = 'src/commands.js';
  const catalogAnchors = new Set(trackedRows.filter((row) => row.source === commandPath).map((row) => row.evidence_source));
  if (catalogLines.some((line) => line > (tree.get(commandPath)?.lines ?? 0) || !catalogAnchors.has(`${commandPath}:${line}`))) {
    throw new Error('V1 deterministic Telegram command catalog coverage disagrees');
  }
  const countPaths = (pattern: RegExp) => [...tree.keys()].filter((path) => pattern.test(path)).length;
  const countRows = (field: 'acceptance_gate' | 'disposition', keys: readonly string[]) =>
    Object.fromEntries(keys.map((key) => [key, inventory.rows.filter((row) => row[field] === key).length]));
  const expected = {
    tracked_files: tree.size,
    legacy_js_files: countPaths(javascriptPath),
    design_documents: countPaths(/^docs\/design\/[^/]+\.md$/),
    top_level_scripts: countPaths(/^scripts\/[^/]+$/),
    nested_scripts: countPaths(/^scripts\/[^/]+\//),
    bin_files: countPaths(/^bin\/[^/]+$/),
    role_definitions: inventory.role_roster.length,
    provisioned_role_bots: inventory.role_roster.filter((role) => role.staffing === 'provisioned_in_facts').length,
    agent_manager: 1,
    definition_only_roles: inventory.role_roster.filter((role) => role.staffing === 'definition_only_staffing_pending').length,
    role_skill_files: countPaths(/^skills\/roles\/.+\/SKILL\.md$/),
    telegram_catalog_commands: catalogLines.length,
    cli_command_vectors: trackedRows.filter((row) => row.source.startsWith('bin/') && !row.id.endsWith('/01')).length,
    open_v1_issues: openIssues.length,
    parity_rows: inventory.rows.length,
    by_gate: countRows('acceptance_gate', gates),
    by_disposition: countRows('disposition', dispositions),
  };
  compareSets(Object.keys(inventory.counts), Object.keys(expected), 'V1 parity count fields');
  for (const [key, count] of Object.entries(expected)) {
    const value = inventory.counts[key];
    if (typeof count === 'number') {
      if (value !== count) throw new Error(`V1 parity count differs: ${key}, expected ${count}`);
    } else {
      compareSets(Object.entries(typeof value === 'object' ? value : {}).map(([scope, amount]) => `${scope}=${amount}`),
        Object.entries(count).map(([scope, amount]) => `${scope}=${amount}`), `V1 parity count ${key}`);
    }
  }
  checkDeltas(docs);
  console.log(`V1 parity passed. ${tree.size} paths, ${openIssues.length} open issues, ${inventory.rows.length} rows.`);
}
