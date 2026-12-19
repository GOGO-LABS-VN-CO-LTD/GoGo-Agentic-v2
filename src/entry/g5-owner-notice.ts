import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, open, realpath, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { canonicalDigest } from '../contracts/digests.ts';
import { scopeKey } from '../persistence/postgres.ts';
import { inside, privateBytes } from './g5-pilot-custody.ts';
import type { PilotCustodyHost } from './g5-pilot-dispatch-config.ts';
import { permitted, requirePilot } from './g5-pilot-dispatch-config.ts';

async function acknowledgeNotice(inbox: string, name: string, contents: Buffer) {
  const temporary = join(inbox, '.' + randomUUID());
  const file = join(inbox, name + '.json');
  try {
    await writeFile(temporary, contents, { flag: 'wx', mode: 0o600, flush: true });
    try { await link(temporary, file); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  } finally { await rm(temporary, { force: true }); }
  requirePilot((await privateBytes(file, false)).equals(contents), 'workflow_notice_conflict');
  const directory = await open(inbox, constants.O_RDONLY | constants.O_NOFOLLOW);
  try { await directory.sync(); } finally { await directory.close(); }
}

export async function deliverNotice(host: Pick<PilotCustodyHost, 'plan' | 'tenantRoot' | 'worktreeRoot'>, path: Pick<PilotCustodyHost['plan'], 'scope' | 'goalId'>, eventId: string, contents: unknown) {
  const inbox = process.env.G5_OWNER_NOTICE_INBOX;
  requirePilot(inbox && isAbsolute(inbox) && await permitted('workflow_notice_inbox', () => realpath(inbox)) === inbox && inside(host.tenantRoot, inbox)
    && !inside(host.worktreeRoot, inbox) && !inside(inbox, host.worktreeRoot), 'workflow_notice_inbox');
  const stat = await permitted('workflow_notice_inbox', () => lstat(inbox));
  requirePilot(stat.isDirectory() && stat.uid === process.getuid?.() && (stat.mode & 0o7777) === 0o700,
    'workflow_notice_inbox');
  requirePilot(path.goalId === host.plan.goalId && scopeKey(path.scope) === scopeKey(host.plan.scope), 'workflow_notice_binding');
  await acknowledgeNotice(inbox, canonicalDigest(eventId), Buffer.from(JSON.stringify(contents) + '\n'));
}
