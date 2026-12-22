import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { canonicalDigest } from '../../../src/contracts/digests.ts';
import { ExecutionRequestSchema } from '../../../src/contracts/execution.ts';
import { pilotTarget } from '../../../src/entry/g5-pilot-dispatch-config.ts';
import { fixtureToken, githubReadbackRoutes } from './g5-token.ts';

const { write } = ExecutionRequestSchema.parse(JSON.parse(readFileSync(process.env.G5_TEST_REQUEST!, 'utf8')));
assert.ok(write);
const { sha, pulls, ref, head } = JSON.parse(readFileSync(process.env.G5_TEST_EFFECTS!, 'utf8')) as { sha: string; pulls: number; ref: string; head: string };
const git = (...args: string[]) => execFileSync('git', ['-C', process.env.G5_TEST_TREE!, ...args], { encoding: 'utf8' });
if (sha) {
  assert.equal(ref, 'refs/heads/g5/' + canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key }));
  assert.deepEqual(git('diff-tree', '--no-commit-id', '--name-only', '-r', '-z', write.baseSha, sha).split('\0').filter(Boolean), [write.file]);
}
if (pulls) assert.equal(head, ref.slice('refs/heads/'.length));
const d1Readback = process.env.G5_TEST_D1_READBACK;
const closedPull = d1Readback === 'closed-pull';
const routes = githubReadbackRoutes(write, pilotTarget, {
  refSha: sha || null, parents: sha ? git('show', '-s', '--format=%P', sha).trim().split(' ') : [],
  content: sha ? git('show', sha + ':' + write.file) : '',
  pulls: pulls || closedPull ? [{ sha: closedPull ? write.baseSha : sha, number: 7, url: 'https://github.com/' + pilotTarget.owner + '/' + pilotTarget.repo + '/pull/7' }] : [],
}, sha);
globalThis.fetch = (input, init) => {
  assert.equal(init?.method ?? 'GET', 'GET');
  assert.equal(new Headers(init?.headers).get('Authorization'), 'Bearer ' + fixtureToken);
  assert.ok(typeof input === 'string');
  const url = new URL(input);
  assert.equal(url.origin, 'https://api.github.com');
  const route = url.pathname + url.search;
  assert.ok(routes.has(route), route);
  if (d1Readback === 'offline' && url.pathname.includes('/git/ref/')) return Promise.reject(new Error('fixture readback unavailable'));
  const body = routes.get(route);
  if (closedPull && url.pathname.endsWith('/pulls') && Array.isArray(body)) {
    const pulls: unknown[] = body;
    return Promise.resolve(Response.json(pulls.map(pull => Object.assign({ state: 'closed' }, pull))));
  }
  return Promise.resolve(body ? Response.json(body) : new Response(null, { status: 404 }));
};
