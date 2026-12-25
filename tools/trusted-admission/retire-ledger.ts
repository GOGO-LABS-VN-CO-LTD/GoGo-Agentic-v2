// #578: write the ledger a retirement PR must carry. Usage, from the PR checkout after committing the deletions:
//   node --import tsx tools/trusted-admission/retire-ledger.ts <protected-base-commit>
// The protected resolver recomputes the same entries and rejects any other ledger.
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { policyPath, sha } from './contract.ts';
import { parsePolicyBlob } from './effective-policy.ts';
import { parseTree } from './inspect.ts';
import { derivePolicyRetirements, gitBaseMeasurer, ledgerPath, readLedger } from './retirement.ts';

const git = (...args: string[]) => execFileSync('git', args, { maxBuffer: 64 * 1024 * 1024 });
const commit = (ref: string) => sha.parse(git('rev-parse', '--verify', `${ref}^{commit}`).toString().trim());
const base = commit(process.argv[2] ?? '');
const head = commit('HEAD');
const mergeBase = sha.parse(git('merge-base', base, head).toString().trim());
const tree = (revision: string) => parseTree(git('ls-tree', '-r', '-z', '--full-tree', revision));
const trees = { control: tree(base), base: tree(base), mergeBase: tree(mergeBase), candidate: tree(head) };
const readBlob = (oid: string) => git('cat-file', 'blob', oid);
const origin = readLedger(trees.mergeBase, readBlob);
const derived = derivePolicyRetirements(trees, readBlob, parsePolicyBlob(git('cat-file', 'blob', `${base}:${policyPath}`)),
  gitBaseMeasurer(process.cwd(), base))
  .flatMap(cut => cut.entries);
writeFileSync(ledgerPath, JSON.stringify({ version: 1, retired: [...origin, ...derived] }, null, 2) + '\n');
console.log(`${ledgerPath}: ${origin.length} kept, ${derived.length} appended`);
