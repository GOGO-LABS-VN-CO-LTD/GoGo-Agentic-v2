import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { assertionFieldDigests, registerSchema } from './check-ac.ts';
import { git, parseJson, repoRoot, runCheck, unique } from './inputs.ts';

runCheck(() => {
  const { values, positionals } = parseArgs({
    options: {
      regenerate: { type: 'boolean' },
      'change-record': { type: 'string' },
    },
    allowPositionals: true,
  });
  const [revision] = positionals;
  const changeRecord = values['change-record'];
  if (!values.regenerate || !changeRecord || positionals.length !== 1 || !revision) {
    throw new Error('Usage: node --import tsx tools/generate-ac-baseline.ts --regenerate --change-record <file> <source-commit>');
  }
  if (!readFileSync(changeRecord, 'utf8').trim()) throw new Error('AC baseline change record must be nonblank');

  const root = repoRoot();
  const commit = git(root, 'rev-parse', '--verify', '--end-of-options', `${revision}^{commit}`).trimEnd();
  const source = `${commit}:docs/ac-register.json`;
  const register = parseJson(git(root, 'show', source), source, registerSchema);
  const assertions = register.issues.flatMap((issue) => issue.checkboxes.flatMap((box) => box.assertions));
  unique(assertions.map(({ id }) => id), 'Atomic assertion IDs');
  const rows = assertions.map((assertion) => {
    if (/[\t\r\n]/.test(assertion.id)) throw new Error(`Invalid AC baseline ID: ${assertion.id}`);
    return [assertion.id, ...assertionFieldDigests(assertion)].join('\t');
  });
  const baseline = `${rows.sort().join('\n')}\n`;
  const digest = createHash('sha256').update(baseline, 'utf8').digest('hex');
  console.error(`AC baseline source ${commit}; change record ${changeRecord}; SHA-256 ${digest}`);
  process.stdout.write(baseline);
});
