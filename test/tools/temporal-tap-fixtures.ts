import { temporalPilotCases } from '../../tools/trusted-admission/temporal-pilot.ts';

export function pilotTap(names: readonly string[] = temporalPilotCases) {
  return ['TAP version 13', ...names.map((name, index) => `ok ${index + 1} - ${name.replaceAll('#', '\\#')}`),
    `1..${names.length}`, `# tests ${names.length}`, '# suites 0', `# pass ${names.length}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0', ''].join('\n');
}

const extraCase = 'G5 pilot resumes an approved dispatch after a worker restart';
const expandedPilotTap = pilotTap([...temporalPilotCases, extraCase]);
const count = temporalPilotCases.length;
const withNestedCase = (tap: string, direct: number) => tap
  .replace(/^ok 1 - /m, '    ok 1 - export, attest, execution entry\n    1..1\nok 1 - ')
  .replace(`# tests ${direct}`, `# tests ${direct + 1}`).replace(`# pass ${direct}`, `# pass ${direct + 1}`);

export const pilotReports = [
  { label: 'all protected top-level cases', log: pilotTap(), passes: true, directPassed: count, tests: count },
  { label: 'all protected top-level cases with a nested dispatch case',
    log: withNestedCase(pilotTap(), count), passes: true, directPassed: count, tests: count + 1 },
  { label: 'all protected cases with an extra top-level pass', log: expandedPilotTap, passes: true, directPassed: count + 1, tests: count + 1 },
  { label: 'new case replacing a protected case', log: pilotTap([...temporalPilotCases.slice(1), extraCase]), passes: false },
  { label: 'new case replacing a protected #381 recovery case', log: pilotTap([...temporalPilotCases.slice(0, -1), extraCase]), passes: false },
  { label: 'all protected cases with an extra protected duplicate',
    log: pilotTap([...temporalPilotCases, temporalPilotCases[0]]), passes: false },
  { label: 'extra top-level failure',
    log: expandedPilotTap.replace(`ok ${count + 1} - `, `not ok ${count + 1} - `).replace(`# pass ${count + 1}`, `# pass ${count}`).replace('# fail 0', '# fail 1'),
    passes: false },
  { label: 'extra top-level pass with the old plan', log: expandedPilotTap.replace(`1..${count + 1}\n`, `1..${count}\n`), passes: false },
  { label: 'extra top-level pass with a skipped directive',
    log: expandedPilotTap.replace(`- ${extraCase}\n`, `- ${extraCase} # SKIP\n`), passes: false },
  { label: 'extra top-level pass with a TODO directive',
    log: expandedPilotTap.replace(`- ${extraCase}\n`, `- ${extraCase} # TODO\n`), passes: false },
  { label: 'missing case', log: pilotTap(temporalPilotCases.slice(1)), passes: false },
  { label: 'duplicate case with the expected total', log: pilotTap([temporalPilotCases[1], ...temporalPilotCases.slice(1)]), passes: false },
  { label: 'nested case cannot fill the roster',
    log: withNestedCase(pilotTap(temporalPilotCases.slice(1)), count - 1), passes: false },
  { label: 'failed test', log: pilotTap().replace('# fail 0', '# fail 1'), passes: false },
  { label: 'skipped test', log: pilotTap().replace('# skipped 0', '# skipped 1'), passes: false },
  { label: 'TODO test', log: pilotTap().replace('# todo 0', '# todo 1'), passes: false },
] as const;
