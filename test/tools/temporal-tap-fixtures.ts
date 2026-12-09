import { temporalPilotCases } from '../../tools/trusted-admission/temporal-pilot.ts';

export function pilotTap(names: readonly string[] = temporalPilotCases) {
  return ['TAP version 13', ...names.map((name, index) => `ok ${index + 1} - ${name.replaceAll('#', '\\#')}`),
    `1..${names.length}`, `# tests ${names.length}`, '# suites 0', `# pass ${names.length}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0', ''].join('\n');
}

const extraCase = 'G5 pilot resumes an approved dispatch after a worker restart';
const expandedPilotTap = pilotTap([...temporalPilotCases, extraCase]);

export const pilotReports = [
  { label: 'all 27 top-level cases', log: pilotTap(), passes: true, directPassed: 27, tests: 27 },
  { label: 'all 27 top-level cases with a nested dispatch case',
    log: pilotTap().replace(/^ok 1 - /m, '    ok 1 - export, attest, execution entry\n    1..1\nok 1 - ')
      .replace('# tests 27', '# tests 28').replace('# pass 27', '# pass 28'), passes: true, directPassed: 27, tests: 28 },
  { label: 'all protected cases with an extra top-level pass', log: expandedPilotTap, passes: true, directPassed: 28, tests: 28 },
  { label: 'new case replacing a protected case', log: pilotTap([...temporalPilotCases.slice(1), extraCase]), passes: false },
  { label: 'all protected cases with an extra protected duplicate',
    log: pilotTap([...temporalPilotCases, temporalPilotCases[0]]), passes: false },
  { label: 'extra top-level failure',
    log: expandedPilotTap.replace('ok 28 - ', 'not ok 28 - ').replace('# pass 28', '# pass 27').replace('# fail 0', '# fail 1'),
    passes: false },
  { label: 'extra top-level pass with the old plan', log: expandedPilotTap.replace('1..28\n', '1..27\n'), passes: false },
  { label: 'extra top-level pass with a skipped directive',
    log: expandedPilotTap.replace(`- ${extraCase}\n`, `- ${extraCase} # SKIP\n`), passes: false },
  { label: 'extra top-level pass with a TODO directive',
    log: expandedPilotTap.replace(`- ${extraCase}\n`, `- ${extraCase} # TODO\n`), passes: false },
  { label: 'missing case', log: pilotTap(temporalPilotCases.slice(1)), passes: false },
  { label: 'duplicate case with total 27', log: pilotTap([temporalPilotCases[1], ...temporalPilotCases.slice(1)]), passes: false },
  { label: 'nested case cannot fill the roster',
    log: pilotTap(temporalPilotCases.slice(1))
      .replace(/^ok 1 - /m, '    ok 1 - export, attest, execution entry\n    1..1\nok 1 - ')
      .replace('# tests 26', '# tests 27').replace('# pass 26', '# pass 27'), passes: false },
  { label: 'failed test', log: pilotTap().replace('# fail 0', '# fail 1'), passes: false },
  { label: 'skipped test', log: pilotTap().replace('# skipped 0', '# skipped 1'), passes: false },
  { label: 'TODO test', log: pilotTap().replace('# todo 0', '# todo 1'), passes: false },
] as const;
