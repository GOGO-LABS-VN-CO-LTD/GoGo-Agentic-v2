import { temporalPilotCases } from '../../tools/trusted-admission/temporal-pilot.ts';

export function pilotTap(names: readonly string[] = temporalPilotCases) {
  return ['TAP version 13', ...names.map((name, index) => `ok ${index + 1} - ${name.replaceAll('#', '\\#')}`),
    `1..${names.length}`, `# tests ${names.length}`, '# suites 0', `# pass ${names.length}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0', ''].join('\n');
}

export const pilotReports = [
  { label: 'all 27 top-level cases', log: pilotTap(), passes: true, tests: 27 },
  { label: 'all 27 top-level cases with a nested dispatch case',
    log: pilotTap().replace(/^ok 1 - /m, '    ok 1 - export, attest, execution entry\n    1..1\nok 1 - ')
      .replace('# tests 27', '# tests 28').replace('# pass 27', '# pass 28'), passes: true, tests: 28 },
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
