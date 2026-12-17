export function unitTap(unit: { minimum: number; skipped: number; conditionalCases: readonly string[] }, conditionalPassed: number = unit.conditionalCases.length): string {
  const { minimum, skipped, conditionalCases } = unit;
  return [
    'TAP version 13',
    ...Array.from({ length: minimum }, (_, i) => `ok ${i + 1} - case ${i + 1}`),
    ...conditionalCases.map((name, i) => `ok ${minimum + i + 1} - ${name}${i < conditionalPassed ? '' : ' # SKIP guest only'}`),
    ...Array.from({ length: skipped - conditionalCases.length }, (_, i) =>
      `ok ${minimum + conditionalCases.length + i + 1} - offline case # SKIP offline`),
    `1..${minimum + skipped}`, `# tests ${minimum + skipped}`, '# suites 0', `# pass ${minimum + conditionalPassed}`,
    '# fail 0', '# cancelled 0', `# skipped ${skipped - conditionalPassed}`, '# todo 0', '',
  ].join('\n');
}
