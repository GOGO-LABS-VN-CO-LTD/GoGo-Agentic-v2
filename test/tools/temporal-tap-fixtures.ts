// Independent roster for the Temporal integration file registrations.
export const dispatchPlannerSlot = 'integration-temporal-pilot-dispatch-planner';
export const transitionCloseSlot = 'integration-temporal-pilot-transition-close';
export const dispatchPlannerSlots = [`${dispatchPlannerSlot}-a`, `${dispatchPlannerSlot}-b`] as const;
export const transitionCloseSlots = [`${transitionCloseSlot}-a`, `${transitionCloseSlot}-b`] as const;
export const critiqueASlot = 'integration-temporal-pilot-critique-a';
export const critiqueBSlot = 'integration-temporal-pilot-critique-b';

export const legacyDispatchPlannerOnlyNames = [
  '#245 G5 approved pilot task reaches durable dispatchability',
  '#327 production dispatch preload keeps the off-host attempt bound through replay',
  '#382 Temporal replacement worker recovers claim and custody receipts',
  '#384 G5 terminal policy projects abandon and cancellation through the Goal worker',
  '#383 G5 material revision preserves the logical run and requires fresh approval',
  '#383 G5 unrelated base movement preserves the approved revision',
  '#383 G5 forged base refresh cannot move the publish base',
  'F-06 G5 exported manifest denies out-of-scope workload changes',
  'G5 worker proof is denied on an upgraded deployment before explicit commission',
  '#331 G5 prepare binds a loopback planner settlement before critique',
  '#331 G5 Owner approval rejects a revoked planner grant snapshot',
  '#331 G5 restart retains an ambiguous planner reservation without a second call',
  '#331 G5 rejects a different served model before candidate custody',
  '#331 G5 credential and switch refusals happen before provider start',
  '#331 G5 restart settles a retained authenticated planner response once',
  '#374 G5 prepare grants a fresh turn to an old Goal',
] as const;

export const closeUnadmittedName = '#497 Owner closes an approved Goal before admission';
export const dispatchPlannerOnlyNames = [
  ...legacyDispatchPlannerOnlyNames.slice(0, 5), closeUnadmittedName,
  ...legacyDispatchPlannerOnlyNames.slice(5),
] as const;

const legacyTransitionCloseNames = [
  '#441 Owner transition preserves and completes the original pilot RUN',
  '#441 Owner transition rejects drift and serializes receipt commits',
  '#443 G5 publish denies a revoked verifier until the same tuple is signed again',
  '#443 G5 publish denies an expired verifier until the same tuple is signed again',
  '#450 pre-plan close rejects invalid Owner proof and Temporal lineage',
  '#450 start_reasoning and pre-plan cancel serialize under the Goal lock',
  '#450 retry resumes a committed cancel before projection',
  '#450 retry waits for Temporal completion after finish_cancel commits',
  '#450 closes the old Goal before transitioning the approved RUN',
  '#450 pre-plan close refuses durable work and recovery at both steps',
  '#450 pre-plan cancel waits for a slow worker with an expired grant',
  '#450 pre-plan cancel times out when the worker never polls',
] as const;

export const telegramTransitionName = '#350 Telegram cutover preserves history and resumes one committed checkpoint';
export const transitionCloseNames = [telegramTransitionName, ...legacyTransitionCloseNames] as const;
export const historicalTransitionCloseGate = {
  slot: transitionCloseSlot, kind: 'tap' as const, script: 'test:temporal-pilot-transition-close:it',
  title: 'Temporal G5 pilot transition and close', minimum: 12, pilotCases: [...legacyTransitionCloseNames],
};
export const historicalDispatchPlannerNames = [...legacyDispatchPlannerOnlyNames, ...legacyTransitionCloseNames] as const;
export const historicalDispatchPlannerGate = {
  slot: dispatchPlannerSlot, kind: 'tap', script: 'test:temporal-pilot-dispatch-planner:it',
  title: 'Temporal G5 pilot dispatch and planner', minimum: 28, pilotCases: [...historicalDispatchPlannerNames],
} as const;

export const previousDispatchPlannerGate = {
  ...historicalDispatchPlannerGate, script: 'test:temporal-pilot-planner-only:it', minimum: 17,
  pilotCases: [...dispatchPlannerOnlyNames],
};
export const previousTransitionCloseGate = {
  ...historicalTransitionCloseGate, minimum: 13, pilotCases: [...transitionCloseNames],
};

export const critiqueANames = [
  '#332 G5 prepare through pinned shell and durable critic fences: critic-closed',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-pass',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-wrong-model',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-lost',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-busy',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-grant',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-evidence',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-kill',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-objection',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-publish',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-deadline',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-long-run',
] as const;
export const critiqueBNames = [
  '#332 G5 prepare through pinned shell and durable critic fences: critic-concurrent',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-prestart-retry',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-window-expired',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-final-grant',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-final-evidence',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-cleanup-pending',
  '#332 G5 prepare through pinned shell and durable critic fences: critic-relay',
  '#381 G5 prepare resumes after pending, author and critic process deaths',
  '#454 expired Owner callers renew three roots and admit the original RUN successor',
  '#454 Owner caller proof rejects drift and concurrent retries share one receipt',
  '#454 legacy TO caller custody binds and admits the original RUN successor',
  '#459 signed Owner route changes are scoped, replayable and used by G5 prepare',
  '#459 G5 Owner route change rejects invalid proofs and serializes competing revisions',
] as const;

export const critiqueNames = [...critiqueANames, ...critiqueBNames] as const;
const legacyPilotNames = [...historicalDispatchPlannerNames, telegramTransitionName, ...critiqueNames];
const pilotNamesBySlot = {
  [dispatchPlannerSlots[0]]: [dispatchPlannerOnlyNames[0]!, dispatchPlannerOnlyNames[1]!, dispatchPlannerOnlyNames[3]!,
    ...dispatchPlannerOnlyNames.slice(10)] as const,
  [dispatchPlannerSlots[1]]: [dispatchPlannerOnlyNames[2]!, ...dispatchPlannerOnlyNames.slice(4, 10)] as const,
  [transitionCloseSlots[0]]: [transitionCloseNames[1], transitionCloseNames[2], transitionCloseNames[3],
    transitionCloseNames[5], ...transitionCloseNames.slice(11)] as const,
  [transitionCloseSlots[1]]: [transitionCloseNames[0], transitionCloseNames[4], ...transitionCloseNames.slice(6, 11)] as const,
  [critiqueASlot]: critiqueANames,
  [critiqueBSlot]: critiqueBNames,
};
export const pilotSlots = [...dispatchPlannerSlots, ...transitionCloseSlots, critiqueASlot, critiqueBSlot] as const;

export function pilotNamesFor(slot: string): readonly string[] | undefined {
  if (slot === 'integration-temporal-pilot') return legacyPilotNames;
  if (slot === dispatchPlannerSlot) return dispatchPlannerOnlyNames;
  if (slot === transitionCloseSlot) return transitionCloseNames;
  return Object.entries(pilotNamesBySlot).find(([key]) => key === slot)?.[1];
}

export function pilotTap(names: readonly string[] = legacyPilotNames) {
  return ['TAP version 13', ...names.map((name, index) => `ok ${index + 1} - ${name.replaceAll('#', '\\#')}`),
    `1..${names.length}`, `# tests ${names.length}`, '# suites 0', `# pass ${names.length}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0', ''].join('\n');
}

type PilotReport = { label: string; log: string } & (
  { passes: true; directPassed: number; tests: number } | { passes: false; expectedError?: RegExp }
);

export function pilotReportsFor(slot: typeof pilotSlots[number]): PilotReport[] {
  const names = pilotNamesBySlot[slot];
  const other = slot === critiqueASlot || slot === critiqueBSlot ? dispatchPlannerOnlyNames[0]! : critiqueNames[0];
  const extra = 'G5 pilot resumes an approved dispatch after a worker restart';
  const base = pilotTap(names);
  const expanded = pilotTap([...names, extra]);
  const readiness = names.findIndex(name => name === '#450 pre-plan cancel times out when the worker never polls') + 1;
  const nested = (tap: string, name: string, direct: number) => tap
    .replace(/^ok 1 - /m, `    ok 1 - ${name.replaceAll('#', '\\#')}\n    1..1\nok 1 - `)
    .replace(`# tests ${direct}\n`, `# tests ${direct + 1}\n`)
    .replace(`# pass ${direct}\n`, `# pass ${direct + 1}\n`);

  return [
    { label: 'protected cases', log: base, passes: true, directPassed: names.length, tests: names.length },
    { label: 'protected cases with nested evidence', log: nested(base, 'export, attest, execution entry', names.length),
      passes: true, directPassed: names.length, tests: names.length + 1 },
    { label: 'protected cases plus an extra pass', log: expanded, passes: false,
      expectedError: new RegExp(`add '${extra}'.*raise minimum ${names.length} -> ${names.length + 1}`) },
    { label: 'other slot case replaces a protected name', log: pilotTap([other, ...names.slice(1)]), passes: false },
    ...names.filter(name => name.startsWith('#381 ') || name.startsWith('#383 ')).map(name => ({
      label: `extra case replaces ${name}`, log: pilotTap(names.map(candidate => candidate === name ? extra : candidate)), passes: false as const,
    })),
    { label: 'duplicate replaces a protected name', log: pilotTap([...names.slice(1), names[1]]), passes: false },
    { label: 'nested protected case cannot replace a direct case',
      log: nested(pilotTap([extra, ...names.slice(1)]), names[0], names.length), passes: false },
    { label: 'extra protected duplicate', log: pilotTap([...names, names[0]]), passes: false },
    { label: 'missing direct case', log: pilotTap(names.slice(1)), passes: false },
    ...(readiness ? [{
      label: 'failed readiness case',
      log: base.replace(`ok ${readiness} - `, `not ok ${readiness} - `)
        .replace(`# pass ${names.length}`, `# pass ${names.length - 1}`).replace('# fail 0', '# fail 1'),
      passes: false as const,
    }] : []),
    { label: 'failed direct case', log: base.replace(/^ok /m, 'not ok '), passes: false },
    { label: 'old plan', log: base.replace(`1..${names.length}\n`, `1..${names.length - 1}\n`), passes: false },
    { label: 'skip directive', log: base.replace(/^ok 1 - .*$/m, '$& # SKIP'), passes: false },
    { label: 'TODO directive', log: base.replace(/^ok 1 - .*$/m, '$& # TODO'), passes: false },
    ...['fail', 'skipped', 'todo', 'cancelled'].map(field => ({
      label: `nonzero ${field} summary`, log: base.replace(`# ${field} 0`, `# ${field} 1`), passes: false as const,
    })),
  ];
}
