import { contextSchema, gateCommand, controllerEvent, evidenceSchema, hash, requestManifestSchema, resultManifestSchema,
  rosterDigest, selectRoster, unitExpectation } from './contract.ts';
import { pilotCasesForGate } from './temporal-pilot.ts';
import type { Context, Evidence, ResultManifest } from './contract.ts';

type Attempt = Context['controller'];
type AttemptId = Pick<Attempt, 'runId' | 'attempt'>;
type Gate = Context['policy']['roster'][number];
type Proof = ResultManifest['proofs'][number];

function sameAttempt(a: AttemptId, b: AttemptId): boolean {
  return a.runId === b.runId && a.attempt === b.attempt;
}

function verifyRun(expected: Attempt, observed: Evidence['controller'], repositoryId: number, event: string): void {
  if (!sameAttempt(expected, observed) || JSON.stringify(expected.workflow) !== JSON.stringify(observed.workflow) ||
      observed.repositoryId !== repositoryId || observed.event !== event ||
      observed.status !== 'completed' || observed.conclusion !== 'success') {
    throw new Error(`Invalid ${event} producer or latest run attempt`);
  }
}

function artifactContent(payload: Evidence['request'], expected: AttemptId): unknown {
  if (!sameAttempt(payload.artifact, expected) || hash(payload.text) !== payload.artifact.contentDigest) {
    throw new Error('Artifact producer or content digest mismatch');
  }
  return JSON.parse(payload.text);
}

export function requireObservation(observation: Proof['observation'], gate: Gate, command = gate.script,
  environment: 'guest' | 'host' = 'guest'): void {
  if (gate.kind !== observation.kind || command !== observation.script) {
    throw new Error(`Observation differs from policy for ${gate.slot}`);
  }
  if (observation.kind === 'check') {
    if (!observation.checkPassed || !observation.buildPassed) throw new Error('V2 must pass check and build');
  } else if (gate.kind === 'tap') {
    const unit = unitExpectation(gate);
    const conditionalPassed = observation.conditionalPassed ?? 0;
    if (unit && environment === 'guest' && conditionalPassed !== unit.conditionalCases.length) {
      throw new Error(`V2 unit observation is missing required guest passes for ${gate.slot}`);
    }
    const counted = observation.directPassed - conditionalPassed;
    if (counted > gate.minimum) {
      throw new Error(`Suite observation: raise ${gate.slot} minimum ${gate.minimum} -> ${counted}`);
    }
    if (unit) {
      const skipped = observation.skipped + conditionalPassed;
      if (skipped !== unit.skipped) {
        throw new Error(`V2 unit observation for ${gate.slot}: skipped ${unit.skipped} -> ${skipped}`);
      }
      if (observation.title !== gate.title || observation.minimum !== gate.minimum ||
          observation.suiteCount !== 0 || observation.suitePassed ||
          counted !== gate.minimum || conditionalPassed > unit.conditionalCases.length ||
          observation.tests !== observation.directPassed + observation.skipped ||
          observation.failed !== 0 || observation.todo !== 0 ||
          observation.requiredCase !== undefined || observation.requiredCases !== undefined) {
        throw new Error(`V2 unit observation did not satisfy the policy for ${gate.slot}`);
      }
      return;
    }
    const validSuite = pilotCasesForGate(gate)
      ? observation.suiteCount === 0 && !observation.suitePassed && observation.minimum === gate.minimum
      : observation.suiteCount === 1 && observation.suitePassed;
    if (observation.conditionalPassed !== undefined || observation.title !== gate.title || (observation.minimum !== undefined && observation.minimum !== gate.minimum) ||
        !validSuite || observation.directPassed !== gate.minimum || observation.tests < observation.directPassed ||
        observation.failed !== 0 || observation.skipped !== 0 || observation.todo !== 0 ||
        observation.requiredCase !== gate.requiredCase ||
        JSON.stringify(observation.requiredCases) !== JSON.stringify(gate.requiredCases)) {
      throw new Error(`Suite observation did not satisfy the policy for ${gate.slot}`);
    }
  }
}

function completeJobs(pages: Evidence['jobPages'], executor: AttemptId, expectedCount: number) {
  const pageCount = Math.max(1, Math.ceil(expectedCount / 100));
  if (pages.length !== pageCount) throw new Error('Incomplete executor job pagination');
  const jobs = new Map<number, Evidence['jobPages'][number]['jobs'][number]>();
  for (const [index, page] of pages.entries()) {
    const pageSize = Math.min(100, expectedCount - index * 100);
    if (!sameAttempt(page, executor) || page.page !== index + 1 ||
        page.totalCount !== expectedCount || page.jobs.length !== pageSize) {
      throw new Error('Executor job pages disagree with attempt or roster size');
    }
    for (const job of page.jobs) {
      if (jobs.has(job.id) || !sameAttempt(job, executor)) throw new Error('Duplicate or foreign executor job');
      jobs.set(job.id, job);
    }
  }
  return jobs;
}

/** Verify evidence collected by protected code from Git, events and authenticated APIs. */
export function verifyReceipt(trustedContext: unknown, collectedEvidence: unknown) {
  const context = contextSchema.parse(trustedContext);
  const evidence = evidenceSchema.parse(collectedEvidence);
  const { binding, policy } = context;
  const roster = selectRoster(policy, binding.scope);
  if (binding.policyVersion !== policy.version || binding.rosterDigest !== rosterDigest(roster) ||
      Object.keys(context.slots).length !== roster.length) {
    throw new Error('Active policy or roster differs from the request');
  }
  if (context.controller.runId === context.executor.runId || context.controller.workflow.id === context.executor.workflow.id ||
      context.controller.workflow.path === context.executor.workflow.path) {
    throw new Error('Controller and executor must be distinct producers');
  }
  verifyRun(context.controller, evidence.controller, binding.repositoryId, controllerEvent(binding.target));
  verifyRun(context.executor, evidence.executor, binding.repositoryId, 'workflow_run');

  const request = requestManifestSchema.parse(artifactContent(evidence.request, context.controller));
  if (!sameAttempt(request.controller, context.controller) ||
      JSON.stringify(request.binding) !== JSON.stringify(binding) ||
      rosterDigest(request.roster) !== binding.rosterDigest) {
    throw new Error('Controller request does not match the current PR and protected policy');
  }
  const result = resultManifestSchema.parse(artifactContent(evidence.result, context.executor));
  if (!sameAttempt(result.executor, context.executor) || result.nonce !== request.nonce ||
      JSON.stringify(result.controllerArtifact) !== JSON.stringify(evidence.request.artifact) ||
      evidence.request.artifact.artifactId === evidence.result.artifact.artifactId) {
    throw new Error('Executor result does not bind the exact controller request');
  }

  const jobs = completeJobs(evidence.jobPages, context.executor, roster.length);
  const proofs = new Map(result.proofs.map(proof => [proof.slot, proof]));
  if (result.proofs.length !== roster.length || proofs.size !== roster.length) {
    throw new Error('Executor proof count does not match the roster');
  }
  const verifiedJobs = roster.map(gate => {
    const proof = proofs.get(gate.slot);
    if (!proof) throw new Error(`Missing executor proof for ${gate.slot}`);
    const assignment = context.slots[gate.slot];
    if (!sameAttempt(proof, context.executor) || proof.measuredSha !== binding.candidateSha ||
        proof.gateVersion !== policy.gateVersion || proof.inputDigest !== evidence.request.artifact.contentDigest ||
        proof.jobId !== assignment?.jobId || proof.gateStep !== assignment.gateStep) {
      throw new Error(`Execution proof binding mismatch for ${gate.slot}`);
    }

    const job = jobs.get(proof.jobId);
    if (!job || job.status !== 'completed' || job.conclusion !== 'success') {
      throw new Error(`Missing, duplicate or unsuccessful job for ${gate.slot}`);
    }
    const steps = job.steps.filter(step => step.number === proof.gateStep);
    if (new Set(job.steps.map(step => step.number)).size !== job.steps.length ||
        steps.length !== 1 || steps[0]?.status !== 'completed' || steps[0].conclusion !== 'success') {
      throw new Error(`Mandatory gate step did not succeed for ${gate.slot}`);
    }
    if (!proof.executed || proof.exitCode !== 0 || proof.gateConclusion !== 'success') {
      throw new Error(`Gate did not execute successfully for ${gate.slot}`);
    }
    requireObservation(proof.observation, gate, gateCommand(gate, roster));
    jobs.delete(proof.jobId);
    return { slot: gate.slot, jobId: proof.jobId, gateStep: proof.gateStep };
  });

  return {
    binding,
    controllerArtifact: evidence.request.artifact,
    executorArtifact: evidence.result.artifact,
    verifiedJobs,
  };
}
