import type { TestContext } from 'node:test';

export async function registerPublicationCases(t: TestContext, optedIn: boolean, group: 'publication' | 'reconcile' | 'legacy') {
  if (group !== 'publication') {
    for (const boundary of ['before_launch', 'running', 'probe_lost', 'publish_dispatched', 'stop_before_cancel'] as const) {
      await t.test('#289 G5 attempt cancellation via Owner CLI and worker entry: ' + boundary, {
        skip: !optedIn, timeout: 240_000,
      }, async t => {
        const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
        await g5PilotDispatchCase(t, false, false, boundary);
      });
    }
  }

  const { g5PilotAdmissionCase, g5PilotDispatchCase, g5PilotTelegramBindingCase, qualificationPublicationCases,
    slotBPublicationCases } = await import('./g5-pilot-dispatch.ts');
  if (group !== 'reconcile') {
    for (const boundary of slotBPublicationCases) {
      await t.test('#288 G5 publication via worker entry and Owner CLI: ' + boundary, {
        skip: !optedIn, timeout: 240_000,
      }, t => g5PilotDispatchCase(t, false, false, undefined, boundary));
    }
  }
  if (group !== 'publication') {
    await t.test('#411 builder usage survives execution worker death before settlement',
      { skip: !optedIn, timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'usage-crash'));
    await t.test('#384 G5 lost PR acknowledgement reconciles the original attempt',
      { skip: !optedIn, timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'lost-pull-ack'));
  }
  if (group !== 'reconcile') {
    await t.test('#415/A-03 publication requires a bound publisher',
      { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'expired', 'A-03'));
    await t.test('#415/A-06 publication evidence requires the independent reader',
      { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'post-push-successor', 'A-06'));
  }
  if (group === 'reconcile') {
    await t.test('#246/B1a concurrent reservations share one receipt; claim writers and late issues do not deadlock or outlive the window',
      { skip: !optedIn, timeout: 240_000 }, async child => {
        const { delegationConcurrentReservation } = await import('./g5-delegation.ts');
        await delegationConcurrentReservation(child);
      });
    await t.test('#246/B1b Goal driver activity reserves once after Duyệt and the Run press; replays stay awaiting_claim',
      { skip: !optedIn, timeout: 240_000 }, async child => {
        const { delegationGoalDriverRun } = await import('./g5-delegation.ts');
        await delegationGoalDriverRun(child);
      });
    await t.test('#246/B1b Goal driver activity reserves nothing for a stale approval or a revoked envelope',
      { skip: !optedIn, timeout: 240_000 }, async child => {
        const { delegationGoalDriverRevoke } = await import('./g5-delegation.ts');
        await delegationGoalDriverRevoke(child);
      });
  }
  if (group === 'reconcile') {
    // #575 F-06: the critique attestation matrix through the real gate and verifier, sharing one container.
    if (optedIn) t.after(async () => (await import('./critique-attestation.ts')).stopCritiqueWorld());
    const cases = [
      ['a NULL ticket cannot read a Goal with an open ticket', 'critiqueNullTicket'],
      ['Commands replays one approval and consume with the same command ID', 'critiqueCommandsReplay'],
      ['worker commissioning refuses a previously enrolled verifier key', 'critiqueVerifierFirst'],
      ['valid Telegram Duyệt consumes one verifier attestation', 'critiqueValidDuyet'],
      ['replay of the same receipt records once and consumes once', 'critiqueReplayOneConsume'],
      ['a rolled-back approval leaves the attestation unconsumed', 'critiqueRollback'],
      ['wrong ticket or decision is refused', 'critiqueWrongTicketOrDecision'],
      ['a changed plan is refused', 'critiquePlanChange'],
      ['a changed source row moves the evidence fence', 'critiqueSourceChange'],
      ['a revoked citation grant moves the evidence fence', 'critiqueGrantChange'],
      ['a changed verifier membership is refused', 'critiqueMembershipChange'],
      ['pin revoke, kill fence and expiry are refused', 'critiqueRevokeKillExpiry'],
      ['a non-independent verifier is not pinned or does not sign', 'critiqueNonIndependentVerifier'],
      ['a wrong purpose is never recorded', 'critiqueWrongPurpose'],
      ['the verifier reads only an exact open ticket and never its tokens', 'critiqueVerifierBoundToOpenTicket'],
      ['the CLI decision path is unchanged and cannot consume', 'critiqueCliRegression'],
      ['pin revoke and approval serialize on the pin row', 'critiqueRevokeRace'],
    ] as const;
    for (const [name, entry] of cases) {
      await t.test('#575 critique attestation: ' + name, { skip: !optedIn, timeout: 240_000 }, async () => {
        const module = await import('./critique-attestation.ts');
        await module[entry]();
      });
    }
  }
  if (group !== 'publication') {
    for (const conflict of ['run', 'topic'] as const) {
      await t.test('#351 G5 CLI Telegram binding and concurrent ' + conflict + ' conflict',
        { skip: !optedIn, timeout: 240_000 }, t => g5PilotTelegramBindingCase(t, conflict));
    }
  }
  if (group === 'reconcile') {
    await t.test('#506 P08 independent readback binds the original publication receipt',
      { skip: !optedIn, timeout: 240_000 }, async child => {
        const { g5P08ReadbackCase } = await import('./g5-entry.ts');
        await g5P08ReadbackCase(child);
      });
  }
  if (group !== 'publication') return;
  await t.test('#246/B1a enrolled envelope issues bound leaves; the builder-usage consumer enforces claim, lease, approval and Run',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationEnrollScope } = await import('./g5-delegation.ts');
      await delegationEnrollScope(child);
    });
  await t.test('#246/B1a reservations follow the pinned window and binding residual; renewals count against concurrency',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationTtlAndRenewal } = await import('./g5-delegation.ts');
      await delegationTtlAndRenewal(child);
    });
  await t.test('#246/B1a issuer key rotation, stale prepare, kill fence and revoke deny leaf reuse at the consumer',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationRevokeRace } = await import('./g5-delegation.ts');
      await delegationRevokeRace(child);
    });
  await t.test('#246/B3 v2 envelope issues one verification leaf per live claim; replay and concurrency return one receipt; v1 issues builder usage only',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationVerificationIssue } = await import('./g5-delegation-verification.ts');
      await delegationVerificationIssue(child);
    });
  await t.test('#246/B3 wrong purpose pin, self-verifying builder, stale or killed epoch, closed prep window or revoked envelope issue no verification leaf',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationVerificationDenied } = await import('./g5-delegation-verification.ts');
      await delegationVerificationDenied(child);
    });
  await t.test('#246/B3 delegated verification opens the publish guard only for the live leaf, exact Run and SHA; the Owner-signed path refuses it',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { delegationVerificationPublish } = await import('./g5-delegation-verification.ts');
      await delegationVerificationPublish(child);
    });
  await t.test('#443/A1 provisioning login cannot write verifier receipts',
    { skip: !optedIn, timeout: 120_000 }, async child => {
      const { verificationWritePermissions } = await import('./g5-verifier-authority.ts');
      await verificationWritePermissions(child);
    });
  await t.test('#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
    { skip: !optedIn, timeout: 120_000 }, async child => {
      const { verificationProofBinding } = await import('./g5-verifier-authority.ts');
      await verificationProofBinding(child);
    });
  await t.test('#443/A1 verifier ingest serializes with production revoke',
    { skip: !optedIn, timeout: 120_000 }, async child => {
      const { verificationRevokeRace } = await import('./g5-verifier-authority.ts');
      await verificationRevokeRace(child);
    });
  await t.test('#504 P06 saved work binds P07 publication input',
    { skip: !optedIn, timeout: 720_000 }, async child => {
      for (const mode of qualificationPublicationCases) {
        await child.test(mode, { timeout: 240_000 }, scenario => g5PilotDispatchCase(scenario, false, false, undefined, mode));
      }
    });
}
