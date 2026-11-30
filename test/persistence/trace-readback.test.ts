import assert from 'node:assert/strict';
import test from 'node:test';
import { ZodError } from 'zod';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { readTrace } from '../../src/persistence/trace-readback.ts';
import { gogo, owner, session } from '../contracts/fixtures.ts';

void test('readTrace rejects an empty environment ID before grant lookup or authorization', async () => {
  const context = createTrustedAdapter(() => session(owner, gogo, 'owner'))(null);
  let grantCalls = 0;
  let authorizeCalls = 0;
  const unexpectedAuthorization = () => {
    authorizeCalls++;
    throw new Error('unexpected policy authorization');
  };
  const policy: IngressPolicy = {
    grant() {
      grantCalls++;
      throw new Error('unexpected policy grant lookup');
    },
    gate: { authorize: unexpectedAuthorization, authorizeIn: unexpectedAuthorization },
  };

  await assert.rejects(readTrace(policy, context, '', { scope: gogo, goalId: 'trace-goal' }, 'trace-lookup'),
    error => error instanceof ZodError);
  assert.deepEqual({ grantCalls, authorizeCalls }, { grantCalls: 0, authorizeCalls: 0 });
});
