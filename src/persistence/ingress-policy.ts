import { randomUUID } from 'node:crypto';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { GrantRef, Resource } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { TELEGRAM_CALLBACK_REGISTRY } from '../contracts/policy.ts';
import type { OperationId, PolicyRequest, RegistryRow } from '../contracts/policy.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { sameScope } from '../contracts/scope.ts';
import type { PolicyGate } from './policy.ts';
import { transactionIO } from './postgres.ts';

// Grant subject, purposes, resource kinds and order of every operation id. The versioned registry is a superset of
// OPERATION_REGISTRY that differs only in the approval class of its Telegram rows; PolicyGate.operation() owns the class.
export const operationRegistry: ReadonlyMap<string, RegistryRow> = new Map(
  TELEGRAM_CALLBACK_REGISTRY.map(row => [row.operationId, row]),
);

export type IngressPolicy = {
  gate: Pick<PolicyGate, 'authorize' | 'authorizeIn'> & Partial<Pick<PolicyGate, 'checkIn' | 'operation'>>;
  // This port returns a reference from configured authority. PolicyGate resolves and verifies it against PostgreSQL.
  grant: (context: TenantContext, request: Readonly<PolicyRequest>) => Promise<GrantRef | undefined>;
};

export function goalResource(path: GoalPath): Resource {
  return { scope: path.scope, kind: 'goal', resourceId: path.goalId };
}

export async function ingressRequest<Op extends OperationId | 'unregistered-command'>(
  policy: Pick<IngressPolicy, 'grant'>, context: TenantContext, operation: Op, resource: Resource, purpose: string,
  fields: Pick<PolicyRequest, 'expectedRevision' | 'approval'> & { correlationId?: string } = {}, exactGrant?: GrantRef,
): Promise<PolicyRequest & { operation: Op }> {
  const request = { version: 1 as const, operation, resource, purpose, ...fields,
    correlationId: fields.correlationId ?? randomUUID() };
  const row = operationRegistry.get(operation);
  if (row?.grantSubject !== 'caller' || (!row.sharedRead && !sameScope(context.principal.scope, resource.scope))) return request;
  const grant = GrantRefSchema.safeParse(exactGrant ?? await transactionIO(() => policy.grant(context, request))).data;
  return { ...request, ...(grant && { grant }) };
}
