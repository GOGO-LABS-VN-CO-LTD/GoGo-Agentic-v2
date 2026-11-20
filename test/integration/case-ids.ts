import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { Organization, PersonalDomain, Product, Scope, Subject, Workspace } from '../../src/contracts/scope.ts';

export function fixtureIds(caseName?: string) {
  const prefix = caseName ? 'it-' + sha256(caseName).slice(0, 12) + '-' : '';
  const id = (name: string) => prefix + name;
  function scope(base: Product): Product;
  function scope(base: Workspace): Workspace;
  function scope(base: Organization): Organization;
  function scope(base: PersonalDomain): PersonalDomain;
  function scope(base: Scope): Scope {
    return base.kind === 'organization'
      ? { ...base, organizationId: id(base.organizationId) }
      : { ...base, personalDomainId: id(base.personalDomainId) };
  }
  const subject = ({ actorId, principalId }: Subject): Subject => ({ actorId: id(actorId), principalId: id(principalId) });
  return { id, scope, subject };
}

export type IntegrationCaseRunner<Fixture> = (name: string, run: (t: TestContext, fixture: Fixture) => Promise<void>) => Promise<void>;
