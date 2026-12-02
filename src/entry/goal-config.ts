import type { Client } from '@temporalio/client';
import { deny } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { AuthenticatedIdentity } from '../persistence/principal-broker.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';

type GoalCliHost = {
  authenticate: () => Promise<AuthenticatedIdentity>;
  pool: ConnectionPool;
  journal: DenialAuthority;
  deployment: DeploymentPolicy;
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  authority?: CommandAuthority;
  client: Client;
  close?: () => Promise<void>;
};

let host: GoalCliHost | undefined;

// The deployment launcher owns Node startup options and registers the verifier and bindings before entry.
export function configureGoalCliHost(binding: GoalCliHost): void {
  if (host) return deny('goal_cli_host_already_configured');
  host = Object.freeze({ ...binding });
}

export function goalCliHost(): GoalCliHost | undefined {
  return host;
}
