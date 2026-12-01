import type { GoalArtifactIntake } from '../../src/persistence/commands.ts';

// These fixtures create Goals with no source artifacts.
const unused = (): never => { throw new Error('unexpected_fixture_artifact_io'); };
export const emptyGoalIntake: GoalArtifactIntake = {
  resolve: () => Promise.resolve([]), encryption: { seal: unused }, pool: { connect: unused, end: unused },
};
