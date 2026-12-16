import { mock } from 'node:test';

// Exercise opt-in registration without executing PostgreSQL or Temporal case bodies.
const registrationOnly = () => Promise.resolve();
mock.module(new URL('../integration/g5-pilot-dispatch.ts', import.meta.url), {
  namedExports: {
    g5PilotDispatchCase: registrationOnly,
    g5PilotAdmissionCase: registrationOnly,
    g5BudgetContinuityCase: registrationOnly,
  },
});

mock.module(new URL('../integration/g5-entry.ts', import.meta.url), {
  namedExports: { g5EntryDiagnosticCase: registrationOnly },
});

mock.module(new URL('../integration/g5-window-close.ts', import.meta.url), {
  namedExports: { g5WindowCloseCase: registrationOnly },
});
