// Fixture for test/brain/brain-real-imports.test.ts: a module that reaches a Temporal package with
// a native bridge. The import guard must refuse to load it.
import { MockActivityEnvironment } from '@temporalio/testing';

export const environment = MockActivityEnvironment;
