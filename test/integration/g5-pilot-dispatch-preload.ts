import { isMainThread } from 'node:worker_threads';

// Temporal workers inherit CLI preloads. Only the CLI needs the fixture ports.
if (isMainThread) await import('./g5-pilot-dispatch.ts');
