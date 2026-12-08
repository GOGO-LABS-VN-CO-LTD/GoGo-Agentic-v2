import { pathToFileURL } from 'node:url';
import { isMainThread } from 'node:worker_threads';

// Temporal workflow threads inherit --import flags. Dispatch services belong to the CLI.
if (isMainThread) {
  const preload = process.env.G5_DISPATCH_PRELOAD;
  if (!preload) throw new Error('dispatch_preload_required');
  await import(pathToFileURL(preload).href);
  const services = process.env.G5_DISPATCH_SERVICES;
  if (services) await import(pathToFileURL(services).href);
}
