import { realpathSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { isAbsolute, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const release = realpathSync(fileURLToPath(new URL('..', import.meta.url)));
registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context);
    if (resolved.url.startsWith('node:')) return resolved;
    if (!resolved.url.startsWith('file:')) throw new Error('BLOCKED dispatch_release_dependency');
    const path = relative(release, realpathSync(fileURLToPath(resolved.url)));
    if (isAbsolute(path) || path === '..' || path.startsWith('..' + sep)) throw new Error('BLOCKED dispatch_release_dependency');
    return resolved;
  },
});

// Use the shared preload so only the CLI main thread loads dispatch and planning services.
const { register } = await import('tsx/esm/api');
register();
await import('./g5-pilot-preload.ts');
