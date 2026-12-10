// Node prunes test() parents before they can register t.test() children. Include the
// roster suite in the native filter, then narrow its direct cases at registration.
import { beforeEach } from 'node:test';

export function namePattern(input: string): RegExp {
  const literal = /^\/(.*)\/([a-z]*)$/.exec(input);
  return new RegExp(literal?.[1] ?? input, literal?.[2]);
}

const { PATTERN, SUITE } = process.env;
if (import.meta.main && (!PATTERN || !SUITE)) throw new Error('Filtered dispatch requires a pattern and suite');
if (PATTERN && SUITE) {
  const pattern = namePattern(PATTERN);
  if (import.meta.main) {
    const suite = SUITE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // NODE_OPTIONS accepts double-quoted arguments with escaped quotes and backslashes.
    const quote = (arg: string) => '"' + arg.replace(/["\\]/g, '\\$&') + '"';
    console.log([`--test-name-pattern=${PATTERN}`, `--test-name-pattern=^${suite}$`, `--import=${import.meta.url}`].map(quote).join(' '));
  } else if (process.env.NODE_TEST_CONTEXT === 'child-v8') {
    beforeEach(t => {
      if (!('test' in t) || t.fullName !== SUITE || SUITE.match(pattern)) return;
      t.test = new Proxy(t.test, {
        apply(register, context: typeof t, args: unknown[]): unknown {
          const name = args[0];
          if (typeof name === 'string' && !name.match(pattern) && !`${SUITE} ${name}`.match(pattern)) return Promise.resolve();
          return Reflect.apply(register, context, args);
        },
      });
    });
  }
}
