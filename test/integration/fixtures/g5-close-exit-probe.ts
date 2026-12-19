import assert from 'node:assert/strict';
import type { ChildProcess } from 'node:child_process';
import type { TestContext } from 'node:test';

export const closeExitPreload = 'test/integration/fixtures/g5-close-early-exit-preload.ts';

export function closeExitProbe(t: TestContext, code: 71 | 72, sentinel: string) {
  let exitedAt: number | undefined;
  return {
    preload: ['--import', './' + closeExitPreload],
    observe(this: void, child: ChildProcess) {
      child.once('exit', () => { exitedAt = performance.now(); });
    },
    async rejects(caller: Promise<unknown>) {
      await assert.rejects(caller, (error: unknown) => {
        const returnedAt = performance.now();
        assert.ok(exitedAt !== undefined, 'caller rejected before the child exit event');
        const elapsed = returnedAt - exitedAt;
        assert.ok(error instanceof Error);
        const { code: actualCode, stderr } = error as NodeJS.ErrnoException & { stderr?: string };
        const hasSentinel = stderr?.split(/\r?\n/u).includes(sentinel);
        t.diagnostic(`#509 child exit → caller rejection: ${elapsed.toFixed(1)} ms, code=${actualCode}, sentinel=${hasSentinel ? sentinel : 'missing'}, error=${error.name}`);
        assert.equal(actualCode, code, error.message);
        assert.ok(hasSentinel, 'child stderr lost the exit sentinel');
        assert.ok(elapsed <= 1_000, `caller took ${elapsed.toFixed(1)} ms after child exit`);
        return true;
      });
    },
  };
}
