import type { BrainAdapter } from '../../src/brain/adapter.ts';
import type { CapabilityManifest } from '../../src/brain/port.ts';

type Search = Parameters<BrainAdapter['search']>;
export class ScriptedAdapter implements BrainAdapter {
  readonly calls: Search[] = [];

  constructor(readonly activatedManifest: CapabilityManifest, private readonly script: (...args: Search) => unknown) {}

  async search(...args: Search): Promise<Uint8Array> {
    this.calls.push(args);
    const reply = await this.script(...args);
    return reply instanceof Uint8Array ? reply : Buffer.from(JSON.stringify(reply));
  }
}
