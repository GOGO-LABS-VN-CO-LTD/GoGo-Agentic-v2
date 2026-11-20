import { readFileSync } from 'node:fs';

export const codexSample = readFileSync(new URL('../fixtures/codex-0.167.2-exec-json-sample.jsonl', import.meta.url), 'utf8');

export function codexReply(proposal: unknown): string {
  return codexSample.replace('"OK"', () => JSON.stringify(JSON.stringify(proposal)));
}
