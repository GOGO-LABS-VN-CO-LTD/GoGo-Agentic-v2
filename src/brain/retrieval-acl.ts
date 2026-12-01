import type { Candidate } from './adapter.ts';
import type { CitedHit } from './port.ts';

export type RetrievalCandidate = Candidate | { kind: 'unverified' };

const capacity = 64;
const ttlMs = 30_000;
export type RerankObserver = (locatorDigests: readonly string[]) => void;

export class RetrievalCandidateCache {
  #entries = new Map<string, { candidates: readonly RetrievalCandidate[]; expiresAt: number }>();

  read(key: string, now: number): readonly RetrievalCandidate[] | undefined {
    const entry = this.#entries.get(key);
    if (!entry) return;
    if (entry.expiresAt > now) return entry.candidates;
    this.#entries.delete(key);
  }

  store(key: string, candidates: readonly RetrievalCandidate[], now: number): void {
    this.#entries.delete(key);
    if (this.#entries.size >= capacity) {
      const oldest = this.#entries.keys().next().value;
      if (oldest !== undefined) this.#entries.delete(oldest);
    }
    this.#entries.set(key, { candidates, expiresAt: now + ttlMs });
  }
}

export function rerankAuthorized<T extends Pick<CitedHit, 'score'>>(
  hits: { locatorDigest: string; value: T }[], observe?: RerankObserver,
): T[] {
  observe?.(hits.map(hit => hit.locatorDigest));
  // Stable sort preserves the provider order for equal scores.
  return hits.sort((left, right) => (right.value.score ?? 0) - (left.value.score ?? 0)).map(hit => hit.value);
}
