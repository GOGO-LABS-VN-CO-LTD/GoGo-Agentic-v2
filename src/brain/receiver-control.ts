// #576 B1 (Astra case 8a). Dispatch-bound control channel between the ingress sender and the receiver.
// The search connection writes exactly one frame and half-closes, so a later ingress cancel or death has no wire event
// on it. The control connection keeps its write side open for the dispatch: after R commits and the mint window is
// timely, the receiver issues one fresh challenge that the still-live ingress must answer before any mint or forward.
// The control connection carries only fixed-size control frames (hello, challenge, answer); it has no search-frame
// capability, and the receiver never routes it to the search path (separate ALPN).
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { BrainIssuanceFailure } from './issuance-outcome.ts';
import { uuidBytes, uuidText } from './receiver-wire.ts';

export const controlAlpn = 'gogo-brain-control/1';
const version = 1;
const helloOpcode = 0x11;
const challengeOpcode = 0x12;
const answerOpcode = 0x13;
const uuid = 16;
const nonceBytes = 32;
// version, opcode, dispatch ID, claim ID.
export const controlHelloBytes = 2 + uuid + uuid;
// version, opcode, dispatch ID, reservation ID, nonce. The answer has the same layout with its own opcode.
export const controlChallengeBytes = 2 + uuid + uuid + nonceBytes;
const controlHelloTimeoutMs = 5_000;
const controlLifetimeMs = 300_000;
// The receiver waits this long, at most, for the dispatch's hello and then for the answer (each bounded by D).
const controlWaitMs = 2_000;
const controlReplyMs = 2_000;
// A closed or ambiguous dispatch keeps a socket-free tombstone this long so a late lookup sees why, then dropped.
const controlTombstoneMs = 60_000;

const unavailable = () => new BrainIssuanceFailure('unavailable');

// The control socket, typed structurally (the module dials and listens on nothing; the TLS socket comes from the caller).
export type ControlSocket = {
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  on(event: 'error', listener: () => void): unknown;
  once(event: 'end' | 'close', listener: () => void): unknown;
  write(data: Buffer, callback?: () => void): unknown;
  destroy(): unknown;
};

export function encodeControlHello(dispatchId: string, claimId: string): Buffer {
  return Buffer.concat([Buffer.from([version, helloOpcode]), uuidBytes(dispatchId), uuidBytes(claimId)]);
}

function decodeControlHello(raw: Buffer) {
  if (raw.length !== controlHelloBytes || raw[0] !== version || raw[1] !== helloOpcode) throw unavailable();
  return { dispatchId: uuidText(raw.subarray(2, 2 + uuid)), claimId: uuidText(raw.subarray(2 + uuid)) };
}

function challengeFrame(opcode: number, dispatchId: string, reservationId: string, nonce: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from([version, opcode]), uuidBytes(dispatchId), uuidBytes(reservationId), nonce]);
}

/**
 * Ingress side: the answer to a challenge for exactly this dispatch, or undefined for any other frame. The receiver
 * checks the reservation and nonce; the sender only refuses to vouch for another dispatch.
 */
export function answerControlChallenge(raw: Buffer, dispatchId: string): Buffer | undefined {
  if (raw.length !== controlChallengeBytes || raw[0] !== version || raw[1] !== challengeOpcode) return;
  if (!uuidBytes(dispatchId).equals(raw.subarray(2, 2 + uuid))) return;
  const answer = Buffer.from(raw);
  answer[1] = answerOpcode;
  return answer;
}

/**
 * Exact-size frames read in a fixed order from one control socket. Any byte past the last expected frame, or the
 * socket ending, closes the reader; nothing is buffered beyond one frame.
 */
export function controlFrames(socket: ControlSocket, sizes: readonly number[]) {
  const ready: Buffer[] = [];
  let pending: { resolve(frame: Buffer): void; reject(error: Error): void } | undefined;
  let buffer = Buffer.alloc(0);
  let index = 0;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    buffer.fill(0);
    for (const frame of ready.splice(0)) frame.fill(0);
    pending?.reject(unavailable());
    pending = undefined;
  };
  socket.on('data', (chunk: Buffer) => {
    try {
      if (closed || index >= sizes.length) {
        socket.destroy();
        return;
      }
      const joined = Buffer.concat([buffer, chunk]);
      buffer.fill(0);
      buffer = joined;
      while (index < sizes.length && buffer.length >= (sizes[index] ?? Infinity)) {
        const size = sizes[index++] ?? 0;
        const frame = Buffer.from(buffer.subarray(0, size));
        const rest = Buffer.from(buffer.subarray(size));
        buffer.fill(0);
        buffer = rest;
        if (pending) {
          const waiting = pending;
          pending = undefined;
          waiting.resolve(frame);
        } else ready.push(frame);
      }
      if (index >= sizes.length && buffer.length > 0) socket.destroy();
    } finally {
      chunk.fill(0);
    }
  });
  socket.once('end', close);
  socket.once('close', close);
  socket.on('error', close);
  return {
    next(signal: AbortSignal): Promise<Buffer> {
      const frame = ready.shift();
      if (frame) return Promise.resolve(frame);
      if (closed || pending || signal.aborted) return Promise.reject(unavailable());
      return new Promise((resolve, reject) => {
        const abort = () => {
          pending = undefined;
          reject(unavailable());
        };
        signal.addEventListener('abort', abort, { once: true });
        pending = {
          resolve: value => { signal.removeEventListener('abort', abort); resolve(value); },
          reject: error => { signal.removeEventListener('abort', abort); reject(error); },
        };
      });
    },
  };
}

export type ControlOutcome = 'proved' | 'missing' | 'closed' | 'mismatch' | 'ambiguous' | 'aborted';
export type ControlObservation = Readonly<{ dispatchId: string; outcome: ControlOutcome }>;
type Entry = {
  peer: string; claimId: string; socket: ControlSocket; frames: ReturnType<typeof controlFrames>;
  alive: AbortController; used: boolean;
};

/** Receiver side: one registry per listener, keyed by dispatch ID. */
export function createControlRegistry(now: () => number) {
  const entries = new Map<string, Entry | 'ambiguous' | 'closed'>();
  const watchers = new Map<string, Set<() => void>>();
  const notify = (dispatchId: string) => {
    for (const wake of watchers.get(dispatchId) ?? []) wake();
  };
  const tombstone = (dispatchId: string, value: 'ambiguous' | 'closed') => {
    setTimeout(() => {
      if (entries.get(dispatchId) === value) entries.delete(dispatchId);
    }, controlTombstoneMs).unref();
  };

  async function accept(socket: ControlSocket, peer: string): Promise<void> {
    const lifetime = AbortSignal.timeout(controlLifetimeMs);
    lifetime.addEventListener('abort', () => socket.destroy(), { once: true });
    // F-07: the listener allows half-open sockets, so the peer ending its write side leaves ours open. Any end, close
    // or error destroys the socket and keeps only a socket-free tombstone; listeners attach before the first await so
    // an EOF that arrives with the hello is never missed.
    let ended = false;
    const state: { registered?: { dispatchId: string; entry: Entry } } = {};
    const closed = () => {
      if (ended) return;
      ended = true;
      socket.destroy();
      if (!state.registered) return;
      const { dispatchId, entry } = state.registered;
      entry.alive.abort();
      if (entries.get(dispatchId) === entry) {
        entries.set(dispatchId, 'closed');
        tombstone(dispatchId, 'closed');
      }
      notify(dispatchId);
    };
    socket.once('end', closed);
    socket.once('close', closed);
    socket.on('error', closed);
    const frames = controlFrames(socket, [controlHelloBytes, controlChallengeBytes]);
    const hello = decodeControlHello(await frames.next(AbortSignal.timeout(controlHelloTimeoutMs)));
    const prior = entries.get(hello.dispatchId);
    if (prior !== undefined) {
      // Two control channels for one dispatch: neither can vouch for the call, both are closed.
      if (typeof prior !== 'string') prior.socket.destroy();
      entries.set(hello.dispatchId, 'ambiguous');
      tombstone(hello.dispatchId, 'ambiguous');
      socket.destroy();
      notify(hello.dispatchId);
      return;
    }
    if (ended) {
      // The peer sent its hello and ended in the same flight: the dispatch's control channel is already closed.
      entries.set(hello.dispatchId, 'closed');
      tombstone(hello.dispatchId, 'closed');
      notify(hello.dispatchId);
      return;
    }
    const entry: Entry = { peer, claimId: hello.claimId, socket, frames, alive: new AbortController(), used: false };
    state.registered = { dispatchId: hello.dispatchId, entry };
    entries.set(hello.dispatchId, entry);
    notify(hello.dispatchId);
  }

  async function lookup(dispatchId: string, signal: AbortSignal) {
    const present = entries.get(dispatchId);
    if (present !== undefined || signal.aborted) return present;
    return new Promise<Entry | 'ambiguous' | 'closed' | undefined>(resolve => {
      const set = watchers.get(dispatchId) ?? new Set<() => void>();
      watchers.set(dispatchId, set);
      const done = () => {
        set.delete(done);
        if (set.size === 0) watchers.delete(dispatchId);
        signal.removeEventListener('abort', done);
        resolve(entries.get(dispatchId));
      };
      set.add(done);
      signal.addEventListener('abort', done, { once: true });
    });
  }

  /**
   * One fresh, single-use challenge for this dispatch, answered by the control channel of the same ingress peer and
   * claim. Returns the channel's liveness signal on proof; every other outcome abandons the burned R.
   */
  async function prove(input: Readonly<{ dispatchId: string; claimId: string; peer: string; reservationId: string;
    deadline: number; signal: AbortSignal }>): Promise<{ outcome: ControlOutcome; alive?: AbortSignal }> {
    const { dispatchId, signal } = input;
    const bound = (ms: number) => AbortSignal.any([signal, AbortSignal.timeout(Math.max(1, Math.min(ms, input.deadline - now())))]);
    const found = await lookup(dispatchId, bound(controlWaitMs));
    if (signal.aborted) return { outcome: 'aborted' };
    if (found === undefined) return { outcome: 'missing' };
    if (found === 'ambiguous') return { outcome: 'ambiguous' };
    if (found === 'closed' || found.alive.signal.aborted) return { outcome: 'closed' };
    if (found.used || found.peer !== input.peer || found.claimId !== input.claimId) {
      found.socket.destroy();
      return { outcome: 'mismatch' };
    }
    found.used = true;
    const nonce = randomBytes(nonceBytes);
    const expected = challengeFrame(answerOpcode, dispatchId, input.reservationId, nonce);
    const replied = bound(controlReplyMs);
    try {
      found.socket.write(challengeFrame(challengeOpcode, dispatchId, input.reservationId, nonce));
      const answer = await found.frames.next(AbortSignal.any([replied, found.alive.signal]));
      try {
        if (!timingSafeEqual(answer, expected)) {
          found.socket.destroy();
          return { outcome: 'mismatch' };
        }
      } finally {
        answer.fill(0);
      }
    } catch {
      if (signal.aborted) return { outcome: 'aborted' };
      return { outcome: found.alive.signal.aborted ? 'closed' : 'missing' };
    } finally {
      nonce.fill(0);
      expected.fill(0);
    }
    if (found.alive.signal.aborted) return { outcome: 'closed' };
    return { outcome: 'proved', alive: found.alive.signal };
  }

  return { accept, prove, close: () => {
    for (const value of entries.values()) if (typeof value !== 'string') value.socket.destroy();
    entries.clear();
  } };
}
