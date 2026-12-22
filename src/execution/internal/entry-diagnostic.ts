type Code = 'G5_UNCLASSIFIED' | 'G5_SLOT_BUSY' | 'G5_SLOT_CANTOPEN' | 'G5_PUBLISH_PROOF_CONFLICT';
export type EntryFallback = 'request.read' | 'deployment.compose' | 'execution.submit';
type Stage = EntryFallback | 'authorize.resolve' | 'publish.reconcile' | 'lease.binding' | 'lease.worktree'
  | 'launch.start' | 'slots.claim' | 'slots.recordUnstarted' | 'inventory.write';
type SlotStage = 'slots.claim' | 'slots.recordUnstarted';
type Diagnostic = Readonly<{ code: Code; at: Stage }>;

const diagnostics = new WeakMap<object, Diagnostic>();

function slotCode(error: Error): Code {
  try {
    // node:sqlite exposes both fields as own data properties on its Error.
    if (Object.getOwnPropertyDescriptor(error, 'code')?.value === 'ERR_SQLITE_ERROR') {
      const errcode: unknown = Object.getOwnPropertyDescriptor(error, 'errcode')?.value;
      if (typeof errcode === 'number' && Number.isInteger(errcode)) {
        const primary = errcode & 0xff;
        if (primary === 5) return 'G5_SLOT_BUSY';
        if (primary === 14) return 'G5_SLOT_CANTOPEN';
      }
    }
  } catch { /* A thrown object may reject property inspection. */ }
  return 'G5_UNCLASSIFIED';
}

function label(error: unknown, at: Stage, classify: (error: Error) => Code = () => 'G5_UNCLASSIFIED'): Error {
  // Preserve control-flow exceptions and retain the first label as the error unwinds.
  const thrown = error instanceof Error ? error : new Error('execution_failure', { cause: error });
  if (!diagnostics.has(thrown)) diagnostics.set(thrown, Object.freeze({ code: classify(thrown), at }));
  return thrown;
}

export function withEntryStageSync<T>(at: Stage, work: () => T): T {
  try { return work(); } catch (error) { throw label(error, at); }
}

export async function withEntryStage<T>(at: Stage, work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch (error) { throw label(error, at); }
}

export function withSlotStage<T>(at: SlotStage, work: () => T): T {
  try { return work(); } catch (error) { throw label(error, at, slotCode); }
}

// The call site names this refusal. No field of the cause can select the code.
export function publishProofConflict(cause: unknown): Error {
  return label(new Error('publish_key_conflict', { cause }), 'publish.reconcile', () => 'G5_PUBLISH_PROOF_CONFLICT');
}

export function executionEntryDiagnostic(error: unknown, at: EntryFallback): Diagnostic {
  return diagnostics.get(error as object) ?? { code: 'G5_UNCLASSIFIED', at };
}
