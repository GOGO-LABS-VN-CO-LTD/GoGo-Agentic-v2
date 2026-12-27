import type { CogneeIngressTransport } from '../ingress.ts';
import type { BrainRoutes } from '../activity.ts';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../contracts/digests.ts';
import { digest, id, revision } from '../../contracts/scope.ts';
import { takePrivateForward } from '../issuance.ts';
import { BrainIssuanceFailure } from '../issuance-outcome.ts';
import { BindingSchema, CandidateSchema, CredentialSchema, RecallReplySchema, RetrieveReplySchema } from '../adapter.ts';
import type { BrainAdapter } from '../adapter.ts';
import { MemoryKey } from '../call.ts';
import type { createActivityBrainCalls } from '../gateway.ts';
import { CapabilityManifestSchema, EvidenceQuerySchema } from '../port.ts';
import { openSealedResult, sealedResultCap, searchBodyBytes } from '../receiver-wire.ts';
import type { CapabilityManifest, Failure } from '../port.ts';

const Mode = z.enum(['CHUNKS', 'CHUNKS_LEXICAL']);
const Uuid = z.uuid();
const ObjectField = z.record(z.string(), z.unknown());
const OpenApi = ObjectField;
export const COGNEE_RELEASE = '1.6.10';
const Chunk = z.strictObject({
  id: Uuid,
  created_at: z.number(),
  updated_at: z.number(),
  ontology_valid: z.boolean(),
  ontology_uri: z.string().nullable(),
  version: z.number(),
  topological_rank: z.number(),
  type: z.string(),
  belongs_to_set: z.array(z.unknown()),
  source_pipeline: ObjectField.nullable(),
  source_task: ObjectField.nullable(),
  source_node_set: ObjectField.nullable(),
  source_user: ObjectField.nullable(),
  source_content_hash: z.string().nullable(),
  feedback_weight: z.number(),
  importance_weight: z.number(),
  text: z.string(),
  document_id: Uuid,
  document_name: z.string(),
  chunk_index: z.number(),
  source_chunk_id: z.string().nullable(),
  external_metadata: ObjectField.nullable(),
  score: z.number(),
});
// CHUNKS_LEXICAL returns the stored DocumentChunk graph node, not the vector payload: no score
// and no source_chunk_id, plus the chunker fields (observed live on the pinned release, 2026-11-21).
const LexicalChunk = z.strictObject({
  id: Uuid,
  name: z.string(),
  // The lexical retriever only loads graph nodes whose type is DocumentChunk (R69-F-03).
  type: z.literal('DocumentChunk'),
  created_at: z.number(),
  updated_at: z.number(),
  ontology_valid: z.boolean(),
  ontology_uri: z.string().nullable(),
  version: z.number(),
  topological_rank: z.number(),
  metadata: z.strictObject({ index_fields: z.array(z.string()) }),
  belongs_to_set: z.array(z.unknown()).nullable(),
  source_pipeline: z.string().nullable(),
  source_task: z.string().nullable(),
  source_node_set: z.null(),
  source_user: z.string().nullable(),
  source_content_hash: z.string().nullable(),
  feedback_weight: z.number(),
  importance_weight: z.number(),
  text: z.string(),
  chunk_size: z.number(),
  chunk_index: z.number(),
  cut_type: z.string(),
  content_hash: z.string(),
  max_chunk_tokens: z.number(),
  chunker_id: z.string(),
  document_id: Uuid,
  document_name: z.string(),
  external_metadata: z.null(),
  truth_alignment: z.null(),
  truth_epoch: z.null(),
});
const searchGroups = <T extends z.ZodType>(chunk: T) => z.array(z.strictObject({
  dataset_id: Uuid,
  dataset_name: z.string(),
  dataset_tenant_id: Uuid.nullable(),
  search_result: z.array(chunk).max(64),
}));
// Response observed from the pinned release for CHUNKS search.
export const CogneeSearchResponseSchema = searchGroups(Chunk);
export const CogneeLexicalSearchResponseSchema = searchGroups(LexicalChunk);
// Each retrieval mode has its own pinned envelope; a lexical-shaped hit never passes as CHUNKS.
export function cogneeSearchResponse(mode: z.infer<typeof Mode>) {
  return mode === 'CHUNKS_LEXICAL' ? CogneeLexicalSearchResponseSchema : CogneeSearchResponseSchema;
}
const SearchInput = z.strictObject({
  operation: z.enum(['retrieve', 'recall']), query: EvidenceQuerySchema, endpoint: BindingSchema.shape.endpoint,
  datasetId: z.string(), credential: z.unknown(), deadline: z.int().positive(),
  maxResponseBytes: BindingSchema.shape.limits.shape.responseBytes,
});
const Registration = CandidateSchema.omit({ score: true }).extend({ memory: MemoryKey.optional() });

const Config = z.strictObject({
  endpoint: BindingSchema.shape.endpoint, datasetId: Uuid,
  generation: CapabilityManifestSchema.shape.generation,
  openApiDigest: digest, modes: z.array(Mode).max(2),
  attestation: z.strictObject({
    endpoint: BindingSchema.shape.endpoint, datasetId: Uuid,
    generation: CapabilityManifestSchema.shape.generation, openApiDigest: digest,
    anonymous: z.literal(401), foreign: z.union([z.literal(403), z.literal(404)]),
    authorized: z.literal(true), expiresAt: z.int().positive(),
  }),
});

type RegisteredChunk = (key: Readonly<{
  datasetId: string;
  chunkId: string;
  documentId: string;
  chunkIndex: number;
  passageDigest: string;
}>) => unknown;
type Activation = { kind: 'ok'; adapter: BrainAdapter } | { kind: Failure };

function field(value: unknown, key: string): unknown {
  return ObjectField.safeParse(value).data?.[key];
}

function discover(spec: unknown, allow: readonly z.infer<typeof Mode>[]) {
  const route = field(field(field(spec, 'paths'), '/api/v1/search'), 'post');
  const definition = field(field(field(field(route, 'requestBody'), 'content'), 'application/json'), 'schema');
  const ref = z.string().regex(/^#\/components\/schemas\/[\w.-]+$/).safeParse(field(definition, '$ref')).data;
  const schema = ref ? field(field(field(spec, 'components'), 'schemas'), ref.split('/').at(-1) ?? '') : definition;
  const properties = field(schema, 'properties');
  const hasSearchFields = ['datasetIds', 'searchType', 'query', 'topK']
    .every(name => field(properties, name) !== undefined);
  const security = field(route, 'security') ?? field(spec, 'security');
  const auth = field(field(field(spec, 'components'), 'securitySchemes'), 'BearerAuth');
  const schemes = z.array(z.record(z.string(), z.array(z.string()))).min(1).safeParse(security).data;
  if (!hasSearchFields || field(field(spec, 'info'), 'version') !== '1.0.0'
    || field(auth, 'type') !== 'http' || field(auth, 'scheme') !== 'bearer'
    || !schemes?.every(entry => Object.keys(entry).length > 0)
    || !schemes.some(entry => Object.keys(entry).length === 1 && Object.hasOwn(entry, 'BearerAuth'))) return;

  const modeSchema = field(properties, 'searchType');
  // Some OpenAPI generators expose a plain string. Such a schema cannot establish
  // enum support. Gate 0 must capture an explicit contract before activating it.
  const modeRef = z.string().regex(/^#\/components\/schemas\/[\w.-]+$/).safeParse(field(modeSchema, '$ref')).data;
  const modes = z.array(z.string()).safeParse(field(modeRef
    ? field(field(field(spec, 'components'), 'schemas'), modeRef.split('/').at(-1) ?? '') : modeSchema, 'enum')).data;
  const ids = field(properties, 'datasetIds');
  const array = field(ids, 'type') === 'array' ? ids
    : z.array(ObjectField).safeParse(field(ids, 'anyOf')).data?.find(option => option.type === 'array');
  if (field(field(array, 'items'), 'format') !== 'uuid') return;
  const enabled = [...new Set(allow)].filter(mode => modes?.includes(mode));
  if (enabled.length) return enabled;
}

class ResponseLimit extends Error {}

async function readBytes(response: Response, maximum: number, signal: AbortSignal): Promise<Buffer> {
  const reader = response.body?.getReader();
  if (!reader) throw new SyntaxError();
  const bytes = [];
  let size = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > maximum) throw new ResponseLimit();
      bytes.push(part.value);
    }
    return Buffer.concat(bytes, size);
  } finally {
    void reader.cancel().catch(() => undefined);
  }
}

function parseJson(body: Buffer): JsonBody {
  try {
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
    return { value, body };
  } catch {
    throw new SyntaxError();
  }
}

async function readJson(response: Response, maximum: number, signal: AbortSignal): Promise<JsonBody> {
  return parseJson(await readBytes(response, maximum, signal));
}

export type SealedSearch = Readonly<{ body: Buffer; mode: string; deadline: number; maxResponseBytes: number }>;
// #576 B1: a result from the receiver path is sealed with the E receipt. Nothing of it is parsed, cached or used
// unless the receipt binds a timely E to the request bytes this adapter sent, the result bytes it received, the
// mode and a deadline no later than the caller's. A missing or inconsistent receipt discards the result.
export function openSealedSearch(bytes: Uint8Array, sealed: SealedSearch): JsonBody | Failure {
  let opened: ReturnType<typeof openSealedResult>;
  try {
    opened = openSealedResult(bytes);
  } catch {
    return 'unavailable';
  }
  const { receipt, result } = opened;
  if (receipt.requestDigest !== sha256(sealed.body) || receipt.searchMode !== sealed.mode
    || receipt.resultDigest !== sha256(result)) return 'unavailable';
  if (receipt.deadline > sealed.deadline || !(receipt.executedUpper < receipt.deadline)) return 'timeout';
  if (result.byteLength > sealed.maxResponseBytes) return 'invalid';
  // The result is a view of `bytes`, which the caller wipes: parse an owned copy.
  return parseJson(Buffer.from(result));
}

async function readSealed(response: Response, sealed: SealedSearch, signal: AbortSignal): Promise<JsonBody | Failure> {
  const bytes = await readBytes(response, sealedResultCap, signal);
  try {
    return openSealedSearch(bytes, sealed);
  } finally {
    bytes.fill(0);
  }
}

const endpointPath = (endpoint: string, path: string) => endpoint.replace(/\/$/, '') + path;
function httpFailure(status: number): Failure {
  if ([401, 403, 404].includes(status)) return 'denied';
  if (status === 422 || status === 400) return 'invalid';
  if (status === 429) return 'rate_limited';
  if (status === 408 || status === 504) return 'timeout';
  return 'unavailable';
}

export type JsonBody = { value: unknown; body: Buffer };
type VerifySearch = ReturnType<typeof createActivityBrainCalls>['verifySearchAuthorization'];
type Search = BrainAdapter['search'];

export type { CogneeIngressTransport } from '../ingress.ts';

export async function activateCognee(input: unknown, registered: RegisteredChunk, deadline: number,
  caller: AbortSignal, verifySearchAuthorization: VerifySearch, ingress?: CogneeIngressTransport): Promise<Activation> {
  const config = Config.safeParse(input).data;
  if (!config) return { kind: 'unsupported' };
  const { attestation, endpoint, datasetId, generation, openApiDigest } = config;
  if (attestation.endpoint !== endpoint || attestation.datasetId !== datasetId
    || attestation.generation !== generation || attestation.openApiDigest !== openApiDigest
    || attestation.expiresAt <= Date.now()) return { kind: 'unsupported' };
  if (caller.aborted) return { kind: 'cancelled' };
  if (deadline <= Date.now()) return { kind: 'timeout' };
  const signal = AbortSignal.any([caller, AbortSignal.timeout(Math.max(0, Math.min(120_000, deadline - Date.now())))]);
  try {
    const url = endpointPath(endpoint, '/openapi.json');
    const response = await (ingress ? ingress.openApi(new URL(url), signal) : fetch(url, { signal, redirect: 'error' }));
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      return { kind: 'unavailable' };
    }
    const decoded = await readJson(response, 1_048_576, signal);
    const spec = OpenApi.safeParse(decoded.value);
    const enabledModes = spec.success && sha256(decoded.body) === openApiDigest && discover(spec.data, config.modes);
    if (!enabledModes) return { kind: 'unsupported' };
    signal.throwIfAborted();
    const manifest = CapabilityManifestSchema.parse({
      version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1.0.0', generation,
      restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
      retrievalOnlyModes: enabledModes, operations: ['retrieve', 'recall'],
    });
    return { kind: 'ok', adapter: Object.freeze({
      get activatedManifest() {
        return CapabilityManifestSchema.parse(attestation.expiresAt > Date.now()
          ? manifest : { ...manifest, restrictedSearch: false });
      },
      search: buildSearch(config, manifest, registered, verifySearchAuthorization, ingress),
    }) };
  } catch {
    return { kind: caller.aborted ? 'cancelled' : signal.aborted ? 'timeout' : 'unavailable' };
  }
}

function buildSearch(config: z.infer<typeof Config>, manifest: CapabilityManifest,
  registered: RegisteredChunk, verifySearchAuthorization: VerifySearch,
  ingress?: CogneeIngressTransport): Search {
  return async (request, caller) => {
    const schema = request.operation === 'recall' ? RecallReplySchema : RetrieveReplySchema;
    const encode = (reply: object) => Buffer.from(JSON.stringify(schema.parse({
      manifest, usage: { status: 'unknown' }, ...reply,
    })));
    const fail = (kind: Failure) => encode({ kind });
    const parsed = SearchInput.safeParse(request);
    if (!parsed.success) return fail('invalid');
    const { mode, limit, text } = parsed.data.query;
    if (!manifest.operations.includes(request.operation) || !manifest.retrievalOnlyModes.includes(mode)
      || request.endpoint !== config.endpoint || request.datasetId !== config.datasetId
      || config.attestation.expiresAt <= Date.now()) return fail('unsupported');
    const credential = CredentialSchema.safeParse(request.credential).data;
    if (!credential || !/^[\w.-]+$/.test(credential.secret)) return fail('unavailable');
    if (caller.aborted) return fail('cancelled');
    const remaining = Math.min(request.deadline, config.attestation.expiresAt) - Date.now();
    if (remaining <= 0) return fail('timeout');
    const signal = AbortSignal.any([caller, AbortSignal.timeout(Math.min(120_000, remaining))]);
    try {
      if (!await verifySearchAuthorization(request, caller, manifest)) return fail('denied');
      signal.throwIfAborted();
      if (Date.now() >= Math.min(request.deadline, config.attestation.expiresAt)) return fail('timeout');
      const material = takePrivateForward(request);
      const bearer = 'Bearer ' + credential.secret;
      const body = { datasetIds: [config.datasetId] as [string], searchType: mode, query: text, topK: limit };
      let response: Response;
      let sealed: SealedSearch | undefined;
      if (material) {
        try {
          if (!ingress) return fail('denied');
          const searchType = Mode.safeParse(mode).data;
          if (!searchType) return fail('unsupported');
          sealed = { mode, deadline: request.deadline, maxResponseBytes: request.maxResponseBytes,
            body: searchBodyBytes({ datasetIds: body.datasetIds, searchType, queryText: text, topK: limit }) };
          response = await ingress.search({
            origin: new URL(config.endpoint).origin, method: 'POST', path: '/api/v1/search', deadline: request.deadline,
            correlationId: material.correlationId, invocationDigest: material.invocationDigest,
            body: { datasetIds: body.datasetIds, searchType: mode, queryText: text, topK: limit },
          }, material.handle, bearer, signal);
        } finally {
          material.handle.fill(0);
        }
      } else {
        if (ingress) return fail('denied');
        response = await fetch(endpointPath(config.endpoint, '/api/v1/search'), {
          method: 'POST', redirect: 'error', signal,
          headers: { authorization: bearer, 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
      }
      if (!response.ok) {
        void response.body?.cancel().catch(() => undefined);
        return fail(httpFailure(response.status));
      }
      const read = sealed ? await readSealed(response, sealed, signal) : await readJson(response, request.maxResponseBytes, signal);
      if (typeof read === 'string') return fail(read);
      const raw = read;
      signal.throwIfAborted();
      const modeSchema = Mode.safeParse(mode).data;
      if (!modeSchema) return fail('unsupported');
      const result = cogneeSearchResponse(modeSchema).max(1).safeParse(raw.value);
      if (!result.success) return fail('invalid');
      const group = result.data[0];
      if (group && group.dataset_id !== config.datasetId) return fail('denied');
      const hits = group?.search_result ?? [];
      if (hits.length > limit) return fail('invalid');
      const candidates = hits.map(hit => {
        const passageDigest = sha256(Buffer.from(hit.text));
        const mapped = Registration.safeParse(registered({
          datasetId: config.datasetId, chunkId: hit.id, documentId: hit.document_id,
          chunkIndex: hit.chunk_index, passageDigest,
        })).data;
        const memory = request.operation === 'recall' ? mapped?.memory : undefined;
        if (mapped?.span.digest === passageDigest && (request.operation === 'recall' ? memory : !mapped.memory)) {
          const { locatorDigest, sourceRevision, span } = mapped;
          return {
            locatorDigest, sourceRevision, span, ...(memory ? { memory } : {}),
            ...('score' in hit ? { score: hit.score } : {}),
          };
        }
        // An unmapped hit must count as unverified, including in mixed results.
        return { kind: 'unverified' };
      });
      signal.throwIfAborted();
      const normalized = encode({ kind: 'ok', complete: true, candidates });
      return normalized.byteLength <= request.maxResponseBytes ? normalized : fail('invalid');
    } catch (error) {
      if (caller.aborted) return fail('cancelled');
      if (signal.aborted) return fail('timeout');
      if (error instanceof BrainIssuanceFailure) return fail(error.kind);
      if (error instanceof ResponseLimit || error instanceof SyntaxError) {
        return fail('invalid');
      }
      return fail('unavailable');
    }
  };
}

const endpoint = BindingSchema.shape.endpoint.refine(value => {
  const url = new URL(value);
  return (url.protocol === 'http:' || url.protocol === 'https:') && url.pathname === '/';
});
const ProbePin = z.strictObject({
  providerInstance: id, endpointId: id, endpoint, datasetId: z.uuid(), generation: revision,
  openApiDigest: digest, imageDigest: digest, audience: z.string().min(1),
  anonymous: z.literal(401), foreign: z.union([z.literal(403), z.literal(404)]),
  authorized: z.literal(true), marker: id, attestedSubject: z.uuid(),
  expiresAt: z.int().positive(), limits: BindingSchema.shape.limits.omit({ attempts: true }),
});

export function createCogneeBrainRoutes(config: {
  pins: readonly z.input<typeof ProbePin>[];
  imageDigest: string;
  audience: string;
  ingress?: CogneeIngressTransport;
  now?: () => number;
}): BrainRoutes {
  const ingress = config.ingress;
  if (typeof ingress?.openApi !== 'function' || typeof ingress.search !== 'function') {
    throw new Error('brain_ingress_unavailable');
  }
  const now = config.now ?? Date.now;
  const image = digest.parse(config.imageDigest);
  const audience = ProbePin.shape.audience.parse(config.audience);
  const pins = config.pins.map(pin => ProbePin.parse(pin));
  return async (calls, resolveBound, verifySearchAuthorization, signal) => {
    const keys = new Set<string>();
    const resolved = await Promise.all(calls.map(async call => {
      const bound = await resolveBound(call, signal);
      const registry = bound?.registry;
      if (!bound || !registry) throw new Error('brain_route_unavailable');
      const { request, execution } = bound;
      const matches = pins.filter(pin => pin.imageDigest === image && pin.audience === audience
          && pin.providerInstance === registry.providerInstance && pin.endpointId === registry.endpointId
          && pin.generation === bound.generation && pin.datasetId === registry.datasetId
          && pin.openApiDigest === registry.openApiDigest);
      const pin = matches[0];
      if (!pin || matches.length !== 1) throw new Error('brain_route_pin_unavailable');
      const expiresAt = Math.min(pin.expiresAt, registry.attestationExpiresAt);
      if (expiresAt <= now() || request.deadline <= now()) throw new Error('brain_route_expired');
      const key = canonicalDigest([execution.path.scope, request.brainScope, request.brain]);
      if (keys.has(key)) throw new Error('duplicate_brain_binding');
      keys.add(key);
      const chunks = new Map(registry.registrations.map(({ key, sourceRevision, source, span }) =>
        [canonicalDigest(key), Object.freeze({ locatorDigest: source.locatorDigest, sourceRevision, span: Object.freeze({ ...span }) })]));
      if (chunks.size !== registry.registrations.length) throw new Error('brain_route_registration_duplicate');

      const binding = BindingSchema.parse({ callerScope: execution.path.scope, brainScope: request.brainScope,
        brain: request.brain, manifest: registry.manifest, dataset: { kind: 'opaque_id', id: registry.datasetId },
        endpoint: pin.endpoint, limits: { ...pin.limits, attempts: 1 },
      });
      const { datasetId, openApiDigest } = registry;
      const activation = { endpoint: pin.endpoint, datasetId, generation: bound.generation, openApiDigest,
        modes: registry.manifest.retrievalOnlyModes, attestation: {
          endpoint: pin.endpoint, datasetId, generation: bound.generation, openApiDigest,
          anonymous: pin.anonymous, foreign: pin.foreign, authorized: pin.authorized, expiresAt,
        },
      };
      return { binding, chunks, activation, expiresAt, deadline: request.deadline, manifestDigest: registry.manifestDigest,
        maxResults: registry.maxResults };
    }));

    signal.throwIfAborted();
    if (resolved.some(route => Math.min(route.expiresAt, route.deadline) <= now())) throw new Error('brain_route_expired');
    return Promise.all(resolved.map(async ({ binding, chunks, activation, expiresAt, deadline, manifestDigest, maxResults }) => {
      signal.addEventListener('abort', () => chunks.clear(), { once: true });
      const adapter = await activateCognee(activation, key => chunks.get(canonicalDigest(key)),
        Math.min(deadline, expiresAt), signal, verifySearchAuthorization, ingress);
      signal.throwIfAborted();
      if (adapter.kind !== 'ok' || canonicalDigest(adapter.adapter.activatedManifest) !== manifestDigest) {
        throw new Error('brain_route_activation_unavailable');
      }
      return { binding, adapter: adapter.adapter, maxResults };
    }));
  };
}
