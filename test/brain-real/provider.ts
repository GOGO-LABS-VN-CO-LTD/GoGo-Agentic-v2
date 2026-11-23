import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import { cogneeSearchResponse } from '../../src/brain/adapters/cognee.ts';
import { sha256 } from '../../src/contracts/digests.ts';

const record = z.record(z.string(), z.unknown());
const userSchema = z.object({ id: z.uuid() });
const datasetSchema = z.object({ id: z.uuid() });
const deleteReceipt = z.object({
  status: z.enum(['success', 'not_found']), datasetId: z.uuid(), dataId: z.uuid(), dataRemaining: z.boolean().nullable(),
});
const credentialSchema = z.strictObject({ access_token: z.string().regex(/^[\w.-]+$/), token_type: z.literal('bearer') });
const manifestSchema = z.strictObject({
  version: z.literal(1),
  documents: z.array(z.strictObject({
    sourceId: z.string(), partition: z.string(), revision: z.int(),
    path: z.string().regex(/^[a-z0-9-]+\.txt$/), sha256: z.string().regex(/^[a-f0-9]{64}$/),
    supersededBy: z.string().nullable(),
  })).min(1),
});
export type User = { id: string; token: string };
export type Dataset = { id: string; owner: User; name: string };
export type Hit = { datasetId: string; text: string; id: string; documentId: string; chunkIndex: number; score?: number };
export type Mode = 'CHUNKS' | 'CHUNKS_LEXICAL';
type Method = 'GET' | 'POST' | 'DELETE';
export const modes: readonly Mode[] = ['CHUNKS', 'CHUNKS_LEXICAL'];
// Cognee 1.6.10 reports PipelineRunCompleted (verified live by Gate 0, tools/gate0-cognee.ts).
const ADMIN_MS = 5_000;
// BLK-BR-SEARCH (Owner 2026-11-21): the first search on a freshly cognified dataset is cold (~1.5 s).
export const WARMUP_QUERY = 'brain-real warm-up';
const completed = /^(pipeline_run_?completed|pipelineRunCompleted|completed|success)$/i;
const at = (value: unknown, key: string) => record.safeParse(value).data?.[key];

export async function fixtures() {
  const root = 'test/fixtures/brain-synthetic';
  const bytes = await readFile(join(root, 'manifest.json'));
  const manifest = manifestSchema.parse(JSON.parse(bytes.toString()));
  const docs = await Promise.all(manifest.documents.map(async doc => {
    const content = await readFile(join(root, doc.path));
    if (sha256(content) !== doc.sha256) throw new Error('fixture_digest_mismatch');
    return { ...doc, content };
  }));
  return { digest: sha256(bytes), docs };
}
export type Fixtures = Awaited<ReturnType<typeof fixtures>>;

export class Provider {
  private spec: unknown;
  private searchDiscovered = false;
  readonly secrets: string[] = [];
  // Real duration of each warm-up search, in issue order. Never part of a PASS/FAIL measurement.
  readonly warmups: number[] = [];
  // Owner 2026-11-21 (option A): real duration of each re-warm, in issue order. Never measured.
  readonly rewarms: number[] = [];
  // The open marker window (`bootstrap` or a row ID); re-warm markers are issued inside it.
  window: string | undefined;
  private readonly known = new Map<string, Dataset>();
  private warming = false;

  constructor(readonly endpoint: string, private readonly searchMs: number, private readonly ingestMs: number) {}

  async discover(expectedDigest: string) {
    const response = await fetch(this.endpoint + '/openapi.json', { signal: AbortSignal.timeout(ADMIN_MS), redirect: 'error' });
    if (!response.ok) throw new Error('openapi_unreachable');
    const bytes = Buffer.from(await response.arrayBuffer());
    if (sha256(bytes) !== expectedDigest) throw new Error('openapi_digest_mismatch');
    this.spec = record.parse(JSON.parse(bytes.toString()));
    this.fields('/search', 'application/json', [
      ['datasetIds'], ['searchType'], ['query'], ['topK'],
    ]);
    this.searchDiscovered = true;
  }

  private fields(path: string, mime: string, aliases: string[][], method: Method = 'POST') {
    const route = at(at(at(this.spec, 'paths'), '/api/v1' + path), method.toLowerCase());
    let schema = at(at(at(at(route, 'requestBody'), 'content'), mime), 'schema');
    const ref = at(schema, '$ref');
    if (typeof ref === 'string' && ref.startsWith('#/components/schemas/')) {
      schema = at(at(at(this.spec, 'components'), 'schemas'), ref.split('/').at(-1) ?? '');
    }
    return aliases.map(names => {
      const field = names.find(name => at(at(schema, 'properties'), name) !== undefined);
      if (!field) throw new Error('unsupported_request_shape');
      return field;
    });
  }

  // Only searches use the Owner-signed SEARCH_MS budget; admin bootstrap calls (register, login,
  // datasets, permissions, OpenAPI) use the same 5 s bound as the Gate 0 client (tools/gate0-cognee.ts).
  async request(path: string, method: Method, user?: User, body?: unknown, waitMs = ADMIN_MS) {
    const headers = new Headers();
    if (user) headers.set('authorization', 'Bearer ' + user.token);
    const form = body instanceof FormData || body instanceof URLSearchParams;
    if (body !== undefined && !form) headers.set('content-type', 'application/json');
    const response = await fetch(this.endpoint + '/api/v1' + path, {
      method, headers, signal: AbortSignal.timeout(waitMs), redirect: 'error',
      ...(body === undefined ? {} : { body: form ? body : JSON.stringify(body) }),
    });
    return {
      status: response.status, async json(): Promise<unknown> {
        if (!response.ok) {
          await response.body?.cancel();
          throw new Error('provider_http_' + response.status);
        }
        return response.json() as Promise<unknown>;
      },
      async discard() { await response.body?.cancel(); },
      async text() { return response.text(); },
      async contains(markers: readonly string[]) {
        const body = await response.text();
        return markers.some(marker => body.includes(marker));
      },
    };
  }

  async user(label: string, runId: string): Promise<User> {
    const email = `namnh+${label}-${runId}@gogo.id.vn`;
    const password = randomBytes(32).toString('base64url');
    this.secrets.push(password);
    const { id } = userSchema.parse(await (await this.request('/auth/register', 'POST', undefined, { email, password })).json());
    const login = await this.request('/auth/login', 'POST', undefined, new URLSearchParams({ username: email, password }));
    const { access_token: token } = credentialSchema.parse(await login.json());
    this.secrets.push(token);
    return { id, token };
  }

  async dataset(owner: User, name = randomUUID()): Promise<Dataset> {
    const [field] = this.fields('/datasets', 'application/json', [['name', 'datasetName', 'dataset_name']]);
    if (!field) throw new Error('dataset_name_field_missing');
    const value = await (await this.request('/datasets', 'POST', owner, { [field]: name })).json();
    const { id } = datasetSchema.parse({ id: at(value, 'id') ?? at(value, 'dataset_id') ?? at(value, 'datasetId') });
    const dataset = { id, name, owner };
    this.known.set(id, dataset);
    return dataset;
  }

  async ingest(dataset: Dataset, docs: Fixtures['docs']) {
    const [file, target] = this.fields('/add', 'multipart/form-data', [['data', 'files'], ['datasetId', 'dataset_id']]);
    const [ids, background] = this.fields('/cognify', 'application/json', [
      ['datasetIds', 'dataset_ids'], ['runInBackground', 'run_in_background'],
    ]);
    if (!file || !target || !ids || !background || !docs.length) throw new Error('unsupported_ingest_shape');
    const form = new FormData();
    form.set(target, dataset.id);
    for (const doc of docs) form.append(file, new Blob([new Uint8Array(doc.content)], { type: 'text/plain' }), doc.path);
    const upload = await this.request('/add', 'POST', dataset.owner, form, this.ingestMs);
    const uploaded = await upload.json();
    const result = await (await this.request('/cognify', 'POST', dataset.owner, {
      [ids]: [dataset.id], [background]: false,
    }, this.ingestMs)).json();
    const entries: unknown[] = Array.isArray(result) ? result : at(result, 'status') ? [result] : Object.values(record.parse(result));
    if (!entries.length || !entries.every(entry => {
      const status = at(entry, 'status');
      return typeof status === 'string' && completed.test(status);
    })) throw new Error('ingest_completion_unconfirmed');
    await this.warmup(dataset);
    return uploaded;
  }

  // One warm-up search per freshly cognified dataset, with the owner's credential and the admin
  // bound. The result is discarded; no verdict, hit set or search count uses it.
  private async warmup(dataset: Dataset) {
    const started = performance.now();
    this.warming = true;
    try {
      const response = await this.request('/search', 'POST', dataset.owner, {
        datasetIds: [dataset.id], searchType: 'CHUNKS', query: WARMUP_QUERY, topK: 1,
      }, ADMIN_MS);
      await response.discard();
      if (response.status !== 200) throw new Error('warmup_search_' + String(response.status));
    } finally {
      this.warming = false;
    }
    this.warmups.push(Math.ceil(performance.now() - started));
  }

  // Owner 2026-11-21 (option A): a dataset evicted from Cognee's LRU reopens in ~1.5 s, over
  // SEARCH_MS. Right before each counted search the harness re-warms the searched dataset once:
  // a GET /brain-real/<window>/rewarm marker, then one search with the dataset owner's credential
  // under the admin bound. The validator times it from the marker line to the search line and
  // requires exactly one per re-warmed counted search. It is never counted (traceSearch skips it).
  async rewarm(datasetId: string) {
    const dataset = this.known.get(datasetId);
    if (!dataset || !this.window) throw new Error('rewarm_target_unknown');
    const marker = await fetch(this.endpoint + '/brain-real/' + this.window + '/rewarm', {
      signal: AbortSignal.timeout(ADMIN_MS), redirect: 'error',
    });
    await marker.body?.cancel();
    const started = performance.now();
    this.warming = true;
    try {
      const response = await this.request('/search', 'POST', dataset.owner, {
        datasetIds: [dataset.id], searchType: 'CHUNKS', query: WARMUP_QUERY, topK: 1,
      }, ADMIN_MS);
      await response.discard();
      if (response.status !== 200) throw new Error('rewarm_search_' + String(response.status));
    } finally {
      this.warming = false;
    }
    this.rewarms.push(Math.ceil(performance.now() - started));
  }

  // The dataset a counted search reads: the named one, or for an unscoped search the caller's
  // only dataset (BR-14).
  private searched(user: User | undefined, datasetId: string | undefined) {
    if (datasetId) return datasetId;
    const owned = [...this.known.values()].filter(dataset => dataset.owner.id === user?.id);
    if (owned.length !== 1) throw new Error('rewarm_target_ambiguous');
    return owned[0]!.id;
  }

  async permission(dataset: Dataset, reader: User, method: 'POST' | 'DELETE') {
    await (await this.request('/permissions/datasets/' + reader.id + '?permission_name=read', method, dataset.owner, [dataset.id])).json();
  }

  async sourceDataId(dataset: Dataset, filename: string, uploaded: unknown) {
    const dataId = (value: unknown) => z.uuid().safeParse(at(value, 'id') ?? at(value, 'data_id')).data;
    const entries = (value: unknown): unknown[] => {
      if (Array.isArray(value)) return value as unknown[];
      const data = at(value, 'data');
      return Array.isArray(data) ? data as unknown[] : [value];
    };
    // Cognee 1.6.10 DataDTO stores the upload's stem in `name` and the suffix in `extension`.
    const named = (data: unknown) => entries(data).filter(entry => {
      const name = at(entry, 'name') ?? at(entry, 'filename') ?? at(entry, 'file_name');
      const extension = at(entry, 'extension');
      if (typeof name !== 'string') return false;
      const base = name.split('/').at(-1);
      return base === filename || (typeof extension === 'string' && extension.length > 0
        && base + '.' + extension.replace(/^\./, '') === filename);
    }).map(dataId);
    let ids = named(uploaded);
    if (ids.length < 2 && !ids[0]) {
      const catalog = await this.request('/datasets/' + dataset.id + '/data', 'GET', dataset.owner);
      if (catalog.status !== 200) {
        await catalog.discard();
        return undefined;
      }
      ids = named(await catalog.json());
    }
    return ids.length === 1 ? ids[0] : undefined;
  }

  async deleteSource(dataset: Dataset, filename: string, uploaded: unknown) {
    const id = await this.sourceDataId(dataset, filename, uploaded);
    return id ? this.deleteSourceById(dataset, id) : false;
  }

  async deleteSourceById(dataset: Dataset, id: string) {
    // Pinned route (Cognee 1.6.10 OpenAPI): DELETE /api/v1/delete?data_id=&dataset_id= with both
    // required query parameters and a DeleteDataReceiptDTO body; no JSON request body.
    const route = at(at(at(this.spec, 'paths'), '/api/v1/delete'), 'delete');
    const parameters = at(route, 'parameters');
    const query = (name: string) => Array.isArray(parameters) && (parameters as unknown[]).some(parameter =>
      at(parameter, 'name') === name && at(parameter, 'in') === 'query' && at(parameter, 'required') === true);
    if (!query('data_id') || !query('dataset_id')) return false;
    const response = await this.request('/delete?' + new URLSearchParams({ data_id: id, dataset_id: dataset.id }).toString(),
      'DELETE', dataset.owner, undefined, this.ingestMs);
    if (response.status !== 200) {
      await response.discard();
      throw new Error('source_delete_failed');
    }
    const receipt = deleteReceipt.safeParse(await response.json()).data;
    if (!receipt || receipt.status !== 'success' || receipt.dataId !== id || receipt.datasetId !== dataset.id
      || receipt.dataRemaining !== false) throw new Error('source_delete_unconfirmed');
    return true;
  }

  async deleteDataset(dataset: Dataset) {
    const response = await this.request('/datasets/' + dataset.id, 'DELETE', dataset.owner, undefined, this.ingestMs);
    if (response.status !== 200) {
      await response.discard();
      return false;
    }
    await response.discard();
    const list = z.array(z.object({ id: z.uuid() })).safeParse(
      await (await this.request('/datasets', 'GET', dataset.owner)).json(),
    );
    if (!list.success || list.data.some(entry => entry.id === dataset.id)) return false;
    this.known.delete(dataset.id);
    return true;
  }

  async traceSearch<T>(dataset: Dataset, user: User, work: () => Promise<T>, returnUnavailable = false) {
    const fetchReal = globalThis.fetch;
    let searches = 0;
    let scoped = true;
    globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      const isSearch = request.method === 'POST' && url.pathname.endsWith('/search');
      // A warm-up is never counted as a measured search.
      if (!isSearch || this.warming) return fetchReal(input, init);
      searches++;
      const body: unknown = await request.clone().json();
      const ids = at(body, 'datasetIds');
      scoped &&= request.url === this.endpoint + '/api/v1/search'
        && Array.isArray(ids) && ids.length === 1 && ids[0] === dataset.id
        && request.headers.get('authorization') === 'Bearer ' + user.token;
      const response = await fetchReal(input, init);
      if (!returnUnavailable) return response;
      await response.body?.cancel();
      return new Response(null, { status: 503 });
    };
    try {
      const result = await work();
      return { result, searches, scoped };
    } finally {
      globalThis.fetch = fetchReal;
    }
  }

  async datasetReadRoute(routePattern: RegExp, dataset: Dataset, reader: User, marker: string) {
    const routes = record.parse(at(this.spec, 'paths'));
    const candidates = Object.entries(routes).filter(([path, route]) => routePattern.test(path) && at(route, 'get'));
    if (candidates.length !== 1) return;
    const [path, route] = candidates[0]!;
    const parameters = at(at(route, 'get'), 'parameters');
    if (!Array.isArray(parameters)) return;
    const required = (parameters as unknown[]).filter(parameter => at(parameter, 'required') === true);
    const idParameter = (parameters as unknown[]).find(parameter => {
      const name = at(parameter, 'name');
      return typeof name === 'string' && /^(id|dataset_?id)$/i.test(name) &&
        at(at(parameter, 'schema'), 'format') === 'uuid';
    });
    if (!idParameter || required.some(parameter => parameter !== idParameter)) return;
    const name = at(idParameter, 'name');
    if (typeof name !== 'string') return;
    const location = at(idParameter, 'in');
    if (location !== 'path' && location !== 'query') return;
    const target = path.replace('/api/v1', '');
    const scoped = location === 'path' ? target.replace('{' + name + '}', dataset.id)
      : target + '?' + new URLSearchParams({ [name]: dataset.id }).toString();
    if (scoped.includes('{')) return;
    const allowed = await this.request(scoped, 'GET', dataset.owner);
    await allowed.discard();
    const foreign = await this.request(scoped, 'GET', reader);
    return { allowed: allowed.status, foreign: foreign.status, canaryExposed: await foreign.contains([marker]) };
  }

  async search(user: User | undefined, datasetId: string | undefined, mode: Mode, text: string) {
    if (!this.searchDiscovered) throw new Error('search_fields_missing');
    await this.rewarm(this.searched(user, datasetId));
    // Duration of the counted request alone (after its re-warm), through its whole response.
    const started = performance.now();
    const elapsed = () => Math.ceil(performance.now() - started);
    const response = await this.request('/search', 'POST', user, {
      ...(datasetId ? { datasetIds: [datasetId] } : {}), searchType: mode, query: text, topK: 8,
    }, this.searchMs);
    if (response.status !== 200) {
      const body = await response.text();
      const exposed = ['GOGO-CEDAR-001', 'GOGO-MAPLE-002', 'GOGO-UNTRUSTED',
        'PRODUCT-B-SUNSET', 'COMPANY-INDIGO', 'PERSONAL-JUNIPER'].some(marker => body.includes(marker));
      if (exposed) throw new Error('provider_error_exposed_fixture');
      return { status: response.status, hits: [], elapsedMs: elapsed(), body };
    }
    const groups = cogneeSearchResponse(mode).parse(await response.json());
    const elapsedMs = elapsed();
    const hits: Hit[] = groups.flatMap(group => group.search_result.map(hit => ({
      datasetId: group.dataset_id, id: hit.id, documentId: hit.document_id,
      chunkIndex: hit.chunk_index, text: hit.text, ...('score' in hit ? { score: hit.score } : {}),
    })));
    return { status: response.status, hits, elapsedMs };
  }
}
