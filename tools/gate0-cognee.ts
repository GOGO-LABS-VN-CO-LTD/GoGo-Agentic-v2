import { createHash, randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { text } from 'node:stream/consumers';
import { pathToFileURL } from 'node:url';

type RecordValue = Record<string, unknown>;
type Config = { token: string; datasetId: string };
type Fields = Record<string, string | string[] | boolean | number>;

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function record(value: unknown): RecordValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as RecordValue : {};
}

function parseConfig(value: unknown): Config {
  const { token, datasetId } = record(value);
  if (typeof token !== 'string' || !/^[\w.-]+$/.test(token) ||
      typeof datasetId !== 'string' || !uuid.test(datasetId)) {
    throw new Error('Missing principal credential or dataset UUID');
  }
  return { token, datasetId };
}

class CallTimeout extends Error {
  readonly elapsedMs: number;

  constructor(elapsedMs: number) {
    super('S-7');
    this.elapsedMs = elapsedMs;
  }
}

export class CogneeClient {
  private readonly base: string;

  private readonly send: typeof fetch;

  constructor(base: string, send: typeof fetch = fetch) {
    this.base = base;
    this.send = send;
  }

  private async request(path: string, method: string, body: BodyInit | undefined,
    contentType: string | undefined, signal: AbortSignal, expected: number[] = [], token?: string): Promise<unknown> {
    const headers = new Headers();
    if (contentType) headers.set('Content-Type', contentType);
    if (token) headers.set('Authorization', 'Bearer ' + token);
    const response = await this.send(this.base + path, {
      method, headers, ...(body === undefined ? {} : { body }), signal, redirect: 'error',
    });
    if (expected.length ? !expected.includes(response.status) : !response.ok) {
      await response.body?.cancel();
      throw new Error('Cognee HTTP ' + response.status);
    }
    if (response.status === 204 || expected.includes(401)) {
      await response.body?.cancel();
      return;
    }
    return response.json() as Promise<unknown>;
  }

  private get(path: string): Promise<unknown> {
    return this.request(path, 'GET', undefined, undefined, AbortSignal.timeout(5_000));
  }

  private post(path: string, body: Fields, signal: AbortSignal, token?: string): Promise<unknown> {
    return this.request('/api/v1' + path, 'POST', JSON.stringify(body), 'application/json', signal, [], token);
  }

  // Resolve only explicitly supported field names from the pinned server's OpenAPI.
  // A missing UUID field is a hard error. Never send a name or omit scope instead.
  private async fields(path: string, mime: string, aliases: string[][]): Promise<string[]> {
    const spec = record(await this.get('/openapi.json'));
    const route = record(record(spec.paths)['/api/v1' + path]);
    const content = record(record(record(route.post).requestBody).content);
    let schema = record(record(content[mime]).schema);
    if (typeof schema.$ref === 'string' && schema.$ref.startsWith('#/components/schemas/')) {
      schema = record(record(record(spec.components).schemas)[schema.$ref.split('/').at(-1) ?? '']);
    }
    return aliases.map(names => {
      const field = names.find(name => Object.hasOwn(record(schema.properties), name));
      if (!field) throw new Error('Unsupported Cognee request schema');
      return field;
    });
  }

  async ready(): Promise<void> {
    await this.get('/health');
    await this.request('/api/v1/datasets', 'GET', undefined, undefined, AbortSignal.timeout(5_000), [401]);
  }

  async bootstrap(): Promise<Config> {
    const suffix = randomBytes(16).toString('hex');
    // Owner-designated test principal (2026-11-21); each Gate 0 run starts on a fresh Cognee database.
    const email = 'namnh@gogo.id.vn';
    const password = randomBytes(32).toString('base64url');
    await this.post('/auth/register', { email, password }, AbortSignal.timeout(5_000));
    const login = record(await this.request('/api/v1/auth/login', 'POST',
      new URLSearchParams({ username: email, password }), undefined, AbortSignal.timeout(5_000)));
    const token = login.access_token;
    if (typeof token !== 'string' || !/^[\w.-]+$/.test(token)) throw new Error('Invalid login response');
    const [name] = await this.fields('/datasets', 'application/json', [['name', 'datasetName', 'dataset_name']]);
    if (!name) throw new Error('Unsupported dataset creation');
    const created = record(await this.post('/datasets', { [name]: 'gate0-' + suffix }, AbortSignal.timeout(5_000), token));
    return parseConfig({ token, datasetId: created.id ?? created.dataset_id ?? created.datasetId });
  }

  async ingest(config: unknown, root: string): Promise<number> {
    const { token, datasetId } = parseConfig(config);
    const [file, target] = await this.fields('/add', 'multipart/form-data', [
      ['data', 'files'], ['datasetId', 'dataset_id'],
    ]);
    const [ids, background] = await this.fields('/cognify', 'application/json', [
      ['datasetIds', 'dataset_ids'], ['runInBackground', 'run_in_background'],
    ]);
    if (!file || !target || !ids || !background) throw new Error('Unsupported ingest schema');
    const manifest = record(JSON.parse(await readFile(join(root, 'manifest.json'), 'utf8')));
    if (!Array.isArray(manifest.documents) || !manifest.documents.length) throw new Error('Missing fixtures');
    const form = new FormData();
    form.set(target, datasetId);
    for (const entry of manifest.documents as unknown[]) {
      const { path, sha256 } = record(entry);
      if (typeof path !== 'string' || !/^[a-z0-9-]+\.txt$/.test(path)) throw new Error('Invalid fixture path');
      const data = await readFile(join(root, path));
      if (createHash('sha256').update(data).digest('hex') !== sha256) throw new Error('Fixture digest mismatch');
      form.append(file, new Blob([new Uint8Array(data)], { type: 'text/plain' }), path);
    }
    return timed(600_000, async signal => {
      await this.request('/api/v1/add', 'POST', form, undefined, signal, [], token);
      const result = await this.post('/cognify', { [ids]: [datasetId], [background]: false }, signal, token);
      // A 2xx acknowledgement alone is insufficient for completed ingestion.
      const payload = record(result);
      const entries: unknown[] = Array.isArray(result) ? result as unknown[]
        : Object.hasOwn(payload, 'status') ? [payload] : Object.values(payload);
      if (!entries.length || !entries.every(entry =>
        /^(pipeline_run_?completed|pipelineRunCompleted|completed|success)$/i.test(String(record(entry).status)))) {
        throw new Error('Cognify did not confirm completion');
      }
    });
  }

  async searches(config: unknown, onSuccess: (ms: number) => void): Promise<void> {
    const { token, datasetId } = parseConfig(config);
    const [ids, mode, query] = await this.fields('/search', 'application/json', [
      ['datasetIds', 'dataset_ids'], ['searchType', 'search_type'], ['query', 'queryText', 'query_text'],
    ]);
    if (!ids || !mode || !query) throw new Error('Unsupported search schema');
    for (let i = 0; i < 100; i++) {
      onSuccess(await timed(5_000, async signal => {
        const results = await this.post('/search', {
          [ids]: [datasetId], [mode]: 'CHUNKS', [query]: 'What is the latest GoGo decision?',
        }, signal, token);
        if (!Array.isArray(results)) throw new Error('Unexpected search response');
      }));
    }
  }
}

async function timed(limit: number, work: (signal: AbortSignal) => Promise<void>): Promise<number> {
  const started = performance.now();
  const signal = AbortSignal.timeout(limit);
  try {
    await work(signal);
  } catch (error) {
    if (!signal.aborted) throw error;
  }
  const elapsed = Math.ceil(performance.now() - started);
  if (signal.aborted || elapsed > limit) throw new CallTimeout(elapsed);
  return elapsed;
}

async function main(): Promise<void> {
  const client = new CogneeClient('http://cognee:8000');
  const operation = process.argv[2];
  if (operation === 'ready') return client.ready();
  if (operation === 'bootstrap') {
    const output = process.argv[3];
    if (!output) throw new Error('Missing principal file path');
    const config = await client.bootstrap();
    await writeFile(output, JSON.stringify(config), { flag: 'wx', mode: 0o600 });
    return;
  }
  const config: unknown = JSON.parse(await text(process.stdin));
  if (operation === 'ingest') {
    console.log(await client.ingest(config, '/fixtures'));
  } else if (operation === 'search') {
    await client.searches(config, ms => console.log(ms));
  } else {
    throw new Error('Invalid operation');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error: unknown) => {
    // Never echo a request, response body, credential or stack trace.
    if (error instanceof CallTimeout) {
      console.log('S-7 ' + error.elapsedMs);
      process.exitCode = 7;
    } else {
      console.error('Cognee request or contract check failed');
      process.exitCode = 1;
    }
  });
}
