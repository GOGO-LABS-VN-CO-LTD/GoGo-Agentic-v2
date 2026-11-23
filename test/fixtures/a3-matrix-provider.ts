// Preloaded only by the offline matrix receipt test. All provider I/O stays in process.
import { mock } from 'node:test';
import { Provider } from '../brain-real/provider.ts';
import type { User } from '../brain-real/provider.ts';
import { LiveSideDoor } from '../brain-real/a3-live.ts';

mock.method(globalThis, 'fetch', (url: string) => {
  if (!/^http:\/\/fixture\.invalid\/brain-real\/(bootstrap|BR-15)\/(begin|end)$/.test(url)) {
    throw new Error('unexpected_fixture_request');
  }
  return Promise.resolve(new Response(null));
});
mock.method(Provider.prototype, 'discover', async () => {});
mock.method(Provider.prototype, 'user', (id: string) => Promise.resolve({ id, token: id }));
mock.method(Provider.prototype, 'dataset', (owner: User) => Promise.resolve({ id: owner.id, name: owner.id, owner }));
mock.method(Provider.prototype, 'ingest', async () => {});
mock.method(Provider.prototype, 'request', (path: string, _method: string, user?: User) => {
  const status = !user ? 401 : user.id === 'outsider' && path !== '/datasets' ? 403 : 200;
  return Promise.resolve({ status, discard: async () => {}, json: () => Promise.resolve([]) });
});
mock.method(Provider.prototype, 'search', (user: User | undefined, datasetId: string, _mode: string, marker: string) => {
  const status = !user ? 401 : user.id === datasetId ? 200 : 403;
  return Promise.resolve({ status, hits: status === 200 ? [{ datasetId, text: marker }] : [],
    body: user?.id === 'product-b' && datasetId === 'gogo-product' ? datasetId : '' });
});
mock.method(Provider.prototype, 'datasetReadRoute', () =>
  Promise.resolve({ allowed: 200, foreign: 403, canaryExposed: false }));
mock.method(LiveSideDoor.prototype, 'cleanup', () => Promise.resolve(false));
