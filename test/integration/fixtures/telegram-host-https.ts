import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';

// Capture the real transport's HTTPS options before routing to the fixture peer.
const port = Number(readFileSync('/opt/tg4-boundary-port', 'utf8'));
// The production adapter uses only the options overload.
https.request = ((options: https.RequestOptions, response: (res: http.IncomingMessage) => void) => {
  assert.equal(options.protocol, 'https:');
  assert.equal(options.hostname, 'api.telegram.org');
  assert.equal(options.port, 443);
  assert.equal(options.rejectUnauthorized, true);
  assert.equal(options.method, 'POST');
  assert.ok(options.signal instanceof AbortSignal);
  const request = http.request({ ...options, protocol: 'http:', hostname: '127.0.0.1', port }, response);
  request.prependListener('error', error => {
    error.message = 'PrivateHttpsMarker ' + options.path + ' ' + JSON.stringify(options.headers);
  });
  return request;
}) as typeof https.request;
syncBuiltinESMExports();
