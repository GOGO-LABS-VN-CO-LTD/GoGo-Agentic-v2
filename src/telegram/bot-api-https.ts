import { request } from 'node:https';
import type { TelegramHttps } from './host-transport.ts';

// I6d 5c-1 (#574, tgp1b-i6d5c-shape.md "5c-1"): the Bot API HTTPS port of the control process, registered as `https` in
// the release's control registry. The contract of deploy/g5/host/g5-telegram-https.ts, which the G5 host kit keeps using
// unchanged: POST to api.telegram.org:443 with certificate verification, no proxy agent and no redirect followed;
// 40 s for the long poll (`getUpdates`) and 8 s for every other method; a body above 8 MiB is refused; a 409 (another
// poller holds the bot) answers `{ status: 409, body: null }` without reading the body; a 2xx, 4xx or 5xx answers its JSON
// body. Every other outcome rejects with the one redacted code `telegram_https_unresolved` (never the token, path or text).
// The token is read and checked by telegramHostTransport (prefix and `getMe`); this port only carries it.
export const telegramBotApiContract = Object.freeze({
  hostname: 'api.telegram.org', port: 443, pollTimeoutMs: 40_000, timeoutMs: 8_000, maxBodyBytes: 8 * 1024 * 1024,
});

export const telegramHttpsUnresolved = 'telegram_https_unresolved';

// A pure factory: no key read and no socket until the port is called.
export function telegramBotApiHttps(): TelegramHttps {
  return (token, method, body) => new Promise<{ status: number; body: unknown }>((resolve, reject) => {
    const payload = JSON.stringify(body);
    const failure = () => reject(new Error(telegramHttpsUnresolved));
    const req = request({
      protocol: 'https:', hostname: telegramBotApiContract.hostname, port: telegramBotApiContract.port, method: 'POST',
      path: '/bot' + token + '/' + method, rejectUnauthorized: true, agent: false,
      signal: AbortSignal.timeout(method === 'getUpdates' ? telegramBotApiContract.pollTimeoutMs : telegramBotApiContract.timeoutMs),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    }, res => {
      const status = res.statusCode ?? 0;
      res.on('error', failure);
      if (status === 409) {
        res.destroy();
        resolve({ status, body: null });
        return;
      }
      // No informational or redirect answer is followed: the Bot API never redirects a method call.
      if (status < 200 || (status >= 300 && status < 400)) {
        res.destroy();
        failure();
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > telegramBotApiContract.maxBodyBytes) {
          failure();
          res.destroy();
        } else chunks.push(chunk);
      });
      res.on('end', () => {
        try { resolve({ status, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown }); } catch { failure(); }
      });
    });
    req.on('error', failure);
    req.end(payload);
  });
}
