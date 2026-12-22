import { request } from 'node:https';
import type { TelegramHttps } from '../../../src/telegram/host-transport.ts';

export const telegramHttps: TelegramHttps = (token, method, body) => {
  return new Promise<{ status: number; body: unknown }>((resolve, reject) => {
    const payload = JSON.stringify(body);
    const failure = new Error('telegram_https_unresolved');
    const req = request({
      protocol: 'https:', hostname: 'api.telegram.org', port: 443, method: 'POST',
      path: '/bot' + token + '/' + method, rejectUnauthorized: true, agent: false,
      signal: AbortSignal.timeout(method === 'getUpdates' ? 40_000 : 8_000),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    }, res => {
      const status = res.statusCode ?? 0;
      res.on('error', () => reject(failure));
      if (status === 409) {
        res.destroy();
        resolve({ status, body: null });
        return;
      }
      if (status < 200 || (status >= 300 && status < 400)) {
        res.destroy();
        reject(failure);
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 8 * 1024 * 1024) {
          reject(failure);
          res.destroy();
        } else chunks.push(chunk);
      });
      res.on('end', () => {
        try { resolve({ status, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown }); }
        catch { reject(failure); }
      });
    });
    req.on('error', () => reject(failure));
    req.end(payload);
  });
};
