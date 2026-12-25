import { z } from 'zod';
import { readHostCredential } from '../entry/g5-host-files.ts';
import type { ManagedTelegramBot } from '../entry/telegram-config.ts';
import type { TelegramBotTransport } from './get-updates.ts';

const identity = z.object({ ok: z.literal(true), result: z.object({
  id: z.int().positive(), is_bot: z.literal(true), username: z.string(),
}) });

export type TelegramHttps = (token: string, method: 'getMe' | 'getUpdates' | 'sendMessage' | 'closeForumTopic', body: object)
  => Promise<{ status: number; body: unknown }>;

export async function telegramHostTransport(bot: ManagedTelegramBot, credentialRoot: string,
  forbiddenRoots: readonly string[], https: TelegramHttps) {
  const bytes = await readHostCredential(credentialRoot + bot.tokenRef, forbiddenRoots, 'telegram_token_custody')
    .catch(() => { throw new Error('telegram_token_custody'); });
  let token: string;
  try { token = bytes.toString('utf8').trim(); } finally { bytes.fill(0); }
  const prefix = /^([1-9][0-9]{0,19}):[A-Za-z0-9_-]+$/u.exec(token)?.[1];
  if (prefix !== bot.botId) throw new Error('telegram_bot_identity');

  const transport: TelegramBotTransport = ({ method, body }) => https(token, method, body);
  return {
    transport,
    async verifyBot(this: void) {
      const me = await https(token, 'getMe', {});
      const parsed = identity.safeParse(me.body).data;
      if (me.status !== 200 || !parsed || String(parsed.result.id) !== prefix || parsed.result.username !== bot.username) {
        throw new Error('telegram_bot_identity');
      }
    },
  };
}
