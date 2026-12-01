import { readFileSync } from 'node:fs';
import { copiedStateSchema } from '../../../../tools/copied-state-rehearsal.ts';

export const manifestPath = new URL('./manifest.json', import.meta.url);
export const manifestBytes = readFileSync(manifestPath);
export const manifestSha256 = 'cee30ce51dbdd46aed6183b73a1ec22c36c6ef56cedd90de1b67ac5d1ee1aea0';
export const snapshotPath = new URL('./v1-snapshot.json', import.meta.url);
export const copy = copiedStateSchema.parse(JSON.parse(readFileSync(new URL('./copied.json', import.meta.url), 'utf8')));
