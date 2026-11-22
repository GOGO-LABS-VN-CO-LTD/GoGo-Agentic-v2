/**
 * Publisher entry point. It has no static imports on purpose: the App key is taken out of
 * process.env before any module that snapshots or inherits the environment (Git and unzip
 * child processes) is loaded, so no child process ever receives it.
 */
export function takeAppKey(env: NodeJS.ProcessEnv = process.env): string {
  const key = env.ADMISSION_APP_PRIVATE_KEY ?? '';
  delete env.ADMISSION_APP_PRIVATE_KEY;
  return key;
}

if (import.meta.main) {
  const key = takeAppKey();
  try {
    const { main } = await import('./publisher.ts');
    await main(key);
  } catch (error) {
    const message = error instanceof Error && !('stderr' in error) ? error.message : 'Trusted publisher failed';
    console.error('Admission publisher error:', message.replace(/[\r\n]/g, ' ').slice(0, 512));
    process.exitCode = 1;
  }
}
