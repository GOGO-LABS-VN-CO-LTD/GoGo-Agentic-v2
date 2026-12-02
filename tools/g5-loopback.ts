export function isLoopbackHost(host: string): boolean {
  return ['localhost', '127.0.0.1', '::1'].includes(host);
}

export function loopbackAddressHost(host: string): string {
  if (host === 'localhost') return '127.0.0.1';
  return host === '::1' ? '[::1]' : host;
}

export function parsePilotDsn(value: string, login?: string): URL {
  const url = new URL(value.trim());
  if (!['postgres:', 'postgresql:'].includes(url.protocol)
    || !isLoopbackHost(url.hostname === '[::1]' ? '::1' : url.hostname)
    || url.href.includes('?') || url.href.includes('#')
    || url.pathname.length < 2 || !url.username || !url.password) throw new Error('loopback_dsn');
  if (login !== undefined && url.username !== login) throw new Error('database_login');
  // Resolve localhost to an IP locally, before handing credentials to the driver.
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  if (!url.port) url.port = '5432';
  return url;
}
