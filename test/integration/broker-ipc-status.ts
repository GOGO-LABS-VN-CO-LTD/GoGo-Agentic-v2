export const warningStatus = /^warning:(?:Warning|[A-Z][A-Za-z]{0,31}Warning):(?:-|[A-Z][A-Z0-9_-]{0,47})$/;

export function brokerWarningStatus(warning: Error): string {
  const code = 'code' in warning ? warning.code : '-';
  const status = typeof code === 'string' ? `warning:${warning.name}:${code}` : '';
  return warningStatus.test(status) ? status : 'warning:Warning:-';
}
