const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const BEARER_RE = /(authorization:\s*bearer\s+)([^\s,;]+)/gi;
const NAMED_SECRET_RE =
  /((?:api[_-]?key|token|secret|password|passwd|access[_-]?token|webhook[_-]?secret|hmac[_-]?secret|cf[_-]?api[_-]?token)\s*[:=]\s*)([^\s,;]+)/gi;
const TOKEN_PREFIX_RE = /\b(?:sk-|rk-|ghp_|github_pat_|xoxb-|xoxp-|sk_live_|sk_test_|whsec_)[A-Za-z0-9._-]{8,}/g;
const PEM_BODYISH_RE = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;

export function redactSecrets(input: string): string {
  let s = input;
  s = s.replace(PEM_RE, '[REDACTED_PEM]');
  s = s.replace(PEM_BODYISH_RE, '[REDACTED_PEM]');
  s = s.replace(BEARER_RE, '$1[REDACTED_TOKEN]');
  s = s.replace(NAMED_SECRET_RE, '$1[REDACTED]');
  s = s.replace(TOKEN_PREFIX_RE, '[REDACTED_TOKEN]');
  return s;
}

export function redactUnknown(value: unknown): string {
  if (value instanceof Error) return redactSecrets(value.message);
  if (typeof value === 'string') return redactSecrets(value);
  try {
    return redactSecrets(JSON.stringify(value));
  } catch {
    return '[unserializable]';
  }
}
