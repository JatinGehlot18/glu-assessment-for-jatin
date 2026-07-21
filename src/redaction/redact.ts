const REDACTED = '[REDACTED]';

/** Key names (matched case-insensitively, substring match) treated as sensitive by default. */
const DEFAULT_SENSITIVE_KEY_PATTERNS = [
  'password',
  'passwd',
  'token',
  'secret',
  'cookie',
  'authorization',
  'credential',
  'apikey',
  'api_key',
  'ciphertext',
  'storagestate',
  'sessionid',
];

function isSensitiveKey(key: string, patterns: string[]): boolean {
  const lower = key.toLowerCase();
  return patterns.some((p) => lower.includes(p));
}

/**
 * Recursively scrubs sensitive-looking keys from a value before it's logged. Used
 * internally by `logger.ts`, and exported so consumers can apply the same policy to
 * their own log lines (e.g. inside a custom `login()` callback).
 */
export function redact(value: unknown, extraSensitiveKeys: string[] = []): unknown {
  const patterns = [...DEFAULT_SENSITIVE_KEY_PATTERNS, ...extraSensitiveKeys.map((k) => k.toLowerCase())];
  return redactInternal(value, patterns, new WeakSet());
}

function redactInternal(value: unknown, patterns: string[], seen: WeakSet<object>): unknown {
  if (value === null || typeof value !== 'object') return value;

  if (seen.has(value as object)) return '[CIRCULAR]';
  seen.add(value as object);

  if (Array.isArray(value)) {
    return value.map((item) => redactInternal(item, patterns, seen));
  }

  const output: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    if (isSensitiveKey(key, patterns)) {
      output[key] = REDACTED;
    } else {
      output[key] = redactInternal(val, patterns, seen);
    }
  }
  return output;
}
