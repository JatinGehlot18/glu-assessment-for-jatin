import { redact } from './redaction/redact.js';

export type LogFn = (message: string, meta?: Record<string, unknown>) => void;

export interface Logger {
  debug: LogFn;
  info: LogFn;
  warn: LogFn;
  error: LogFn;
}

function makeLevel(level: 'debug' | 'info' | 'warn' | 'error'): LogFn {
  return (message, meta) => {
    const safeMeta = meta ? redact(meta) : undefined;
    // eslint-disable-next-line no-console
    console[level === 'debug' ? 'log' : level](
      `[auth-state-manager] ${message}`,
      ...(safeMeta ? [safeMeta] : []),
    );
  };
}

/** All internal logging goes through here so sensitive fields (tokens, cookies, ciphertext,
 * ...) are always scrubbed before anything reaches stdout/stderr. */
export const defaultLogger: Logger = {
  debug: makeLevel('debug'),
  info: makeLevel('info'),
  warn: makeLevel('warn'),
  error: makeLevel('error'),
};
