import { test, expect } from '@playwright/test';
import { redact } from '../../src/redaction/redact.js';

test.describe('redaction/redact', () => {
  test('scrubs known sensitive keys at the top level', () => {
    const out = redact({ password: 'hunter2', token: 'abc', username: 'jatin' }) as Record<string, unknown>;
    expect(out.password).toBe('[REDACTED]');
    expect(out.token).toBe('[REDACTED]');
    expect(out.username).toBe('jatin');
  });

  test('scrubs sensitive keys nested inside objects and arrays', () => {
    const out = redact({
      user: { email: 'a@b.com', credential: { apiKey: 'secret-key' } },
      sessions: [{ cookie: 'value1' }, { cookie: 'value2' }],
    }) as any;

    expect(out.user.email).toBe('a@b.com');
    expect(out.user.credential).toBe('[REDACTED]');
    expect(out.sessions[0].cookie).toBe('[REDACTED]');
    expect(out.sessions[1].cookie).toBe('[REDACTED]');
  });

  test('matches sensitive keys case-insensitively', () => {
    const out = redact({ Password: 'x', AUTHORIZATION: 'y' }) as Record<string, unknown>;
    expect(out.Password).toBe('[REDACTED]');
    expect(out.AUTHORIZATION).toBe('[REDACTED]');
  });

  test('supports caller-supplied extra sensitive keys', () => {
    const out = redact({ ssn: '123-45-6789' }, ['ssn']) as Record<string, unknown>;
    expect(out.ssn).toBe('[REDACTED]');
  });

  test('leaves primitives and non-sensitive structures untouched', () => {
    expect(redact('hello')).toBe('hello');
    expect(redact(42)).toBe(42);
    expect(redact(null)).toBe(null);
    expect(redact({ count: 3, items: ['a', 'b'] })).toEqual({ count: 3, items: ['a', 'b'] });
  });

  test('does not infinite-loop on circular references', () => {
    const obj: Record<string, unknown> = { name: 'x' };
    obj.self = obj;
    expect(() => redact(obj)).not.toThrow();
  });
});
