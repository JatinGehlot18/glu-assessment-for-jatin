import { test, expect } from '@playwright/test';
import { parseEnvelope, parseStorageState, isExpired } from '../../src/validation/sessionValidator.js';
import { CorruptedSessionError } from '../../src/errors.js';

function validEnvelope() {
  return {
    version: 1,
    userKeyHash: 'abc123',
    environment: 'test',
    tenantId: 'default',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    iv: 'aXY=',
    authTag: 'dGFn',
    ciphertext: 'Y2lwaGVy',
  };
}

test.describe('validation/sessionValidator', () => {
  test('parseEnvelope accepts a well-formed envelope', () => {
    expect(() => parseEnvelope(validEnvelope())).not.toThrow();
  });

  test('parseEnvelope rejects missing fields', () => {
    const { ciphertext, ...rest } = validEnvelope();
    expect(() => parseEnvelope(rest)).toThrow(CorruptedSessionError);
  });

  test('parseEnvelope rejects non-object input', () => {
    expect(() => parseEnvelope('not-an-object')).toThrow(CorruptedSessionError);
    expect(() => parseEnvelope(null)).toThrow(CorruptedSessionError);
  });

  test('parseStorageState accepts Playwright storageState shape', () => {
    const state = { cookies: [{ name: 'session', value: 'x' }], origins: [] };
    expect(parseStorageState(state)).toEqual(state);
  });

  test('parseStorageState rejects garbage that decrypted "successfully"', () => {
    expect(() => parseStorageState({ hello: 'world' })).toThrow(CorruptedSessionError);
    expect(() => parseStorageState('just a string')).toThrow(CorruptedSessionError);
  });

  test('isExpired is false before expiresAt and true after', () => {
    const now = new Date('2026-01-01T00:00:00.000Z');
    const envelope = { expiresAt: '2026-01-01T00:00:01.000Z' };
    expect(isExpired(envelope, now)).toBe(false);
    expect(isExpired(envelope, new Date('2026-01-01T00:00:02.000Z'))).toBe(true);
  });
});
