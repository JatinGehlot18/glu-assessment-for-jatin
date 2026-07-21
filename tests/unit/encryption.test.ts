import { test, expect } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { encrypt, decrypt } from '../../src/crypto/encryption.js';
import { CorruptedSessionError } from '../../src/errors.js';

test.describe('crypto/encryption', () => {
  test('round-trips plaintext through encrypt/decrypt', () => {
    const key = randomBytes(32);
    const plaintext = JSON.stringify({ cookies: [{ name: 'session', value: 'abc123' }], origins: [] });

    const payload = encrypt(plaintext, key);
    expect(payload.ciphertext).not.toContain('abc123'); // never store plaintext secrets
    expect(decrypt(payload, key)).toBe(plaintext);
  });

  test('fails to decrypt with the wrong key', () => {
    const key = randomBytes(32);
    const wrongKey = randomBytes(32);
    const payload = encrypt('secret-data', key);

    expect(() => decrypt(payload, wrongKey)).toThrow(CorruptedSessionError);
  });

  test('fails to decrypt tampered ciphertext', () => {
    const key = randomBytes(32);
    const payload = encrypt('secret-data', key);

    const tampered = { ...payload, ciphertext: Buffer.from('tampered-bytes-xyz').toString('base64') };
    expect(() => decrypt(tampered, key)).toThrow(CorruptedSessionError);
  });

  test('fails to decrypt a truncated ciphertext', () => {
    const key = randomBytes(32);
    const payload = encrypt('secret-data-longer-than-a-few-bytes', key);

    const truncated = { ...payload, ciphertext: payload.ciphertext.slice(0, 8) };
    expect(() => decrypt(truncated, key)).toThrow(CorruptedSessionError);
  });

  test('produces different ciphertext for the same plaintext (random IV)', () => {
    const key = randomBytes(32);
    const a = encrypt('same-plaintext', key);
    const b = encrypt('same-plaintext', key);
    expect(a.ciphertext).not.toBe(b.ciphertext);
    expect(a.iv).not.toBe(b.iv);
  });
});
