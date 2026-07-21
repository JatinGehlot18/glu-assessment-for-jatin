import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { CorruptedSessionError } from '../errors.js';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // recommended for GCM

export interface EncryptedPayload {
  iv: string; // base64
  authTag: string; // base64
  ciphertext: string; // base64
}

/** Encrypts `plaintext` with AES-256-GCM. GCM's auth tag provides integrity, so no
 * separate checksum is needed — a corrupted/tampered ciphertext fails to decrypt. */
export function encrypt(plaintext: string, key: Buffer): EncryptedPayload {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * Decrypts a payload produced by `encrypt`. Throws `CorruptedSessionError` (never the raw
 * crypto error, which could include sensitive buffer contents) if the key is wrong or the
 * ciphertext/tag has been tampered with or truncated.
 */
export function decrypt(payload: EncryptedPayload, key: Buffer): string {
  try {
    const iv = Buffer.from(payload.iv, 'base64');
    const authTag = Buffer.from(payload.authTag, 'base64');
    const ciphertext = Buffer.from(payload.ciphertext, 'base64');

    const decipher = createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
  } catch {
    throw new CorruptedSessionError(
      'Failed to decrypt session envelope: wrong key or corrupted/tampered data.',
    );
  }
}
