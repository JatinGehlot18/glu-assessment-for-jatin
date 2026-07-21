import { AuthStateConfigError } from '../errors.js';

const KEY_BYTE_LENGTH = 32; // AES-256

/**
 * Resolves the AES-256 key from an environment variable (base64-encoded).
 * Never logs or echoes the key value, even in error messages.
 */
export function loadEncryptionKey(envVarName: string): Buffer {
  const raw = process.env[envVarName];

  if (!raw || raw.trim().length === 0) {
    throw new AuthStateConfigError(
      `Missing encryption key: environment variable "${envVarName}" is not set. ` +
        'Generate one with `openssl rand -base64 32` and set it before running.',
    );
  }

  const trimmed = raw.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    throw new AuthStateConfigError(
      `Environment variable "${envVarName}" is not valid base64.`,
    );
  }

  const key = Buffer.from(trimmed, 'base64');

  if (key.length !== KEY_BYTE_LENGTH) {
    throw new AuthStateConfigError(
      `Environment variable "${envVarName}" must decode to exactly ${KEY_BYTE_LENGTH} bytes ` +
        `(got ${key.length}). Generate one with \`openssl rand -base64 32\`.`,
    );
  }

  return key;
}
