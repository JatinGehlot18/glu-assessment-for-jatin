import { z } from 'zod';
import type { StoredSessionEnvelope } from '../types.js';
import { CorruptedSessionError } from '../errors.js';

const envelopeSchema = z.object({
  version: z.number(),
  userKeyHash: z.string().min(1),
  environment: z.string().min(1),
  tenantId: z.string().min(1),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  iv: z.string().min(1),
  authTag: z.string().min(1),
  ciphertext: z.string().min(1),
});

/** Playwright's `storageState()` shape: https://playwright.dev/docs/api/class-browsercontext#browser-context-storage-state */
const storageStateSchema = z.object({
  cookies: z.array(z.record(z.string(), z.unknown())),
  origins: z.array(z.record(z.string(), z.unknown())),
});

/** Validates the on-disk envelope's structure. Throws `CorruptedSessionError` (not a raw
 * zod error) so callers can treat it identically to a decryption failure. */
export function parseEnvelope(raw: unknown): StoredSessionEnvelope {
  const result = envelopeSchema.safeParse(raw);
  if (!result.success) {
    throw new CorruptedSessionError(
      `Session envelope failed schema validation: ${result.error.issues.map((i) => i.message).join(', ')}`,
    );
  }
  return result.data as StoredSessionEnvelope;
}

/** Validates that decrypted plaintext actually looks like a Playwright storage state,
 * catching the case where decryption "succeeds" (e.g. key reused across incompatible
 * data) but yields garbage. */
export function parseStorageState(raw: unknown): { cookies: unknown[]; origins: unknown[] } {
  const result = storageStateSchema.safeParse(raw);
  if (!result.success) {
    throw new CorruptedSessionError(
      `Decrypted session did not match the expected Playwright storageState shape: ${result.error.issues
        .map((i) => i.message)
        .join(', ')}`,
    );
  }
  return result.data;
}

export function isExpired(envelope: Pick<StoredSessionEnvelope, 'expiresAt'>, now: Date = new Date()): boolean {
  return now.getTime() >= new Date(envelope.expiresAt).getTime();
}
