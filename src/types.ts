import type { Browser, BrowserContext, Page } from '@playwright/test';
import type { EncryptedPayload } from './crypto/encryption.js';

export const ENVELOPE_VERSION = 1;

/** On-disk shape. Metadata fields stay outside the ciphertext so expiry can be checked
 * without decrypting; `iv`/`authTag`/`ciphertext` hold the encrypted Playwright storageState. */
export interface StoredSessionEnvelope extends EncryptedPayload {
  version: number;
  userKeyHash: string;
  environment: string;
  tenantId: string;
  createdAt: string; // ISO 8601
  expiresAt: string; // ISO 8601
}

/** Non-sensitive view of a session, safe to log or return to callers. */
export interface SessionMetadata {
  userKeyHash: string;
  environment: string;
  tenantId: string;
  createdAt: string;
  expiresAt: string;
}

export type LoginFn = (args: { context: BrowserContext; page: Page }) => Promise<void>;

export interface EnsureAuthenticatedParams {
  /** Raw user identifier, e.g. an email or account id. Hashed before it ever touches a
   * filename, log line, or error message. Only unique per `tenantId` — the same `userId`
   * in two different tenants is treated as two different sessions. */
  userId: string;
  /** Logical tenant/org identifier. Defaults to `"default"` for single-tenant callers.
   * Namespaces storage alongside `environment` and `userId` so the same `userId` string
   * in different tenants never collides. */
  tenantId?: string;
  browser: Browser;
  login: LoginFn;
  /** Extra Playwright newContext() options merged in when creating the returned context. */
  contextOptions?: Parameters<Browser['newContext']>[0];
}

export interface EnsureAuthenticatedResult {
  context: BrowserContext;
  /** True if a fresh login ran this call; false if an existing valid session was reused. */
  reauthenticated: boolean;
}

export interface AuthStateManagerOptions {
  /** Logical environment name (e.g. "local", "staging", "production"). Namespaces storage
   * alongside userId so sessions never cross environments. */
  environment: string;
  /** Directory to store encrypted session envelopes. Defaults to ".auth". */
  storageDir?: string;
  /** Env var holding the base64 AES-256 key. Defaults to "AUTH_STATE_ENCRYPTION_KEY". */
  encryptionKeyEnvVar?: string;
  /** How long a freshly-created session is considered valid. Defaults to 12 hours. */
  ttlMs?: number;
  /** Max time to wait to acquire the per-session lock before giving up. Defaults to 30s. */
  lockTimeoutMs?: number;
  /** Override how userId is turned into a storage key. Defaults to sha256(userId). */
  hashUserId?: (userId: string) => string;
}
