import { createHash } from 'node:crypto';
import { FileStateStore } from './storage/FileStateStore.js';
import { withSessionLock } from './storage/lock.js';
import { loadEncryptionKey } from './crypto/keyProvider.js';
import { encrypt, decrypt } from './crypto/encryption.js';
import { parseEnvelope, parseStorageState, isExpired } from './validation/sessionValidator.js';
import { CorruptedSessionError, AuthenticationFailedError } from './errors.js';
import { defaultLogger, type Logger } from './logger.js';
import {
  ENVELOPE_VERSION,
  type AuthStateManagerOptions,
  type EnsureAuthenticatedParams,
  type EnsureAuthenticatedResult,
  type SessionMetadata,
  type StoredSessionEnvelope,
} from './types.js';

const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000;
const DEFAULT_LOCK_TIMEOUT_MS = 30_000;
const DEFAULT_STORAGE_DIR = '.auth';
const DEFAULT_ENCRYPTION_KEY_ENV_VAR = 'AUTH_STATE_ENCRYPTION_KEY';
const DEFAULT_TENANT_ID = 'default';

function defaultHashUserId(userId: string): string {
  return createHash('sha256').update(userId).digest('hex');
}

/**
 * Manages Playwright authentication state: encrypts and reuses sessions across runs,
 * isolates them per user + tenant + environment, and safely re-authenticates exactly once
 * when a session is missing, expired, or corrupted. See README for design and security notes.
 */
export class AuthStateManager {
  private readonly store: FileStateStore;
  private readonly environment: string;
  private readonly encryptionKeyEnvVar: string;
  private readonly ttlMs: number;
  private readonly lockTimeoutMs: number;
  private readonly hashUserId: (userId: string) => string;
  private readonly logger: Logger;

  constructor(options: AuthStateManagerOptions, logger: Logger = defaultLogger) {
    if (!options.environment || options.environment.trim().length === 0) {
      throw new Error('AuthStateManager requires a non-empty `environment`.');
    }
    this.environment = options.environment;
    this.store = new FileStateStore(options.storageDir ?? DEFAULT_STORAGE_DIR);
    this.encryptionKeyEnvVar = options.encryptionKeyEnvVar ?? DEFAULT_ENCRYPTION_KEY_ENV_VAR;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.lockTimeoutMs = options.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
    this.hashUserId = options.hashUserId ?? defaultHashUserId;
    this.logger = logger;
  }

  /**
   * Returns a Playwright `BrowserContext` authenticated as `userId` (optionally scoped to
   * `tenantId`). Reuses a valid stored session if one exists; otherwise performs exactly
   * one login and persists the result. Safe under concurrent calls for the same
   * user+tenant: only one caller performs the login, others wait and reuse its result.
   */
  async ensureAuthenticated(params: EnsureAuthenticatedParams): Promise<EnsureAuthenticatedResult> {
    const tenantId = params.tenantId ?? DEFAULT_TENANT_ID;
    const userKeyHash = this.hashUserId(params.userId);
    const path = this.store.resolvePath(this.environment, tenantId, userKeyHash);

    return withSessionLock(path, this.lockTimeoutMs, async () => {
      const key = loadEncryptionKey(this.encryptionKeyEnvVar);

      const existingState = await this.tryLoadValidState(path, key, userKeyHash, tenantId);
      if (existingState) {
        this.logger.info('Reusing existing session', {
          userKeyHash,
          tenantId,
          environment: this.environment,
        });
        const context = await params.browser.newContext({
          ...params.contextOptions,
          storageState: existingState as never,
        });
        return { context, reauthenticated: false };
      }

      this.logger.info('No valid session found; performing single re-authentication attempt', {
        userKeyHash,
        tenantId,
        environment: this.environment,
      });

      const context = await params.browser.newContext(params.contextOptions);
      const page = await context.newPage();

      try {
        await params.login({ context, page });
      } catch (err) {
        await context.close().catch(() => {});
        throw new AuthenticationFailedError(
          `login() failed for session ${userKeyHash} (tenant "${tenantId}") in environment ` +
            `"${this.environment}". No session was persisted; this manager does not retry automatically.`,
          err,
        );
      }

      const storageState = await context.storageState();
      await this.persist(path, key, userKeyHash, tenantId, storageState);

      return { context, reauthenticated: true };
    });
  }

  /** Force-deletes a stored session (e.g. for explicit logout or test cleanup). */
  async invalidate(userId: string, tenantId: string = DEFAULT_TENANT_ID): Promise<void> {
    const userKeyHash = this.hashUserId(userId);
    const path = this.store.resolvePath(this.environment, tenantId, userKeyHash);
    await withSessionLock(path, this.lockTimeoutMs, () => this.store.delete(path));
  }

  /** Returns non-sensitive metadata about a stored session, or `null` if none exists /
   * it's unreadable. Never decrypts or returns cookies/tokens. */
  async getSessionMetadata(userId: string, tenantId: string = DEFAULT_TENANT_ID): Promise<SessionMetadata | null> {
    const userKeyHash = this.hashUserId(userId);
    const path = this.store.resolvePath(this.environment, tenantId, userKeyHash);

    let raw: unknown;
    try {
      raw = await this.store.read(path);
    } catch {
      return null;
    }
    if (!raw) return null;

    try {
      const envelope = parseEnvelope(raw);
      return {
        userKeyHash: envelope.userKeyHash,
        environment: envelope.environment,
        tenantId: envelope.tenantId,
        createdAt: envelope.createdAt,
        expiresAt: envelope.expiresAt,
      };
    } catch {
      return null;
    }
  }

  /** Loads and fully validates a stored session (JSON shape, expiry, decryption, and
   * decrypted-content shape). Returns `null` and quarantines/removes the bad file for any
   * failure mode, so the caller can safely fall through to a fresh login. */
  private async tryLoadValidState(
    path: string,
    key: Buffer,
    userKeyHash: string,
    tenantId: string,
  ): Promise<{ cookies: unknown[]; origins: unknown[] } | null> {
    const quarantine = async (reason: string) => {
      this.logger.warn(`${reason}; quarantining session and re-authenticating`, {
        userKeyHash,
        tenantId,
        environment: this.environment,
      });
      await this.store.quarantine(path);
    };

    let raw: unknown;
    try {
      raw = await this.store.read(path);
    } catch (err) {
      if (err instanceof CorruptedSessionError) {
        await quarantine('Session file is not valid JSON');
        return null;
      }
      throw err;
    }
    if (!raw) return null;

    let envelope: StoredSessionEnvelope;
    try {
      envelope = parseEnvelope(raw);
    } catch {
      await quarantine('Session envelope failed schema validation');
      return null;
    }

    if (isExpired(envelope)) {
      this.logger.info('Session expired; re-authenticating', {
        userKeyHash,
        tenantId,
        environment: this.environment,
        expiresAt: envelope.expiresAt,
      });
      await this.store.delete(path);
      return null;
    }

    let plaintext: string;
    try {
      plaintext = decrypt(envelope, key);
    } catch {
      await quarantine('Session decryption failed (wrong key or tampered/corrupted data)');
      return null;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(plaintext);
    } catch {
      await quarantine('Decrypted session was not valid JSON');
      return null;
    }

    try {
      return parseStorageState(parsedJson);
    } catch {
      await quarantine('Decrypted session did not match expected storageState shape');
      return null;
    }
  }

  private async persist(
    path: string,
    key: Buffer,
    userKeyHash: string,
    tenantId: string,
    storageState: unknown,
  ): Promise<void> {
    const payload = encrypt(JSON.stringify(storageState), key);
    const now = new Date();
    const envelope: StoredSessionEnvelope = {
      version: ENVELOPE_VERSION,
      userKeyHash,
      environment: this.environment,
      tenantId,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + this.ttlMs).toISOString(),
      ...payload,
    };
    await this.store.write(path, envelope);
  }
}
