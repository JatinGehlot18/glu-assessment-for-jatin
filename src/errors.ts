/** Thrown for bad configuration (missing/malformed encryption key, invalid options). */
export class AuthStateConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthStateConfigError';
  }
}

/** Thrown when a stored session envelope cannot be decrypted or fails schema validation. */
export class CorruptedSessionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CorruptedSessionError';
  }
}

/**
 * Thrown when the single controlled re-authentication attempt fails.
 * The manager never retries automatically after this — the caller decides what to do next.
 */
export class AuthenticationFailedError extends Error {
  constructor(message: string, override readonly cause?: unknown) {
    super(message);
    this.name = 'AuthenticationFailedError';
  }
}

/** Thrown when a session lock cannot be acquired within lockTimeoutMs. */
export class SessionLockTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SessionLockTimeoutError';
  }
}
