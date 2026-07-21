import lockfile from 'proper-lockfile';
import { mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { SessionLockTimeoutError } from '../errors.js';

const POLL_INTERVAL_MS = 250;
const STALE_LOCK_MS = 60_000; // a lock older than this is assumed to be from a crashed process

/**
 * Runs `fn` while holding an exclusive, cross-process advisory lock on `path`.
 *
 * Used so that concurrent callers (parallel Playwright workers, multiple processes) never
 * race to log in for the same user at the same time: only the lock holder may read-check
 * and, if needed, write a fresh session; everyone else waits and then re-checks the file
 * rather than blindly logging in again.
 */
export async function withSessionLock<T>(
  path: string,
  lockTimeoutMs: number,
  fn: () => Promise<T>,
): Promise<T> {
  await mkdir(dirname(path), { recursive: true });

  let release: () => Promise<void>;
  try {
    release = await lockfile.lock(path, {
      realpath: false, // the session file may not exist yet on first run
      stale: STALE_LOCK_MS,
      retries: {
        retries: Math.max(1, Math.ceil(lockTimeoutMs / POLL_INTERVAL_MS)),
        minTimeout: POLL_INTERVAL_MS,
        maxTimeout: POLL_INTERVAL_MS,
        factor: 1,
      },
    });
  } catch {
    throw new SessionLockTimeoutError(
      `Timed out after ${lockTimeoutMs}ms waiting for the session lock on ${path}.`,
    );
  }

  try {
    return await fn();
  } finally {
    await release();
  }
}
