import { mkdir, readFile, writeFile, rename, unlink, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { StoredSessionEnvelope } from '../types.js';
import { CorruptedSessionError } from '../errors.js';

export class FileStateStore {
  constructor(private readonly storageDir: string) {}

  resolvePath(environment: string, tenantId: string, userKeyHash: string): string {
    return join(this.storageDir, environment, tenantId, `${userKeyHash}.session.json`);
  }

  /** Returns the parsed-but-unvalidated envelope JSON, or `null` if no session file exists
   * yet. Throws `CorruptedSessionError` if the file exists but isn't valid JSON. Schema
   * validation of the parsed value is the caller's responsibility (see sessionValidator). */
  async read(path: string): Promise<unknown | null> {
    let raw: string;
    try {
      raw = await readFile(path, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw err;
    }

    try {
      return JSON.parse(raw);
    } catch {
      throw new CorruptedSessionError(`Session file at ${path} is not valid JSON.`);
    }
  }

  /** Writes the envelope atomically: write to a temp file in the same directory, then
   * rename over the target. Rename is atomic on POSIX filesystems, so a crash mid-write
   * never leaves a torn/partial session file. */
  async write(path: string, envelope: StoredSessionEnvelope): Promise<void> {
    await mkdir(dirname(path), { recursive: true });
    const tmpPath = join(dirname(path), `.${randomUUID()}.tmp`);
    await writeFile(tmpPath, JSON.stringify(envelope), { mode: 0o600 });
    await rename(tmpPath, path);
  }

  /** Moves a corrupted file aside for forensics instead of silently overwriting it.
   * The quarantined file still only contains ciphertext, so it's safe to retain. */
  async quarantine(path: string): Promise<void> {
    const quarantinePath = `${path}.corrupted-${Date.now()}`;
    try {
      await rename(path, quarantinePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }
  }

  async delete(path: string): Promise<void> {
    try {
      await unlink(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }
  }

  /** Test/debug helper: wipes the whole storage directory. Not used by AuthStateManager. */
  async clearAll(): Promise<void> {
    await rm(this.storageDir, { recursive: true, force: true });
  }
}
