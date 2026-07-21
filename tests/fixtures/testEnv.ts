import { randomBytes } from 'node:crypto';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function generateTestKey(): string {
  return randomBytes(32).toString('base64');
}

export async function makeTempStorageDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), 'auth-state-manager-test-'));
}
