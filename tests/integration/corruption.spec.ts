import { test, expect, chromium, type Browser } from '@playwright/test';
import { rm, writeFile, readFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { AuthStateManager } from '../../src/index.js';
import { startMockLoginApp, type MockLoginApp } from '../fixtures/mock-login-app/server.js';
import { makeLoginFlow } from '../fixtures/loginFlow.js';
import { generateTestKey, makeTempStorageDir } from '../fixtures/testEnv.js';

function sessionPathFor(storageDir: string, environment: string, userId: string, tenantId = 'default'): string {
  const userKeyHash = createHash('sha256').update(userId).digest('hex');
  return join(storageDir, environment, tenantId, `${userKeyHash}.session.json`);
}

test.describe('corrupted session handling', () => {
  let app: MockLoginApp;
  let browser: Browser;
  let storageDir: string;

  test.beforeAll(async () => {
    process.env.AUTH_STATE_ENCRYPTION_KEY = generateTestKey();
    app = await startMockLoginApp();
    browser = await chromium.launch();
  });

  test.afterAll(async () => {
    await browser.close();
    await app.close();
  });

  test.beforeEach(async () => {
    storageDir = await makeTempStorageDir();
    app.reset();
  });

  test.afterEach(async () => {
    await rm(storageDir, { recursive: true, force: true });
  });

  test('recovers from a session file that is not valid JSON', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    await first.context.close();
    expect(app.loginCount()).toBe(1);

    const sessionPath = sessionPathFor(storageDir, 'test', 'user-1');
    await writeFile(sessionPath, 'not-json-at-all{{{');

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(2);
    await second.context.close();

    const filesAfter = await readdir(join(storageDir, 'test', 'default'));
    expect(filesAfter.some((f) => f.includes('.corrupted-'))).toBe(true);
  });

  test('recovers from a tampered ciphertext (fails GCM auth tag check)', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    await first.context.close();
    expect(app.loginCount()).toBe(1);

    const sessionPath = sessionPathFor(storageDir, 'test', 'user-1');
    const envelope = JSON.parse(await readFile(sessionPath, 'utf8'));
    envelope.ciphertext = Buffer.from('totally-different-bytes').toString('base64');
    await writeFile(sessionPath, JSON.stringify(envelope));

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(2);
    await second.context.close();
  });

  test('recovers from an envelope missing required fields', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    await first.context.close();

    const sessionPath = sessionPathFor(storageDir, 'test', 'user-1');
    await writeFile(sessionPath, JSON.stringify({ version: 1 })); // missing everything else

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(2);
    await second.context.close();
  });
});
