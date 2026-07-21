import { test, expect, chromium, type Browser } from '@playwright/test';
import { rm } from 'node:fs/promises';
import { AuthStateManager } from '../../src/index.js';
import { startMockLoginApp, type MockLoginApp } from '../fixtures/mock-login-app/server.js';
import { makeLoginFlow } from '../fixtures/loginFlow.js';
import { generateTestKey, makeTempStorageDir } from '../fixtures/testEnv.js';

test.describe('concurrent access', () => {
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

  test('N concurrent callers for the same user result in exactly one login', async () => {
    const login = makeLoginFlow(app.url);
    // Separate AuthStateManager instances, like independent callers/workers, all pointed
    // at the same storage directory and environment to exercise the cross-caller file lock.
    const managers = Array.from(
      { length: 5 },
      () => new AuthStateManager({ environment: 'test', storageDir, lockTimeoutMs: 15_000 }),
    );

    const results = await Promise.all(
      managers.map((manager) => manager.ensureAuthenticated({ userId: 'user-1', browser, login })),
    );

    expect(app.loginCount()).toBe(1);
    expect(results.filter((r) => r.reauthenticated)).toHaveLength(1);

    for (const result of results) {
      const page = await result.context.newPage();
      await page.goto(`${app.url}/account`);
      await expect(page.locator('h1')).toHaveText('Welcome');
      await result.context.close();
    }
  });

  test('concurrent callers for different users each get their own login, without blocking on each other', async () => {
    const login = makeLoginFlow(app.url);
    const manager = new AuthStateManager({ environment: 'test', storageDir, lockTimeoutMs: 15_000 });

    const results = await Promise.all([
      manager.ensureAuthenticated({ userId: 'user-a', browser, login }),
      manager.ensureAuthenticated({ userId: 'user-b', browser, login }),
      manager.ensureAuthenticated({ userId: 'user-c', browser, login }),
    ]);

    expect(app.loginCount()).toBe(3);
    expect(results.every((r) => r.reauthenticated)).toBe(true);

    await Promise.all(results.map((r) => r.context.close()));
  });
});
