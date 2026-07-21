import { test, expect, chromium, type Browser } from '@playwright/test';
import { rm } from 'node:fs/promises';
import { AuthStateManager } from '../../src/index.js';
import { startMockLoginApp, type MockLoginApp } from '../fixtures/mock-login-app/server.js';
import { makeLoginFlow } from '../fixtures/loginFlow.js';
import { generateTestKey, makeTempStorageDir } from '../fixtures/testEnv.js';

test.describe('session expiry', () => {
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

  test('re-authenticates exactly once when the stored session has expired', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir, ttlMs: 50 });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(first.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(1);
    await first.context.close();

    await new Promise((resolve) => setTimeout(resolve, 150)); // let ttlMs elapse

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(2);

    const page = await second.context.newPage();
    await page.goto(`${app.url}/account`);
    await expect(page.locator('h1')).toHaveText('Welcome');
    await second.context.close();
  });

  test('does not re-authenticate while the session is still within its TTL', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir, ttlMs: 60_000 });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    await first.context.close();

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(false);
    expect(app.loginCount()).toBe(1);
    await second.context.close();
  });
});
