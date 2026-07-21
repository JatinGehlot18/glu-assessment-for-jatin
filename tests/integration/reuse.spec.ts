import { test, expect, chromium, type Browser } from '@playwright/test';
import { rm } from 'node:fs/promises';
import { AuthStateManager } from '../../src/index.js';
import { startMockLoginApp, type MockLoginApp } from '../fixtures/mock-login-app/server.js';
import { makeLoginFlow } from '../fixtures/loginFlow.js';
import { generateTestKey, makeTempStorageDir } from '../fixtures/testEnv.js';

test.describe('session reuse', () => {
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

  test('reuses a saved session instead of logging in again', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(first.reauthenticated).toBe(true);
    expect(app.loginCount()).toBe(1);
    await first.context.close();

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(second.reauthenticated).toBe(false);
    expect(app.loginCount()).toBe(1); // no additional login performed

    const page = await second.context.newPage();
    await page.goto(`${app.url}/account`);
    await expect(page.locator('h1')).toHaveText('Welcome');
    await second.context.close();
  });

  test('reused session carries the same cookies as the original login', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const first = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    const firstState = await first.context.storageState();
    await first.context.close();

    const second = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    const secondState = await second.context.storageState();
    await second.context.close();

    expect(secondState.cookies).toEqual(firstState.cookies);
  });
});
