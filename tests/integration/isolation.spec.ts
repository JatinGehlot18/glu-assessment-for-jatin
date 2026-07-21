import { test, expect, chromium, type Browser } from '@playwright/test';
import { rm } from 'node:fs/promises';
import { AuthStateManager } from '../../src/index.js';
import { startMockLoginApp, type MockLoginApp } from '../fixtures/mock-login-app/server.js';
import { makeLoginFlow } from '../fixtures/loginFlow.js';
import { generateTestKey, makeTempStorageDir } from '../fixtures/testEnv.js';

test.describe('session isolation', () => {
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

  test('isolates sessions by user within the same environment', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const a = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    const b = await manager.ensureAuthenticated({ userId: 'user-2', browser, login });
    expect(app.loginCount()).toBe(2); // distinct users each get their own login
    await a.context.close();
    await b.context.close();

    const metaA = await manager.getSessionMetadata('user-1');
    const metaB = await manager.getSessionMetadata('user-2');
    expect(metaA).not.toBeNull();
    expect(metaB).not.toBeNull();
    expect(metaA!.userKeyHash).not.toBe(metaB!.userKeyHash);
  });

  test('invalidating one user session never affects another', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    await (await manager.ensureAuthenticated({ userId: 'user-1', browser, login })).context.close();
    await (await manager.ensureAuthenticated({ userId: 'user-2', browser, login })).context.close();

    await manager.invalidate('user-1');

    expect(await manager.getSessionMetadata('user-1')).toBeNull();
    expect(await manager.getSessionMetadata('user-2')).not.toBeNull();
  });

  test('isolates sessions by environment for the same user', async () => {
    const login = makeLoginFlow(app.url);
    const staging = new AuthStateManager({ environment: 'staging', storageDir });
    const production = new AuthStateManager({ environment: 'production', storageDir });

    await (await staging.ensureAuthenticated({ userId: 'user-1', browser, login })).context.close();
    await (await production.ensureAuthenticated({ userId: 'user-1', browser, login })).context.close();

    // Same user, different environments => two independent sessions, two logins.
    expect(app.loginCount()).toBe(2);

    const metaStaging = await staging.getSessionMetadata('user-1');
    const metaProduction = await production.getSessionMetadata('user-1');
    expect(metaStaging!.environment).toBe('staging');
    expect(metaProduction!.environment).toBe('production');

    // Reusing within an environment still works and doesn't touch the other environment.
    const reused = await staging.ensureAuthenticated({ userId: 'user-1', browser, login });
    expect(reused.reauthenticated).toBe(false);
    expect(app.loginCount()).toBe(2);
    await reused.context.close();
  });

  test('isolates sessions by tenant for the same user and environment', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const tenantA = await manager.ensureAuthenticated({
      userId: 'shared-user@example.com',
      tenantId: 'tenant-acme',
      browser,
      login,
    });
    const tenantB = await manager.ensureAuthenticated({
      userId: 'shared-user@example.com',
      tenantId: 'tenant-globex',
      browser,
      login,
    });

    // Same userId, same environment, different tenants => two independent sessions.
    expect(app.loginCount()).toBe(2);
    await tenantA.context.close();
    await tenantB.context.close();

    const metaA = await manager.getSessionMetadata('shared-user@example.com', 'tenant-acme');
    const metaB = await manager.getSessionMetadata('shared-user@example.com', 'tenant-globex');
    expect(metaA!.tenantId).toBe('tenant-acme');
    expect(metaB!.tenantId).toBe('tenant-globex');
    expect(metaA!.userKeyHash).toBe(metaB!.userKeyHash); // same user, proving tenant is what separates them

    // Reusing within a tenant works and doesn't touch the other tenant.
    const reused = await manager.ensureAuthenticated({
      userId: 'shared-user@example.com',
      tenantId: 'tenant-acme',
      browser,
      login,
    });
    expect(reused.reauthenticated).toBe(false);
    expect(app.loginCount()).toBe(2);
    await reused.context.close();

    // Invalidating one tenant's session never affects the other tenant.
    await manager.invalidate('shared-user@example.com', 'tenant-acme');
    expect(await manager.getSessionMetadata('shared-user@example.com', 'tenant-acme')).toBeNull();
    expect(await manager.getSessionMetadata('shared-user@example.com', 'tenant-globex')).not.toBeNull();
  });

  test('defaults to a stable tenant so single-tenant callers are unaffected', async () => {
    const manager = new AuthStateManager({ environment: 'test', storageDir });
    const login = makeLoginFlow(app.url);

    const withoutTenant = await manager.ensureAuthenticated({ userId: 'user-1', browser, login });
    await withoutTenant.context.close();

    const explicitDefault = await manager.ensureAuthenticated({
      userId: 'user-1',
      tenantId: 'default',
      browser,
      login,
    });
    expect(explicitDefault.reauthenticated).toBe(false); // same session, just named explicitly
    expect(app.loginCount()).toBe(1);
    await explicitDefault.context.close();
  });
});
