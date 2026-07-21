import type { LoginFn } from '../../src/index.js';
import { MOCK_CREDENTIALS } from './mock-login-app/server.js';

/** A standard `login()` callback against the mock login app, for use with AuthStateManager. */
export function makeLoginFlow(baseUrl: string): LoginFn {
  return async ({ page }) => {
    await page.goto(`${baseUrl}/`);
    await page.fill('input[name="email"]', MOCK_CREDENTIALS.email);
    await page.fill('input[name="password"]', MOCK_CREDENTIALS.password);
    await Promise.all([page.waitForURL(`${baseUrl}/account`), page.click('button[type="submit"]')]);
  };
}
