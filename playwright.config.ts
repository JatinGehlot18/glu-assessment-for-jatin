import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'tests',
  fullyParallel: true,
  workers: process.env.CI ? 2 : undefined,
  reporter: [['list']],
  timeout: 30_000,
  // Never record traces/video by default: this suite exercises encrypted auth-state
  // handling and must not leave plaintext session artifacts on disk (see README's
  // Security Limitations section on Playwright trace/screenshot capture).
  use: {
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
});
