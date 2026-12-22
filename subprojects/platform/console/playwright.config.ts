import { defineConfig, devices } from '@playwright/test';

/**
 * The end to end run owns its backend and its console server.
 *
 * The ports are deliberately different from the demo instance (14093 / 5180)
 * and `reuseExistingServer` stays false. Reusing a running instance makes the
 * result depend on the environment: a demo instance has no simulated response
 * executor and may serve an outdated bundle, so the same command can fail or
 * mislead depending on what happened to be listening.
 */
const API_PORT = Number(process.env.WORKBENCH_E2E_API_PORT ?? 14094);
const CONSOLE_PORT = Number(process.env.WORKBENCH_E2E_CONSOLE_PORT ?? 5181);
const API_URL = `http://127.0.0.1:${API_PORT}`;
const CONSOLE_URL = `http://127.0.0.1:${CONSOLE_PORT}`;

export default defineConfig({
  testDir: './e2e',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  outputDir: './playwright-artifacts/results',
  use: {
    baseURL: CONSOLE_URL,
    trace: 'off',
    video: 'off',
    screenshot: 'off',
    actionTimeout: 15_000,
  },
  webServer: [
    {
      command: `python -m highwall_console_api --host 127.0.0.1 --port ${API_PORT}`,
      cwd: '../console-api',
      url: `${API_URL}/api/v1/health`,
      env: {
        WORKBENCH_MODE: 'demo',
        WORKBENCH_RESPONSE_EXECUTOR: 'simulated',
        WORKBENCH_API_PORT: String(API_PORT),
      },
      reuseExistingServer: false,
      timeout: 120_000,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    {
      command: `npm run preview -- --port ${CONSOLE_PORT} --strictPort`,
      env: { WORKBENCH_API_URL: API_URL },
      url: CONSOLE_URL,
      reuseExistingServer: false,
      timeout: 180_000,
      stdout: 'ignore',
      stderr: 'pipe',
    },
  ],
  projects: [
    {
      name: 'desktop-1440',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } },
    },
    {
      name: 'desktop-1280',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 } },
    },
    {
      name: 'mobile-390',
      use: { ...devices['Desktop Chrome'], viewport: { width: 390, height: 844 } },
    },
  ],
});
