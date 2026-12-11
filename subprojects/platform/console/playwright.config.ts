import { defineConfig, devices } from '@playwright/test';

const API_URL = process.env.WORKBENCH_API_URL ?? 'http://127.0.0.1:18093';
const CONSOLE_URL = process.env.WORKBENCH_CONSOLE_URL ?? 'http://127.0.0.1:5180';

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
      command: 'python -m highwall_console_api --host 127.0.0.1 --port 18093',
      cwd: '../console-api',
      url: `${API_URL}/api/v1/health`,
      env: { WORKBENCH_RESPONSE_EXECUTOR: 'simulated' },
      reuseExistingServer: true,
      timeout: 120_000,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    {
      command: 'npm run preview -- --port 5180 --strictPort',
      url: CONSOLE_URL,
      reuseExistingServer: true,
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
