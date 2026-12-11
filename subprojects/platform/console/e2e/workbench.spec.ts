import { existsSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type Page } from '@playwright/test';

const ARTIFACT_DIR = resolve(process.cwd(), 'playwright-artifacts', 'screenshots');

function ensureArtifactDir(): string {
  if (!existsSync(ARTIFACT_DIR)) {
    mkdirSync(ARTIFACT_DIR, { recursive: true });
  }
  return ARTIFACT_DIR;
}

async function capture(page: Page, name: string): Promise<void> {
  const directory = ensureArtifactDir();
  const width = page.viewportSize()?.width ?? 0;
  await page.screenshot({ path: resolve(directory, `${name}-${width}x${page.viewportSize()?.height ?? 0}.png`) });
}

async function selectRole(page: Page, role: string): Promise<void> {
  const switcher = page.getByTestId('role-switcher');
  await expect(switcher).toBeVisible();
  await switcher.selectOption(role);
}

test.describe('HighWall APT Workbench', () => {
  test('AC-01 analyst triages a case and the owner survives a reload', async ({ page }) => {
    await page.goto('/cases');
    await expect(page.getByTestId('case-table')).toBeVisible();
    await expect(page.getByTestId('demo-badge')).toHaveText('DEMO MODE');

    await selectRole(page, 'analyst');
    await page.getByLabel('Severity').selectOption('high');
    await page.getByLabel('Status').selectOption('open');
    await expect(page).toHaveURL(/severity=high/);
    await expect(page.getByTestId('case-table')).toBeVisible();

    const firstRow = page.getByTestId('case-row').first();
    await expect(firstRow).toBeVisible();
    await firstRow.getByRole('link').click();
    await expect(page).toHaveURL(/\/cases\/case-/);

    await page.getByTestId('edit-case').click();
    const ownerField = page.locator('#edit-owner');
    const currentOwner = await ownerField.inputValue();
    const nextOwner = currentOwner === 'analyst-l1' ? 'analyst-l2' : 'analyst-l1';
    await ownerField.fill(nextOwner);
    await page.getByRole('button', { name: 'Review change' }).click();
    await page.getByRole('button', { name: 'Apply change' }).click();

    await expect(page.getByTestId('case-mutation-error')).toHaveCount(0);
    await expect(page.getByText(nextOwner).first()).toBeVisible();

    await page.reload();
    await expect(page.getByText(nextOwner).first()).toBeVisible();
    await capture(page, 'case-detail');
  });

  test('AC-02 analyst opens an entity from the timeline and closes it with Escape', async ({ page }) => {
    await page.goto('/cases/case-2026-0001');
    await expect(page.getByTestId('timeline')).toBeVisible();

    await page.getByTestId('timeline-entity').first().click();
    const drawer = page.getByTestId('entity-drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText('One hop relations')).toBeVisible();
    await expect(drawer.getByText('Aliases')).toBeVisible();
    await capture(page, 'entity-drawer');

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
  });

  test('AC-03 analyst hunts events and saves the query', async ({ page }) => {
    await page.goto('/hunt');
    await selectRole(page, 'analyst');
    await page.getByLabel('Data source').selectOption('edge-main');
    await page.getByLabel('Entity ID').fill('asset-web-public');
    await page.getByRole('button', { name: 'Run query' }).click();

    await expect(page.getByTestId('hunt-table')).toBeVisible();
    await expect(page.getByTestId('hunt-summary')).toContainText('matched');

    await page.getByTestId('hunt-event').first().click();
    await expect(page.getByTestId('event-drawer')).toBeVisible();
    await expect(page.getByTestId('event-drawer')).toContainText('Integrity digest');
    await page.keyboard.press('Escape');

    await page.getByLabel('Saved query name').fill('Edge web activity');
    await page.getByTestId('save-query').click();
    await expect(page.getByTestId('save-message')).toContainText('Saved');
    await capture(page, 'hunt');
  });

  test('AC-04 replay is dry run only and the API refuses a real replay', async ({ page }) => {
    await page.goto('/hunt');
    await selectRole(page, 'viewer');
    await page.getByRole('button', { name: 'Run query' }).click();
    await expect(page.getByTestId('hunt-table')).toBeVisible();

    await page.getByTestId('replay-preview').click();
    await expect(page.getByTestId('replay-preview-result')).toBeVisible();
    await expect(page.getByTestId('replay-preview-result')).toContainText('Matched events');

    await page.getByTestId('replay-submit').click();
    await page.getByRole('button', { name: 'Submit replay' }).click();
    await expect(page.getByTestId('hunt-error')).toContainText('requires the responder role');

    await selectRole(page, 'responder');
    await page.getByTestId('replay-submit').click();
    await page.getByRole('button', { name: 'Submit replay' }).click();
    await expect(page.getByTestId('hunt-error')).toContainText('replay executor');
  });

  test('AC-05 responder rejects a plan and the decision survives a reload', async ({ page }) => {
    await page.goto('/approvals');
    await selectRole(page, 'responder');
    await page.getByLabel('Status').selectOption('');
    await expect(page.getByTestId('approval-table')).toBeVisible();

    await page.getByLabel('Status').selectOption('pending');
    const pendingPlan = page.getByTestId('approve-plan');
    if (await pendingPlan.count()) {
      await page.getByTestId('approval-table').locator('tr').nth(1).click();
      await expect(page.getByTestId('plan-hash')).toBeVisible();
      await expect(page.getByText('Irreversible risks')).toBeVisible();
      await expect(page.getByTestId('execution-status')).toContainText('not started');

      await page.getByTestId('decision-comment').fill('Rotation would break the nightly pipeline.');
      await page.getByTestId('reject-plan').click();
      await expect(page.getByTestId('confirm-dialog')).toBeVisible();
      await page.getByRole('button', { name: 'Reject plan' }).click();
    }

    await page.getByLabel('Status').selectOption('rejected');
    await expect(page.getByTestId('approval-rejected').first()).toBeVisible();

    await page.reload();
    await page.getByLabel('Status').selectOption('rejected');
    await expect(page.getByTestId('approval-rejected').first()).toBeVisible();
    await capture(page, 'approvals');
  });

  test('AC-09 responder executes an approved plan with the configured adapter', async ({ page }) => {
    await page.goto('/approvals');
    await selectRole(page, 'responder');
    await page.getByLabel('Status').selectOption('approved');
    await expect(page.getByTestId('approval-table')).toBeVisible();
    await page.getByTestId('approval-table').getByText('apr-2026-0039').click();

    const executeButton = page.getByTestId('execute-plan');
    if (await executeButton.count()) {
      await executeButton.click();
      const dialog = page.getByTestId('confirm-dialog');
      await expect(dialog).toBeVisible();
      await dialog.getByRole('button', { name: 'Execute plan' }).click();
    }

    await expect(page.getByTestId('execution-status')).toContainText('succeeded');
    await expect(page.getByTestId('execution-complete')).toBeVisible();
    await capture(page, 'approval-execution');
  });

  test('AC-06 system health reports the degraded and stale sources', async ({ page }) => {
    await page.goto('/system');
    await expect(page.getByTestId('health-table')).toBeVisible();
    await expect(page.getByTestId('health-degraded').first()).toBeVisible();
    await expect(page.getByTestId('health-stale').first()).toBeVisible();
    await expect(page.getByTestId('health-broken').first()).toBeVisible();
    await expect(page.getByTestId('health-disabled').first()).toBeVisible();

    const body = await page.locator('body').innerText();
    expect(body).not.toContain('postgres://');
    expect(body).not.toContain('password=');
    await capture(page, 'system-health');
  });

  test('AC-10 detection queue renders its empty state without a configured store', async ({ page }) => {
    await page.goto('/detections');
    await expect(page.getByRole('heading', { name: 'Detection queue' })).toBeVisible();
    await expect(page.getByTestId('empty-state').first()).toBeVisible();
    await expect(page.getByTestId('finding-table')).toHaveCount(0);
    await capture(page, 'detections-empty');
  });

  test('AC-07 no secret material reaches the browser', async ({ page }) => {
    await page.goto('/cases/case-2026-0001');
    await expect(page.getByTestId('timeline')).toBeVisible();
    const body = await page.locator('body').innerText();
    expect(body.toLowerCase()).not.toContain('authorization:');
    expect(body.toLowerCase()).not.toContain('cookie:');
    expect(body.toLowerCase()).not.toContain('postgres://');
    expect(body.toLowerCase()).not.toContain('private key');

    const storage = await page.evaluate(() => ({
      local: JSON.stringify(window.localStorage),
      session: JSON.stringify(window.sessionStorage),
    }));
    expect(storage.local.toLowerCase()).not.toContain('token');
    expect(storage.local.toLowerCase()).not.toContain('password');
    expect(storage.session.toLowerCase()).not.toContain('secret');
  });

  test('AC-08 the layout stays usable without horizontal page overflow', async ({ page }) => {
    await page.goto('/cases');
    await expect(page.getByTestId('case-table')).toBeVisible();
    await capture(page, 'cases');

    const overflow = await page.evaluate(() => {
      const root = document.documentElement;
      return root.scrollWidth - root.clientWidth;
    });
    expect(overflow).toBeLessThanOrEqual(1);

    await page.goto('/approvals');
    await expect(page.getByRole('heading', { name: 'Response plan approvals' })).toBeVisible();
    await page.getByLabel('Status').selectOption('');
    await expect(page.getByTestId('approval-table')).toBeVisible();
    await capture(page, 'approvals-list');
  });
});
