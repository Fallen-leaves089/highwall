// The end to end plan creation flow of the M4 response workbench.
import { expect, test } from '@playwright/test';

test.describe('M4 response plan builder', () => {
  test('an analyst fills, previews and creates a response plan', async ({ page }) => {
    await page.goto('/approvals');
    await page.getByTestId('role-switcher').selectOption('analyst');
    await page.getByTestId('open-builder').click();

    const builder = page.getByTestId('response-plan-builder');
    await expect(builder).toBeVisible();

    await page.getByTestId('plan-action').selectOption('quarantine_endpoint');
    await expect(page.getByTestId('plan-action-definition')).toContainText('device');

    await page.getByTestId('plan-target-id').first().fill('device-lt-4412');
    await page.getByTestId('plan-target-value').first().fill('Laptop LT-4412');
    await page.getByTestId('plan-reason').fill('Contain the suspicious workstation.');

    await page.getByTestId('plan-preview').click();
    await expect(page.getByTestId('plan-preview-valid')).toBeVisible();
    await expect(page.getByTestId('plan-submit')).toBeEnabled();

    const created = page.waitForResponse(
      (response) =>
        response.url().endsWith('/api/v1/approvals') && response.request().method() === 'POST',
    );
    await page.getByTestId('plan-submit').click();
    const payload = await (await created).json();
    const approval = payload.data.approval;

    // The builder closes and the console enters the generated pending approval.
    await expect(page.getByTestId('response-plan-builder')).toHaveCount(0);

    const banner = page.getByTestId('created-plan-banner');
    await expect(banner).toBeVisible();
    await expect(banner).toContainText(approval.approval_id);
    await expect(banner).toContainText(approval.plan_sha256);

    // The detail shows exactly the plan the server created.
    await expect(page.getByTestId('plan-hash')).toHaveText(approval.plan_sha256);
    await expect(page.getByTestId('approval-pending').first()).toBeVisible();
    await expect(page.locator('tr.data-table__row--selected')).toContainText(approval.approval_id);
  });
});
