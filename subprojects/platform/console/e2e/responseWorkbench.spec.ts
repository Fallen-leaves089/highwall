import { expect, test } from '@playwright/test';

/**
 * M4 response workbench: the read-only action catalog, the plan policy and the
 * constrained approve and execute actions.
 */
test.describe('M4 response workbench', () => {
  test('the action catalog shows the risk, TTL and reversibility of every action', async ({ page }) => {
    await page.goto('/approvals');
    await page.getByTestId('open-catalog').click();

    const drawer = page.getByTestId('action-catalog-drawer');
    await expect(drawer).toBeVisible();
    const entries = drawer.getByTestId('catalog-action');
    await expect(entries).toHaveCount(3);

    const quarantine = entries.filter({ hasText: 'quarantine_endpoint' }).first();
    await expect(quarantine.getByTestId('catalog-reversible')).toContainText('Reversible');
    await expect(quarantine.getByText('release_endpoint')).toBeVisible();
    await expect(quarantine.getByTestId('catalog-executor-support')).toContainText('Not reported by the API');

    const rotate = entries.filter({ hasText: 'rotate_service_credential' }).first();
    await expect(rotate.getByTestId('catalog-irreversible')).toBeVisible();
    await expect(rotate.getByTestId('catalog-irreversible-warning')).toBeVisible();
  });

  test('a valid plan shows the policy state and allows a responder to approve', async ({ page }) => {
    await page.goto('/approvals');
    await page.getByTestId('role-switcher').selectOption('responder');

    await expect(page.getByTestId('policy-valid')).toBeVisible();
    await expect(page.getByTestId('approve-plan')).toBeEnabled();
    await expect(page.getByTestId('reject-plan')).toBeEnabled();
  });

  test('a viewer only reads the plan', async ({ page }) => {
    await page.goto('/approvals');
    await page.getByTestId('role-switcher').selectOption('viewer');

    await expect(page.getByTestId('policy-panel')).toBeVisible();
    await expect(page.getByTestId('approve-plan')).toHaveCount(0);
    await expect(page.getByTestId('reject-plan')).toHaveCount(0);
    await expect(page.getByTestId('execute-plan')).toHaveCount(0);
  });

  test('the plan builder is hidden from a viewer and offered to an analyst', async ({ page }) => {
    await page.goto('/approvals');
    await page.getByTestId('role-switcher').selectOption('viewer');
    await expect(page.getByTestId('open-builder')).toHaveCount(0);

    await page.getByTestId('role-switcher').selectOption('analyst');
    await expect(page.getByTestId('open-builder')).toBeVisible();
  });

  test('the approvals page stays usable at 320, 768 and 1440 pixels', async ({ page }) => {
    for (const width of [320, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('/approvals');
      await expect(page.getByTestId('policy-panel')).toBeVisible();
      const overflow = await page.evaluate(() => {
        const root = document.documentElement;
        return root.scrollWidth - root.clientWidth;
      });
      expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(1);
    }
  });
});
