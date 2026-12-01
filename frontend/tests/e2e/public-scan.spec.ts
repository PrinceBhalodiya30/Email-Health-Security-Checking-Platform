import { expect, test } from '@playwright/test';

test('landing page renders DomainPulse scanner and validates bare domains', async ({
  page,
}) => {
  await page.goto('/');

  await expect(
    page.getByRole('heading', {
      name: /Check Your Store's Email Security/i,
    }),
  ).toBeVisible();

  await page.getByLabel('Store domain').fill('https://invalid-url.com');
  await page.getByRole('button', { name: /Scan Domain/i }).click();

  await expect(page.getByRole('alert')).toContainText(
    /Enter a bare domain only/i,
  );
});
