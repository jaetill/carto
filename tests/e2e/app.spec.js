import { test, expect } from '@playwright/test';

// Collects uncaught errors and answers every request that leaves localhost.
// `answer(url, request)` returns the JSON to send, or undefined to refuse.
async function setUp(page, answer = () => undefined) {
  const problems = [];
  page.on('pageerror', (err) => problems.push(`uncaught: ${err.message}`));
  await page.route(
    (url) => url.hostname !== 'localhost',
    (route) => {
      const url = new URL(route.request().url());
      const json = answer(url, route.request());
      if (json === undefined) {
        problems.push(`unexpected request: ${route.request().method()} ${url.href}`);
        return route.abort();
      }
      const status = json?.status ?? 200;
      return route.fulfill({
        status,
        contentType: 'application/json',
        headers: { 'access-control-allow-origin': '*' },
        body: JSON.stringify(json?.body ?? json),
      });
    },
  );
  return problems;
}

const ENGAGEMENT = { id: 'e1', name: 'Test Engagement', client: 'Example Co', status: 'active' };

function backend(url) {
  if (url.pathname === '/engagements') return [ENGAGEMENT];
  if (url.pathname === '/engagement/e1/data') return {};
  if (url.pathname === '/engagement/e1/suggestions') return { topCommands: [], perHost: {} };
  if (/^\/engagement\/e1\/(snapshots|imports)$/.test(url.pathname)) return [];
  return undefined;
}

test('lists engagements and opens one', async ({ page }) => {
  const problems = await setUp(page, backend);
  await page.goto('/');

  await page.getByRole('button', { name: /Test Engagement/ }).click();
  await expect(page.getByRole('button', { name: 'Overview' })).toBeVisible();
  for (const name of ['Analytics', 'Credentials', 'Ingest Errors']) {
    await page.getByRole('button', { name, exact: true }).click();
    await expect(page.getByRole('button', { name: 'Overview' })).toBeVisible();
  }
  expect(problems).toEqual([]);
});
