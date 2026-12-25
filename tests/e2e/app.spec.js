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

test('hosts found by a console scan survive the next save', async ({ page }) => {
  const old = { id: 'h1', ip: '10.0.0.5', hostname: 'old', status: 'observed', createdAt: 1 };
  const found = { ...old, id: 'h2', ip: '10.0.0.6', hostname: 'found-by-scan' };
  const note = { id: 'n1', text: 'delete me', timestamp: 1 };
  let saved = { hosts: [old], notes: [note], credentials: [] };
  const problems = await setUp(page, (url, request) => {
    if (url.pathname === '/exec') {
      saved = { ...saved, hosts: [old, found] }; // what the server does after a scan
      return { exitCode: 0, result: { ingested: true, tool: 'nmap', added: 1, updated: 0 } };
    }
    if (url.pathname === '/engagement/e1/data') {
      if (request.method() === 'POST') saved = request.postDataJSON();
      return saved;
    }
    return backend(url);
  });

  await page.goto('/');
  await page.getByRole('button', { name: /Test Engagement/ }).click();
  await page.locator('#console-btn').click();
  await page.getByPlaceholder('Command, then Enter').fill('nmap 10.0.0.0/24 -oX -');
  await page.keyboard.press('Enter');
  await expect(page.locator('#app-content').getByText('10.0.0.6').first()).toBeVisible();

  await page.locator('#app-content').getByRole('button', { name: '×' }).first().click();
  await expect.poll(() => saved.notes.length).toBe(0);
  expect(saved.hosts.map((h) => h.ip)).toEqual(['10.0.0.5', '10.0.0.6']);
  expect(problems).toEqual([]);
});

test('a save made while the scan is still finishing keeps its hosts, and imported text cannot run', async ({
  page,
}) => {
  const attack = '<img src=x onerror="document.title=`hacked`">';
  const old = { id: 'h1', ip: '10.0.0.5', hostname: attack, os: attack, status: 'observed' };
  const found = { ...old, id: 'h2', ip: '10.0.0.6' };
  let saved = { hosts: [old], notes: [{ id: 'n1', text: 'x', timestamp: 1 }], credentials: [] };
  await setUp(page, (url, request) => {
    if (url.pathname === '/engagement/e1/data') {
      if (request.method() === 'POST') saved = request.postDataJSON();
      return saved;
    }
    return backend(url);
  });
  await page.goto('/');
  await page.getByRole('button', { name: /Test Engagement/ }).click();
  await expect(page.locator('#app-content').getByText('10.0.0.5').first()).toBeVisible();
  saved = { ...saved, hosts: [old, found] };

  await page.locator('#app-content').getByRole('button', { name: '×' }).first().click();
  await expect.poll(() => saved.notes.length).toBe(0);
  expect(saved.hosts.map((h) => h.ip)).toEqual(['10.0.0.5', '10.0.0.6']);
  await expect(page).toHaveTitle('Carto');
});
