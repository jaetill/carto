import { test, expect } from '@playwright/test';

// The app only reads the token's claims; the servers check the signature, and
// there are no servers here.
function fakeToken(groups) {
  const claims = {
    'cognito:username': 'tester',
    email: 'tester@example.com',
    'cognito:groups': groups,
  };
  return `x.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.x`;
}

function signIn(page, groups) {
  return page.addInitScript((token) => {
    localStorage.setItem('ct.id.token', token);
    localStorage.setItem('ct.access.token', token);
    localStorage.setItem('ct.expires.at', String(Date.now() + 3_600_000));
  }, fakeToken(groups));
}

// Collects uncaught errors and answers every request that leaves localhost.
// `answer(url, request)` returns the JSON to send, or undefined to refuse.
async function setUp(page, answer = () => undefined) {
  const problems = [];
  page.on('pageerror', (err) => problems.push(`uncaught: ${err.message}`));
  await page.route(
    (url) => url.hostname !== 'localhost',
    (route) => {
      const url = new URL(route.request().url());
      if (url.hostname === 'just.jaetill.com') {
        return route.fulfill({ contentType: 'text/html', body: '<title>Sign-in page</title>' });
      }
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
  if (url.pathname === '/prod/engagements') return [ENGAGEMENT];
  if (url.pathname === '/prod/engagement/e1/data') return {};
  if (/^\/prod\/engagement\/e1\/(snapshots|imports)$/.test(url.pathname)) return [];
  return undefined;
}

test('sends a signed-out visitor to the sign-in page', async ({ page }) => {
  const problems = await setUp(page);
  await page.goto('/');
  await page.waitForURL('https://just.jaetill.com/oauth2/authorize?**');
  expect(new URL(page.url()).searchParams.get('client_id')).toBe('3r633l045s8fse9v1ebubk8re6');
  expect(problems).toEqual([]);
});

test('the sign-in return page reports a failure instead of hanging', async ({ page }) => {
  const problems = await setUp(page);
  await page.goto('/callback.html?error=access_denied');
  await expect(page.locator('#status')).toContainText('Sign-in failed');
  expect(problems).toEqual([]);
});

test('lists engagements and opens one', async ({ page }) => {
  const problems = await setUp(page, backend);
  await signIn(page, ['carto-users']);
  await page.goto('/');

  await page.getByRole('button', { name: /Test Engagement/ }).click();
  await expect(page.getByRole('button', { name: 'Overview' })).toBeVisible();
  for (const name of ['Analytics', 'Credentials', 'Ingest Errors']) {
    await page.getByRole('button', { name, exact: true }).click();
    await expect(page.getByRole('button', { name: 'Overview' })).toBeVisible();
  }
  expect(problems).toEqual([]);
});
