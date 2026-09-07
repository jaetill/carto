import { vi, describe, it, expect, beforeEach } from 'vitest';

vi.mock('../lambda/lib/sentry.mjs', () => ({
  Sentry: { wrapHandler: (fn) => fn },
}));

vi.mock('../lambda/store.mjs', () => ({ storeGet: vi.fn(), storePut: vi.fn() }));
vi.mock('../lambda/graph.mjs', () => ({
  getTopology: vi.fn(),
  getAttackPaths: vi.fn(),
  addAttackPath: vi.fn(),
  removeAttackPath: vi.fn(),
}));
vi.mock('../lambda/sync.mjs', () => ({
  afterDataSave: vi.fn(),
  afterSnapshotSave: vi.fn(),
  afterImportSave: vi.fn(),
  syncEngagementFull: vi.fn(),
}));

describe('lambda/index.mjs — routing (single-user, no auth)', () => {
  let handler;
  let store;

  beforeEach(async () => {
    vi.resetModules();
    const indexMod = await import('../lambda/index.mjs');
    store = await import('../lambda/store.mjs');
    handler = indexMod.handler;
  });

  it('serves GET /engagements without any group/auth check', async () => {
    const result = await handler(
      { httpMethod: 'GET', path: '/engagements', headers: {}, body: null },
      {},
    );

    expect(result.statusCode).toBe(200);
    expect(store.storeGet).toHaveBeenCalledWith('engagements.json');
  });

  it('returns 404 for an unknown route (no 403 auth wall)', async () => {
    const result = await handler(
      { httpMethod: 'GET', path: '/nope', headers: {}, body: null },
      {},
    );

    expect(result.statusCode).toBe(404);
  });
});
