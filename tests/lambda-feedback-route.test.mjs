import { vi, describe, it, expect, beforeEach } from 'vitest';

vi.mock('../lambda/feedback.mjs', () => ({
  handler: vi.fn().mockResolvedValue({
    statusCode: 201,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: 'FB-2026-000001', status: 'received' }),
  }),
}));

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
  let feedbackHandler;
  let store;

  beforeEach(async () => {
    vi.resetModules();
    const indexMod = await import('../lambda/index.mjs');
    const feedbackMod = await import('../lambda/feedback.mjs');
    store = await import('../lambda/store.mjs');
    handler = indexMod.handler;
    feedbackHandler = feedbackMod.handler;
  });

  it('routes POST /feedback to feedbackHandler', async () => {
    const event = {
      httpMethod: 'POST',
      path: '/feedback',
      headers: { origin: 'https://carto.jaetill.com' },
      body: JSON.stringify({ type: 'bug', description: 'Something broke on the graph page' }),
    };
    const context = { awsRequestId: 'test-request-id' };

    const result = await handler(event, context);

    expect(result.statusCode).toBe(201);
    expect(feedbackHandler).toHaveBeenCalledWith(event, context);
  });

  it('routes OPTIONS /feedback to feedbackHandler', async () => {
    const event = {
      httpMethod: 'OPTIONS',
      path: '/feedback',
      headers: { origin: 'https://carto.jaetill.com' },
      body: null,
    };

    const result = await handler(event, {});

    expect(result.statusCode).toBe(201);
    expect(feedbackHandler).toHaveBeenCalled();
  });

  it('serves other routes without any group/auth check', async () => {
    const event = {
      httpMethod: 'GET',
      path: '/engagements',
      headers: {},
      body: null,
    };

    const result = await handler(event, {});

    expect(result.statusCode).toBe(200);
    expect(store.storeGet).toHaveBeenCalledWith('engagements.json');
  });
});
