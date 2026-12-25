import { beforeEach, describe, it, expect, vi } from 'vitest';

// A stand-in for the local API: one file, with replies that can be held back.
const PATH = '/engagement/e1/data';
let disk;
let failNextSave;
let beforeReply;
let api;

beforeEach(async () => {
  vi.resetModules();
  disk = { notes: [] };
  failNextSave = false;
  beforeReply = async () => {};
  global.fetch = async (_url, options) => {
    const reply = (status, body) => ({ ok: status < 400, status, json: async () => body });
    if (options?.method === 'POST') {
      if (failNextSave) {
        failNextSave = false;
        return reply(500, { error: 'disk full' });
      }
      disk = JSON.parse(options.body);
      return reply(200, { ok: true });
    }
    const seen = JSON.parse(JSON.stringify(disk));
    await beforeReply();
    return reply(200, seen);
  };
  api = await import('../src/js/data/adapters/http.js');
});

const ids = (value) => value.notes.map((n) => n.id).sort();

describe('saving through the HTTP adapter', () => {
  it('saves the edit when a failed save is tried again', async () => {
    const page = await api.apiGet(PATH);
    page.notes.push({ id: 'n1' });
    failNextSave = true;
    await expect(api.apiPost(PATH, page)).rejects.toThrow('disk full');
    await api.apiPost(PATH, page);
    expect(ids(disk)).toEqual(['n1']);
  });

  it('keeps a note added while a refresh is loading', async () => {
    const page = await api.apiGet(PATH);
    disk = { notes: [{ id: 'from-scan' }] };
    let release;
    beforeReply = () => new Promise((r) => (release = r));
    const refresh = api.apiRefresh(
      PATH,
      () => page,
      (m) => Object.assign(page, m),
    );
    await vi.waitFor(() => expect(release).toBeDefined());

    page.notes = [...page.notes, { id: 'n1' }];
    const save = api.apiPost(PATH, page);
    beforeReply = async () => {};
    release();
    await Promise.all([refresh, save]);
    expect(ids(page)).toEqual(['from-scan', 'n1']);

    page.notes = [...page.notes, { id: 'n2' }];
    await api.apiPost(PATH, page);
    expect(ids(disk)).toEqual(['from-scan', 'n1', 'n2']);

    page.notes = page.notes.filter((n) => n.id !== 'n1');
    await api.apiPost(PATH, page);
    expect(ids(disk)).toEqual(['from-scan', 'n2']);
  });

  it('does both of two saves made at once', async () => {
    const page = await api.apiGet(PATH);
    page.notes.push({ id: 'n1' });
    const first = api.apiPost(PATH, page);
    page.notes.push({ id: 'n2' });
    await Promise.all([first, api.apiPost(PATH, page)]);
    expect(ids(disk)).toEqual(['n1', 'n2']);
  });
});
