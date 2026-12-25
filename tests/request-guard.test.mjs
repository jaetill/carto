import { describe, it, expect } from 'vitest';
import { requestAllowed } from '../lambda/local/lib/request-guard.mjs';

const host = '127.0.0.1:8787';

describe('requestAllowed', () => {
  it('accepts the Carto UI and local command-line tools', () => {
    expect(requestAllowed({ host, origin: 'http://localhost:5173' })).toBe(true);
    expect(requestAllowed({ host: 'localhost:8787', origin: 'http://127.0.0.1:5173' })).toBe(true);
    expect(requestAllowed({ host })).toBe(true);
  });

  it('rejects other sites, sandboxed pages and look-alike names', () => {
    for (const origin of ['https://evil.example', 'null', '', 'http://localhost.evil.example']) {
      expect(requestAllowed({ host, origin })).toBe(false);
    }
  });

  it('rejects a site that points its own name at this machine', () => {
    expect(requestAllowed({ host: 'evil.example:8787' })).toBe(false);
    expect(requestAllowed({})).toBe(false);
  });
});
