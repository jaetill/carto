import { mkdtemp, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect, vi } from 'vitest';

vi.mock('../lambda/graph.mjs', () => ({
  syncPorts: vi.fn(),
  syncVulnerabilities: vi.fn(),
  syncCredentials: vi.fn(),
}));

import { syncPorts } from '../lambda/graph.mjs';
import { ingest } from '../lambda/local/lib/ingest.mjs';
import { outputXmlFile, readFreshFile } from '../lambda/local/lib/scan-file.mjs';
import { afterImportSave } from '../lambda/sync.mjs';

const host = (ip, state) =>
  `<host><status state="${state}"/><address addr="${ip}" addrtype="ipv4"/></host>`;
const scan = (...hosts) => `<?xml version="1.0"?><nmaprun args="nmap">${hosts.join('')}</nmaprun>`;

function memoryApi(saved = null) {
  const api = {
    data: saved,
    ensureEngagement: async () => {},
    getData: async () => api.data,
    saveData: async (_id, d) => (api.data = d),
    getImports: async () => [],
    saveImports: async () => {},
    sync: async () => {},
    getGraph: async () => null,
  };
  return api;
}

describe('ingest', () => {
  it('gives the same address a different id in each engagement', async () => {
    const [a, b] = [memoryApi(), memoryApi()];
    const text = scan(host('10.0.0.5', 'up'));
    await ingest({ text, engagement: 'acme', api: a });
    await ingest({ text, engagement: 'globex', api: b });
    expect(a.data.hosts[0].id).not.toBe(b.data.hosts[0].id);
  });

  it('keeps the id and status of a host it already knows', async () => {
    const api = memoryApi({
      hosts: [{ id: 'host-10.0.0.5', ip: '10.0.0.5', status: 'compromised' }],
    });
    await ingest({ text: scan(host('10.0.0.5', 'up')), engagement: 'acme', api });
    expect(api.data.hosts).toHaveLength(1);
    expect(api.data.hosts[0]).toMatchObject({ id: 'host-10.0.0.5', status: 'compromised' });
  });

  it('keeps both records when two hosts share an address', async () => {
    const api = memoryApi({
      hosts: [
        { id: 'a', ip: '10.0.0.5' },
        { id: 'b', ip: '10.0.0.5' },
      ],
    });
    await ingest({ text: scan(host('10.0.0.5', 'up')), engagement: 'acme', api });
    expect(api.data.hosts.map((h) => h.id)).toEqual(['a', 'b']);
  });

  it('ignores addresses nmap reports as down', async () => {
    const api = memoryApi();
    const text = scan(host('10.0.0.5', 'up'), host('10.0.0.6', 'down'));
    await ingest({ text, engagement: 'acme', api });
    expect(api.data.hosts.map((h) => h.ip)).toEqual(['10.0.0.5']);
  });
});

describe('readFreshFile', () => {
  it('reads a file the scan wrote, and ignores a missing or older one', async () => {
    const file = join(await mkdtemp(join(tmpdir(), 'carto-')), 'scan.xml');
    const startedAt = Date.now();
    expect(await readFreshFile(file, startedAt)).toBeNull();
    await writeFile(file, 'new');
    expect(await readFreshFile(file, startedAt)).toBe('new');
    const anHourAgo = new Date(startedAt - 3_600_000);
    await utimes(file, anHourAgo, anHourAgo);
    expect(await readFreshFile(file, startedAt)).toBeNull();
  });
});

describe('outputXmlFile', () => {
  it('finds the file name, quoted or not, and treats - as none', () => {
    expect(outputXmlFile('nmap 10.0.0.5 -oX scan.xml')).toBe('scan.xml');
    expect(outputXmlFile('nmap -oX "C:/my scans/a.xml" 10.0.0.5')).toBe('C:/my scans/a.xml');
    expect(outputXmlFile('nmap -oX - 10.0.0.5')).toBeNull();
    expect(outputXmlFile('whoami')).toBeNull();
  });
});

describe('graph sync', () => {
  it('turns the UI importer’s service objects into plain text', async () => {
    const service = { name: 'http', product: 'nginx', version: '1.25' };
    const imports = [
      {
        importType: 'nmap',
        parsed: { hosts: [{ ip: '10.0.0.5', ports: [{ port: 80, service }] }] },
      },
    ];
    await afterImportSave('acme', imports, [{ id: 'h1', ip: '10.0.0.5' }]);
    expect(syncPorts.mock.calls[0][0][0]).toMatchObject({ service: 'http', version: 'nginx 1.25' });
  });
});
