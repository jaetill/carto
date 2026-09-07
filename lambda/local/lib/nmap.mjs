// nmap.mjs — Nmap XML → carto shapes.
//
// Parsed with fast-xml-parser (bundled in lambda/node_modules) — no browser DOM.
// Output matches what carto's sync engine expects:
//   host: { id, ip, hostname, os, osFamily, status, ports:[{port,protocol,state,service,version}] }

import { XMLParser } from 'fast-xml-parser';

const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);

export function looksLikeNmapXml(text) {
  return typeof text === 'string' && text.includes('<nmaprun');
}

function osFamilyFrom(name, family) {
  const s = `${family || ''} ${name || ''}`.toLowerCase();
  if (s.includes('windows')) return 'windows';
  if (s.includes('linux') || s.includes('unix') || s.includes('bsd')) return 'linux';
  return 'unknown';
}

// Returns { scanArgs, hostsUp, hostsTotal, hosts:[…] } or throws on non-nmap XML.
export function parseNmapXml(xml) {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    isArray: (name) => ['host', 'address', 'hostname', 'port', 'osmatch'].includes(name),
  });
  const doc = parser.parse(xml);
  const run = doc.nmaprun;
  if (!run) throw new Error('Not Nmap XML — missing <nmaprun>. (Use `nmap -oX -` or `-oX <file>`.)');

  const hosts = [];
  for (const h of arr(run.host)) {
    let ip = null;
    for (const ad of arr(h.address)) {
      const t = ad['@_addrtype'];
      if (t === 'ipv4' || t === 'ipv6') ip = ad['@_addr'];
    }
    if (!ip) continue;

    const hostnames = arr(h.hostnames?.hostname);
    const hostname =
      hostnames.find((n) => n['@_type'] === 'PTR')?.['@_name'] || hostnames[0]?.['@_name'] || '';

    const osmatch = arr(h.os?.osmatch)[0];
    const osName = osmatch?.['@_name'] || '';
    const osFamily = osFamilyFrom(osName, osmatch?.osclass?.['@_osfamily']);

    const ports = arr(h.ports?.port).map((p) => {
      const svc = p.service || {};
      return {
        port: parseInt(p['@_portid'], 10) || 0,
        protocol: p['@_protocol'] || 'tcp',
        state: p.state?.['@_state'] || 'unknown',
        service: svc['@_name'] || '',
        version: [svc['@_product'], svc['@_version']].filter(Boolean).join(' '),
      };
    });

    hosts.push({ ip, hostname, os: osName, osFamily, ports });
  }

  return {
    scanArgs: run['@_args'] || null,
    hostsUp: parseInt(run.runstats?.hosts?.['@_up'] || '0', 10),
    hostsTotal: parseInt(run.runstats?.hosts?.['@_total'] || '0', 10),
    hosts,
  };
}
