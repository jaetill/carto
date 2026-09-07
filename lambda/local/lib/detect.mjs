// detect.mjs — tool-detection registry.
//
// Each tool declares how to recognize its output and how to turn a captured
// event into carto entities. Front-ends never know about specific tools; they
// hand an event to ingest(), which consults this registry.
//
// To add a tool (e.g. `nxc`, `netexec`, arp, netstat): push another entry with
//   match(ctx)   → boolean   (does this event belong to me?)
//   extract(ctx) → { hosts, imports, summary }
// carto already has Node-safe parsers for netstat/arp/pslist in src/js/data/
// parsers.js (they use no DOM), so those are the natural next additions.

import { parseNmapXml, looksLikeNmapXml } from './nmap.mjs';

// ctx = { command, text, exitCode, cwd, ts }
//   text = best captured output for parsing (an -oX file's contents, else stdout)

const nmapTool = {
  name: 'nmap',
  match(ctx) {
    return looksLikeNmapXml(ctx.text) || /(^|[\\/\s])nmap(\.exe)?(\s|$)/i.test(ctx.command || '');
  },
  extract(ctx) {
    if (!looksLikeNmapXml(ctx.text)) {
      return {
        error:
          'nmap detected but no XML captured. Run with `-oX -` (XML to stdout) or `-oX <file>`.',
      };
    }
    const scan = parseNmapXml(ctx.text);

    // carto host shape (merge-ready; ingest keys by IP)
    const hosts = scan.hosts.map((h) => ({
      ip: h.ip,
      hostname: h.hostname,
      os: h.os,
      osFamily: h.osFamily,
      ports: h.ports,
    }));

    const imports = [
      {
        id: `nmap-${Date.now()}`,
        importType: 'nmap',
        fileName: ctx.sourceFile || 'stdin',
        importedAt: Date.now(),
        parsed: { hosts: scan.hosts, hostsUp: scan.hostsUp, hostsTotal: scan.hostsTotal },
        summary: { hostsUp: scan.hostsUp, hostsTotal: scan.hostsTotal },
      },
    ];

    return {
      hosts,
      imports,
      summary: {
        tool: 'nmap',
        hostsUp: scan.hostsUp,
        hostsTotal: scan.hostsTotal,
        totalPorts: scan.hosts.reduce((n, h) => n + h.ports.length, 0),
      },
    };
  },
};

export const tools = [nmapTool];

export function detectTool(ctx) {
  return tools.find((t) => t.match(ctx)) || null;
}
