#!/usr/bin/env node
// mcp.mjs — carto as an MCP server (capture front-end #3).
//
// Exposes carto over the Model Context Protocol so an AI client (Claude Desktop,
// cowork) can call it as tools: read the graph, feed a scan, ask for the next
// step. Like the Windows PowerShell MCP, it's a stdio JSON-RPC server — one
// process, messages as newline-delimited JSON on stdin/stdout. STDOUT is the
// protocol channel: never print anything there except JSON-RPC. Logs go to
// stderr.
//
// It's the same story as run.mjs and feed.mjs: a thin front-end over lib/. The
// tools just call the shared api client, ingest(), and advisor.
//
// Register it (Claude Desktop / cowork MCP config):
//   "carto": {
//     "command": "node",
//     "args": ["E:\\\\Users\\\\tille\\\\Documents\\\\Source Code\\\\carto\\\\lambda\\\\local\\\\mcp.mjs"],
//     "env": { "CARTO_API": "http://127.0.0.1:8787" }
//   }

import { createInterface } from 'node:readline';
import { makeApi } from './lib/api.mjs';
import { ingest } from './lib/ingest.mjs';
import { advise } from './lib/advisor.mjs';

const api = makeApi();
const DEFAULT_ENG = process.env.CARTO_ENGAGEMENT || 'home';

// ── helpers ───────────────────────────────────────────────

const log = (...a) => process.stderr.write(`[carto-mcp] ${a.join(' ')}\n`);

// Reconstruct hosts-with-ports from the engagement's nmap imports (data.json
// stores hosts without ports; the ports live in imports + Neo4j). Latest wins
// for each port, so a scan of one port doesn't hide the others.
async function hostsWithPorts(engId) {
  const imports = (await api.getImports(engId)) || [];
  const byIp = new Map();
  for (const imp of imports) {
    if (imp.importType !== 'nmap' || !imp.parsed) continue;
    for (const h of imp.parsed.hosts || []) {
      const prev = byIp.get(h.ip) || { ports: new Map() };
      for (const p of h.ports || []) {
        // The UI's importer stores the service and OS as objects.
        const service = p.service?.name ?? p.service ?? '';
        prev.ports.set(`${p.protocol}/${p.port}`, { ...p, service });
      }
      byIp.set(h.ip, {
        ip: h.ip,
        hostname: h.hostname || h.hostnames?.[0]?.name || prev.hostname || '',
        os: h.os?.name ?? (h.os || prev.os || ''),
        osFamily: h.osFamily || prev.osFamily,
        ports: prev.ports,
      });
    }
  }
  return [...byIp.values()].map((h) => ({ ...h, ports: [...h.ports.values()] }));
}

// ── tool implementations ──────────────────────────────────

const TOOLS = {
  carto_list_engagements: {
    description: 'List carto engagements (id + name). An engagement is one network/scope.',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const list = (await api.get('/engagements')) || [];
      if (!list.length) return 'No engagements yet.';
      return list.map((e) => `- ${e.id}  (${e.name || e.id})`).join('\n');
    },
  },

  carto_hosts: {
    description: 'List hosts in an engagement with their open ports/services.',
    inputSchema: {
      type: 'object',
      properties: {
        engagement: { type: 'string', description: `Engagement id (default: ${DEFAULT_ENG})` },
      },
    },
    async run({ engagement = DEFAULT_ENG }) {
      const hosts = await hostsWithPorts(engagement);
      if (!hosts.length) return `No scanned hosts in "${engagement}".`;
      return hosts
        .map((h) => {
          const ports = (h.ports || [])
            .filter((p) => !p.state || p.state === 'open')
            .map((p) => `${p.port}/${p.service || '?'}${p.version ? ` (${p.version})` : ''}`)
            .join(', ');
          return `${h.ip}${h.hostname ? ` (${h.hostname})` : ''} — ${h.os || 'OS?'}\n    ${ports || 'no open ports'}`;
        })
        .join('\n');
    },
  },

  carto_graph: {
    description: 'Get the topology graph (hosts, connections, subnets) for an engagement, as JSON.',
    inputSchema: {
      type: 'object',
      properties: {
        engagement: { type: 'string', description: `Engagement id (default: ${DEFAULT_ENG})` },
      },
    },
    async run({ engagement = DEFAULT_ENG }) {
      const g = await api.getGraph(engagement);
      if (!g) return `No graph for "${engagement}" (is Neo4j up?).`;
      return JSON.stringify(g, null, 2);
    },
  },

  carto_feed_nmap: {
    description:
      'Ingest Nmap XML (from `nmap -oX -`) into an engagement: adds hosts/ports and updates the graph.',
    inputSchema: {
      type: 'object',
      properties: {
        xml: { type: 'string', description: 'Nmap XML content' },
        engagement: { type: 'string', description: `Engagement id (default: ${DEFAULT_ENG})` },
        name: { type: 'string', description: 'Name if the engagement must be created' },
      },
      required: ['xml'],
    },
    async run({ xml, engagement = DEFAULT_ENG, name }) {
      const r = await ingest({
        command: 'mcp feed_nmap',
        text: xml,
        engagement,
        engagementName: name,
      });
      if (!r.ingested) return `Not ingested: ${r.reason}`;
      const s = r.summary || {};
      let out = `Ingested into "${r.engagement}": ${r.added} new, ${r.updated} updated, ${s.totalPorts ?? 0} ports.`;
      if (r.graphWarning) out += `\n! ${r.graphWarning}`;
      return out;
    },
  },

  carto_advise: {
    description: 'Get suggested next steps for an engagement, based on its current hosts/ports.',
    inputSchema: {
      type: 'object',
      properties: {
        engagement: { type: 'string', description: `Engagement id (default: ${DEFAULT_ENG})` },
      },
    },
    async run({ engagement = DEFAULT_ENG }) {
      const hosts = await hostsWithPorts(engagement);
      const graph = await api.getGraph(engagement).catch(() => null);
      const advice = await advise({
        result: { ingested: true, hosts, graph },
        event: { command: '(current state)' },
      });
      return advice?.text ? `${advice.text}\n\n(${advice.source})` : 'No suggestions.';
    },
  },

  carto_resync: {
    description: 'Force a full Neo4j resync for an engagement (use after the graph DB was down).',
    inputSchema: {
      type: 'object',
      properties: {
        engagement: { type: 'string', description: `Engagement id (default: ${DEFAULT_ENG})` },
      },
    },
    async run({ engagement = DEFAULT_ENG }) {
      await api.sync(engagement);
      const g = await api.getGraph(engagement).catch(() => null);
      return `Resynced "${engagement}". Graph now has ${g?.nodes?.length ?? '?'} hosts.`;
    },
  },
};

// ── JSON-RPC / MCP plumbing ───────────────────────────────

const SERVER_INFO = { name: 'carto', version: '0.1.0' };
const PROTOCOL_VERSION = '2024-11-05';

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}
function result(id, res) {
  send({ jsonrpc: '2.0', id, result: res });
}
function error(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

async function handle(msg) {
  const { id, method, params } = msg;

  switch (method) {
    case 'initialize':
      return result(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      });

    case 'notifications/initialized':
    case 'initialized':
      return; // notification, no response

    case 'ping':
      return result(id, {});

    case 'tools/list':
      return result(id, {
        tools: Object.entries(TOOLS).map(([name, t]) => ({
          name,
          description: t.description,
          inputSchema: t.inputSchema,
        })),
      });

    case 'tools/call': {
      const tool = TOOLS[params?.name];
      if (!tool) return error(id, -32602, `Unknown tool: ${params?.name}`);
      try {
        const text = await tool.run(params.arguments || {});
        return result(id, { content: [{ type: 'text', text: String(text) }] });
      } catch (e) {
        // Tool errors are reported in-band so the model can see and react.
        return result(id, {
          content: [{ type: 'text', text: `Error: ${e.message}` }],
          isError: true,
        });
      }
    }

    default:
      if (id !== undefined) return error(id, -32601, `Method not found: ${method}`);
  }
}

// Process messages strictly in arrival order. carto ops read+write the same
// engagement, so a pipelined read must not overtake a still-running write.
let queue = Promise.resolve();
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const s = line.trim();
  if (!s) return;
  let msg;
  try {
    msg = JSON.parse(s);
  } catch {
    return log('bad JSON:', s.slice(0, 80));
  }
  queue = queue
    .then(() => handle(msg))
    .catch((e) => {
      log('handler error:', e.message);
      if (msg?.id !== undefined) error(msg.id, -32603, e.message);
    });
});

log(`ready — ${Object.keys(TOOLS).length} tools, API ${api.base}`);
