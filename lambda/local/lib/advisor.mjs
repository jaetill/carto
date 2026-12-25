// advisor.mjs — "what should I do next?" for the terminal.
//
// Two backends behind one interface so the front-ends don't care which runs:
//   • Claude   — when ANTHROPIC_API_KEY is set. Sends the new hosts/ports + a
//                graph summary, asks for the single best next move + alternates.
//   • Rules    — otherwise. A small service→action map, immediately useful and
//                offline. This is the fallback until the Claude path is wired.
//
// No SDK dependency — the Claude call is a plain fetch. Swap in a different
// model with CARTO_ADVISOR_MODEL.

// ── rule-based fallback ───────────────────────────────────

// service name (or port) → concrete next step. Kept deliberately small; this is
// the floor, not the ceiling — the Claude path is where the real judgment lives.
const SERVICE_MOVES = [
  { m: (s, p) => p === 445 || /smb|microsoft-ds|netbios/.test(s), tip: (ip) =>
      `SMB on ${ip} — enumerate shares & users:  nxc smb ${ip} -u '' -p '' --shares` },
  { m: (s, p) => p === 3389 || /ms-wbt|rdp/.test(s), tip: (ip) =>
      `RDP on ${ip} — check auth:  nxc rdp ${ip} -u users.txt -p passwords.txt` },
  { m: (s, p) => p === 22 || /ssh/.test(s), tip: (ip) =>
      `SSH on ${ip} — banner + weak creds:  nxc ssh ${ip} -u users.txt -p passwords.txt` },
  { m: (s, p) => p === 80 || p === 443 || p === 8080 || /http/.test(s), tip: (ip, p) =>
      `HTTP on ${ip}:${p} — fingerprint & content:  whatweb http://${ip}:${p} ; feroxbuster -u http://${ip}:${p}` },
  { m: (s, p) => p === 1433 || /ms-sql/.test(s), tip: (ip) =>
      `MSSQL on ${ip} — try access:  nxc mssql ${ip} -u sa -p '' --local-auth` },
  { m: (s, p) => p === 3306 || /mysql/.test(s), tip: (ip) =>
      `MySQL on ${ip} — probe:  mysql -h ${ip} -u root` },
  { m: (s, p) => p === 5432 || /postgres/.test(s), tip: (ip) =>
      `Postgres on ${ip} — probe:  psql -h ${ip} -U postgres` },
  { m: (s, p) => p === 21 || /ftp/.test(s), tip: (ip) =>
      `FTP on ${ip} — check anon:  ftp ${ip}  (try anonymous)` },
];

function ruleAdvise({ result }) {
  const hosts = result.hosts || [];
  const lines = [];

  // Hosts discovered with no ports yet → deepen the scan.
  const noPorts = hosts.filter((h) => !(h.ports && h.ports.length));
  for (const h of noPorts.slice(0, 3)) {
    lines.push(`${h.ip} is up but unscanned — full TCP sweep:  nmap -p- -sV ${h.ip} -oX -`);
  }

  // Interesting open services → concrete moves (first hit per host, top 4 hosts).
  for (const h of hosts.slice(0, 6)) {
    for (const port of h.ports || []) {
      if (port.state && port.state !== 'open') continue;
      const svc = (port.service || '').toLowerCase();
      const move = SERVICE_MOVES.find((r) => r.m(svc, port.port));
      if (move) {
        lines.push(move.tip(h.ip, port.port));
        break; // one strongest move per host keeps it terse
      }
    }
  }

  if (!lines.length) lines.push('Nothing obvious to chase — try OS detection (-O) or a wider port range.');
  return { source: 'rules', text: lines.slice(0, 5).join('\n') };
}

// ── Claude path ───────────────────────────────────────────

function graphSummary(graph) {
  if (!graph?.nodes) return 'no graph yet';
  return `${graph.nodes.length} hosts, ${graph.edges?.length || 0} connections mapped`;
}

async function claudeAdvise({ result, event }) {
  const model = process.env.CARTO_ADVISOR_MODEL || 'claude-sonnet-5';
  const hostLines = (result.hosts || [])
    .map((h) => {
      const ports = (h.ports || [])
        .filter((p) => !p.state || p.state === 'open')
        .map((p) => `${p.port}/${p.service || '?'}${p.version ? ` (${p.version})` : ''}`)
        .join(', ');
      return `- ${h.ip}${h.hostname ? ` (${h.hostname})` : ''} ${h.os || ''} :: ${ports || 'no open ports'}`;
    })
    .join('\n');

  const prompt = `You are assisting a penetration tester working a network in the tool "carto" on a Windows host (commands run via PowerShell; nmap is available).
They ran: ${event.command || '(scan)'}

carto has ALREADY parsed this output and imported the hosts/services into its graph
automatically — the entries below are now in carto. Do NOT suggest importing,
re-importing, or a "carto import" step; ingestion is automatic on every run.

Hosts/services carto just added or updated:
${hostLines || '(none parsed)'}

Overall engagement graph: ${graphSummary(result.graph)}.

Given that, suggest the single highest-value NEXT enumeration or exploitation action,
then at most two alternatives. Be terse and terminal-friendly: name the host/IP and an
exact command to run that works on this Windows host. No preamble.`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model,
      max_tokens: 400,
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Anthropic API ${res.status}: ${body.slice(0, 200)}`);
  }
  const json = await res.json();
  const text = (json.content || []).map((b) => b.text).filter(Boolean).join('\n').trim();
  if (!text) throw new Error('empty response'); // fall back to rules for a usable next step
  return { source: `claude:${model}`, text };
}

// ── error / unparseable path ──────────────────────────────
// When a command fails or produces nothing carto can parse, send the raw
// command + exit code + output to Claude and ask it to diagnose and hand back a
// corrected command. This is the "you got a syntax error, here's the fix" move.

async function claudeAdviseError({ command, exitCode, output }) {
  const model = process.env.CARTO_ADVISOR_MODEL || 'claude-sonnet-5';
  const tail = (output || '').slice(-2000);
  const prompt = `You are assisting a penetration tester in the tool "carto" on a Windows host; commands run via PowerShell.
This command produced no parseable results:
$ ${command}
Exit code: ${exitCode}
Output (tail):
${tail || '(no output)'}

Say in one line what went wrong. Then give a corrected, ready-to-run command that works on this Windows/PowerShell host — if the tool isn't available on Windows, name the right alternative. Terse, exact command, no preamble.`;

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({ model, max_tokens: 400, messages: [{ role: 'user', content: prompt }] }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Anthropic API ${res.status}: ${body.slice(0, 200)}`);
  }
  const json = await res.json();
  const text = (json.content || []).map((b) => b.text).filter(Boolean).join('\n').trim();
  return { source: `claude:${model} (diagnose)`, text: text || '(no suggestion returned)' };
}

// Returns advice for a failed/unparseable command, or null if there's no Claude
// key (the rule engine has nothing useful to say about an arbitrary error).
export async function adviseError({ command, exitCode, output }) {
  if (!process.env.ANTHROPIC_API_KEY) return null;
  try {
    return await claudeAdviseError({ command, exitCode, output });
  } catch (e) {
    return { source: 'diagnose (unavailable)', text: `Claude unavailable: ${e.message}` };
  }
}

// ── dispatch ──────────────────────────────────────────────

export async function advise({ result, event }) {
  if (!result?.ingested) return null;
  if (process.env.ANTHROPIC_API_KEY) {
    try {
      return await claudeAdvise({ result, event });
    } catch (e) {
      // Never let advice failure break the capture — fall back to rules.
      const rules = ruleAdvise({ result });
      rules.text = `(Claude unavailable: ${e.message})\n${rules.text}`;
      rules.source = 'rules (claude-fallback)';
      return rules;
    }
  }
  return ruleAdvise({ result });
}
