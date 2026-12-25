// renderSuggestions.js — "next steps" cards, relative to an execution context.
//
//   • engagement rollup (Overview): a "run from" selector (local attacker box, or
//     any compromised host / foothold) + the top commands for that context.
//   • per-host (host detail): external enum if you don't own it; on-host recon /
//     privesc if it's a foothold.
//
// Commands that run on THIS PC (local context) get a "→ console" button (they
// execute in the console and re-feed the graph). Foothold commands run in your
// shell on that box — carto can't execute them — so they're copy-only.

import { API_BASE } from '../config.js';

import { pasteToConsole } from './renderConsole.js';

async function fetchSuggestions(engagementId, from) {
  const q = from && from !== 'local' ? `?from=${encodeURIComponent(from)}` : '';
  const res = await fetch(`${API_BASE}/engagement/${engagementId}/suggestions${q}`);
  if (!res.ok) throw new Error(`suggestions ${res.status}`);
  return res.json();
}

let engRef = null; // { container, engagementId, from }
let hostRef = null; // { container, ip, engagementId, status }

export function refreshSuggestions() {
  if (engRef && engRef.container && engRef.container.isConnected) {
    renderEngagementSuggestions(engRef.container, engRef.engagementId, engRef.from);
  }
  if (hostRef && hostRef.container && hostRef.container.isConnected) {
    renderHostSuggestions(hostRef.container, hostRef.ip, hostRef.engagementId, hostRef.status);
  }
}

function copyBtn(text) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className =
    'flex-shrink-0 text-xs px-2.5 py-1 border border-slate-300 rounded hover:bg-slate-100';
  b.textContent = 'copy';
  b.title = 'Copy command';
  b.onclick = () => {
    if (navigator.clipboard) {
      navigator.clipboard
        .writeText(text)
        .then(() => {
          b.textContent = 'copied';
          return setTimeout(() => (b.textContent = 'copy'), 1200);
        })
        .catch(() => {});
    }
  };
  return b;
}

function cmdRow(item, { console: showConsole }) {
  const row = document.createElement('div');
  row.className = 'flex items-start gap-3 py-1.5 border-b border-slate-100 last:border-0';

  const left = document.createElement('div');
  left.className = 'flex-1 min-w-0';
  const why = document.createElement('div');
  why.className = 'text-xs text-slate-500';
  why.textContent =
    item.why + (item.ip ? `  ·  ${item.ip}${item.hostname ? ` (${item.hostname})` : ''}` : '');
  const cmd = document.createElement('code');
  cmd.className = 'block text-xs font-mono text-slate-800 break-all mt-0.5';
  cmd.textContent = item.cmd;
  left.appendChild(why);
  left.appendChild(cmd);

  const actions = document.createElement('div');
  actions.className = 'flex gap-1 flex-shrink-0';
  actions.appendChild(copyBtn(item.cmd));
  if (showConsole) {
    const c = document.createElement('button');
    c.type = 'button';
    c.className = 'text-xs px-2.5 py-1 bg-slate-800 text-white rounded hover:bg-slate-700';
    c.textContent = '→ console';
    c.title = 'Paste into the console (runs on this PC)';
    c.onclick = () => pasteToConsole(item.cmd);
    actions.appendChild(c);
  }
  row.appendChild(left);
  row.appendChild(actions);
  return row;
}

function section(title, subtitle) {
  const wrap = document.createElement('div');
  wrap.className = 'mt-3';
  const h = document.createElement('div');
  h.className = 'text-xs font-semibold text-slate-600';
  h.textContent = title;
  wrap.appendChild(h);
  if (subtitle) {
    const s = document.createElement('div');
    s.className = 'text-xs text-slate-400';
    s.textContent = subtitle;
    wrap.appendChild(s);
  }
  const body = document.createElement('div');
  body.className = 'mt-1';
  wrap.appendChild(body);
  wrap._body = body;
  return wrap;
}

export async function renderEngagementSuggestions(container, engagementId, from = 'local') {
  engRef = { container, engagementId, from };
  container.innerHTML = '';

  const card = document.createElement('div');
  card.className = 'mb-6 rounded-lg border border-indigo-200 bg-indigo-50/50 p-4';

  const head = document.createElement('div');
  head.className = 'flex items-center gap-2 mb-1';
  const h = document.createElement('h3');
  h.className = 'text-sm font-semibold text-slate-700';
  h.textContent = 'Suggested next steps';
  head.appendChild(h);
  const rf = document.createElement('span');
  rf.className = 'text-xs text-slate-400 ml-auto';
  rf.textContent = 'run from:';
  head.appendChild(rf);
  const sel = document.createElement('select');
  sel.className = 'text-xs border border-slate-300 rounded px-2 py-0.5';
  head.appendChild(sel);
  card.appendChild(head);

  const body = document.createElement('div');
  body.className = 'text-xs text-slate-400';
  body.textContent = 'Loading…';
  card.appendChild(body);
  container.appendChild(card);

  let data;
  try {
    data = await fetchSuggestions(engagementId, from);
  } catch {
    body.className = 'text-xs text-slate-400';
    body.textContent = 'Suggestions unavailable (is the local API + Neo4j up?).';
    return;
  }

  sel.innerHTML = '';
  for (const c of data.contexts || [{ id: 'local', label: 'local (this PC)' }]) {
    const o = document.createElement('option');
    o.value = c.id;
    o.textContent = c.label;
    if (c.id === data.from) o.selected = true;
    sel.appendChild(o);
  }
  sel.onchange = () => renderEngagementSuggestions(container, engagementId, sel.value);

  body.className = '';
  body.innerHTML = '';

  if (data.from === 'local') {
    if (!data.topCommands || !data.topCommands.length) {
      body.className = 'text-xs text-slate-400';
      body.textContent = 'No suggestions yet — import or run a scan.';
      return;
    }
    for (const c of data.topCommands) body.appendChild(cmdRow(c, { console: true }));
    return;
  }

  // Foothold context.
  const label = data.footholdName ? `${data.footholdName} (${data.footholdIp})` : data.footholdIp;
  const note = document.createElement('div');
  note.className = 'text-xs text-amber-600';
  note.textContent = `Run these in your shell on ${label} — carto can't execute them for you, so copy them out.`;
  body.appendChild(note);

  if (data.onHost && data.onHost.length) {
    const s = section('On this foothold — recon & privesc');
    for (const c of data.onHost) s._body.appendChild(cmdRow(c, { console: false }));
    body.appendChild(s);
  }
  const reach = Object.entries(data.perHost || {}).flatMap(([ip, list]) =>
    (list || []).map((c) => ({ ...c, ip })),
  );
  if (reach.length) {
    const s = section('Reachable from here', `${reach.length} host(s) in reach`);
    for (const c of reach) s._body.appendChild(cmdRow(c, { console: false }));
    body.appendChild(s);
  }
  if ((!data.onHost || !data.onHost.length) && !reach.length) {
    const e = document.createElement('div');
    e.className = 'text-xs text-slate-400';
    e.textContent = 'No suggestions for this foothold.';
    body.appendChild(e);
  }
}

export async function renderHostSuggestions(container, ip, engagementId, status) {
  hostRef = { container, ip, engagementId, status };
  container.innerHTML = '';
  const compromised = status === 'compromised';
  const from = compromised ? ip : 'local';

  const card = document.createElement('div');
  card.className = 'mt-4 rounded-lg border border-slate-200 bg-white p-4';
  const h = document.createElement('h3');
  h.className = 'text-sm font-semibold text-slate-700 mb-1';
  h.textContent = compromised ? 'On this foothold — recon & privesc' : 'Enumeration commands';
  card.appendChild(h);
  if (compromised) {
    const s = document.createElement('div');
    s.className = 'text-xs text-amber-600 mb-1';
    s.textContent = 'Run these in your shell on this host (copy them out).';
    card.appendChild(s);
  }
  const body = document.createElement('div');
  body.className = 'text-xs text-slate-400';
  body.textContent = 'Loading…';
  card.appendChild(body);
  container.appendChild(card);

  try {
    const data = await fetchSuggestions(engagementId, from);
    body.className = '';
    body.innerHTML = '';
    const list = compromised ? data.onHost || [] : (data.perHost && data.perHost[ip]) || [];
    if (!list.length) {
      body.className = 'text-xs text-slate-400';
      body.textContent = compromised
        ? 'No foothold commands for this OS.'
        : 'No specific commands for this host.';
      return;
    }
    for (const c of list) body.appendChild(cmdRow(c, { console: !compromised }));
  } catch {
    body.className = 'text-xs text-slate-400';
    body.textContent = 'Commands unavailable (is the local API + Neo4j up?).';
  }
}
