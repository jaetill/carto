// renderSuggestions.js — "next steps" cards.
//   • engagement rollup: the top-N most valuable commands across all hosts
//   • per-host: enumeration commands for one device
// Each command has a "→ console" button that pastes it into the console pane.
// Data comes from GET /engagement/:id/suggestions (see lambda/suggest.mjs).

import { API_BASE } from '../config.js';
import { pasteToConsole } from './renderConsole.js';

async function fetchSuggestions(engagementId) {
  const res = await fetch(`${API_BASE}/engagement/${engagementId}/suggestions`);
  if (!res.ok) throw new Error(`suggestions ${res.status}`);
  return res.json();
}

// Track what's on screen so a finished console command can re-render it.
let engRef = null;
let hostRef = null;

// Re-render whatever suggestion cards are currently visible — called after a
// console command completes/fails so the lists reflect the new scan data.
export function refreshSuggestions() {
  if (engRef && engRef.container && engRef.container.isConnected) {
    renderEngagementSuggestions(engRef.container, engRef.engagementId);
  }
  if (hostRef && hostRef.container && hostRef.container.isConnected) {
    renderHostSuggestions(hostRef.container, hostRef.ip, hostRef.engagementId);
  }
}

function cmdRow(item) {
  const row = document.createElement('div');
  row.className = 'flex items-start gap-3 py-1.5 border-b border-slate-100 last:border-0';

  const left = document.createElement('div');
  left.className = 'flex-1 min-w-0';
  const why = document.createElement('div');
  why.className = 'text-xs text-slate-500';
  why.textContent = item.why + (item.ip ? `  ·  ${item.ip}${item.hostname ? ` (${item.hostname})` : ''}` : '');
  const cmd = document.createElement('code');
  cmd.className = 'block text-xs font-mono text-slate-800 break-all mt-0.5';
  cmd.textContent = item.cmd;
  left.appendChild(why);
  left.appendChild(cmd);

  const paste = document.createElement('button');
  paste.type = 'button';
  paste.className = 'flex-shrink-0 text-xs px-2.5 py-1 bg-slate-800 text-white rounded hover:bg-slate-700';
  paste.textContent = '→ console';
  paste.title = 'Paste into the console';
  paste.onclick = () => pasteToConsole(item.cmd);

  row.appendChild(left);
  row.appendChild(paste);
  return row;
}

export async function renderEngagementSuggestions(container, engagementId) {
  engRef = { container, engagementId };
  container.innerHTML = '';
  const card = document.createElement('div');
  card.className = 'mb-6 rounded-lg border border-indigo-200 bg-indigo-50/50 p-4';
  const h = document.createElement('h3');
  h.className = 'text-sm font-semibold text-slate-700 mb-1';
  h.textContent = 'Suggested next steps';
  card.appendChild(h);
  const body = document.createElement('div');
  body.className = 'text-xs text-slate-400';
  body.textContent = 'Loading…';
  card.appendChild(body);
  container.appendChild(card);

  try {
    const { topCommands } = await fetchSuggestions(engagementId);
    body.className = '';
    body.innerHTML = '';
    if (!topCommands || !topCommands.length) {
      body.className = 'text-xs text-slate-400';
      body.textContent = 'No suggestions yet — import or run a scan.';
      return;
    }
    for (const c of topCommands) body.appendChild(cmdRow(c));
  } catch {
    body.className = 'text-xs text-slate-400';
    body.textContent = 'Suggestions unavailable (is the local API + Neo4j up?).';
  }
}

export async function renderHostSuggestions(container, ip, engagementId) {
  hostRef = { container, ip, engagementId };
  container.innerHTML = '';
  const card = document.createElement('div');
  card.className = 'mt-4 rounded-lg border border-slate-200 bg-white p-4';
  const h = document.createElement('h3');
  h.className = 'text-sm font-semibold text-slate-700 mb-1';
  h.textContent = 'Enumeration commands';
  card.appendChild(h);
  const body = document.createElement('div');
  body.className = 'text-xs text-slate-400';
  body.textContent = 'Loading…';
  card.appendChild(body);
  container.appendChild(card);

  try {
    const { perHost } = await fetchSuggestions(engagementId);
    const cmds = (perHost && perHost[ip]) || [];
    body.className = '';
    body.innerHTML = '';
    if (!cmds.length) {
      body.className = 'text-xs text-slate-400';
      body.textContent = 'No specific commands for this host.';
      return;
    }
    for (const c of cmds) body.appendChild(cmdRow({ ...c, ip }));
  } catch {
    body.className = 'text-xs text-slate-400';
    body.textContent = 'Commands unavailable (is the local API + Neo4j up?).';
  }
}
