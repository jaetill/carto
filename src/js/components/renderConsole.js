// renderConsole.js — a persistent, dockable command console (split pane).
//
// Built once into #console-dock and toggled show/hide, so its output history
// and the engagement it feeds survive engagement/tab navigation (which only
// rebuilds #app-content). Type a command; the local API runs it in PowerShell,
// streams stdout/stderr back live, then ingests the output and shows carto's
// next-step advice. The /exec endpoint is a local-only RCE surface (see
// server.mjs handleExec).

import { API_BASE } from '../config.js';
import { engagements, loadEngagements } from '../data/index.js';
import { currentEngagementId } from '../nav.js';

import { renderSidebar } from './renderEngagements.js';
import { refreshOpenEngagement } from './renderEngagement.js';

const RESULT_MARK = 'CARTO_RESULT';

let dockEl, outEl, inputEl, selEl, adviceEl, runBtn;
let built = false;
let running = false;

export function initConsoleDock() {
  dockEl = document.getElementById('console-dock');
  if (!dockEl || built) return;
  built = true;

  dockEl.className = 'flex flex-col border-t border-slate-300 bg-white overflow-hidden min-h-0';
  dockEl.style.flex = '0 0 42%'; // split: ~42% of the main area when shown

  // ── header bar ──
  const header = document.createElement('div');
  header.className =
    'flex items-center gap-2 px-3 py-1.5 bg-slate-100 border-b border-slate-200 text-xs flex-shrink-0';

  const title = document.createElement('span');
  title.className = 'font-semibold text-slate-600';
  title.textContent = '⌨ Console';
  header.appendChild(title);

  const selLabel = document.createElement('span');
  selLabel.className = 'text-slate-400 ml-auto';
  selLabel.textContent = 'feed into:';
  header.appendChild(selLabel);

  selEl = document.createElement('select');
  selEl.className = 'border border-slate-300 rounded px-2 py-0.5 text-xs';
  header.appendChild(selEl);

  const clearBtn = document.createElement('button');
  clearBtn.className = 'text-slate-400 hover:text-slate-700 px-1';
  clearBtn.textContent = 'clear';
  clearBtn.title = 'Clear output';
  clearBtn.onclick = () => {
    outEl.textContent = '';
    adviceEl.hidden = true;
  };
  header.appendChild(clearBtn);

  const hideBtn = document.createElement('button');
  hideBtn.className = 'text-slate-400 hover:text-slate-700 px-1 text-base leading-none';
  hideBtn.textContent = '×';
  hideBtn.title = 'Hide (Ctrl+`)';
  hideBtn.onclick = () => toggleConsole(false);
  header.appendChild(hideBtn);

  dockEl.appendChild(header);

  // ── output pane ──
  outEl = document.createElement('pre');
  outEl.className =
    'flex-1 min-h-0 overflow-auto bg-slate-900 text-slate-100 text-xs font-mono p-3 whitespace-pre-wrap';
  outEl.textContent =
    'Ready. Type a command below — e.g.  nmap -sV -p- 192.168.1.194 -oX scan.xml\n';
  dockEl.appendChild(outEl);

  // ── advice panel ──
  adviceEl = document.createElement('div');
  adviceEl.className = 'border-t border-slate-200 bg-white flex-shrink-0 max-h-40 overflow-auto';
  adviceEl.hidden = true;
  dockEl.appendChild(adviceEl);

  // ── input row ──
  const form = document.createElement('form');
  form.className = 'flex gap-2 p-2 border-t border-slate-200 bg-slate-50 flex-shrink-0';
  inputEl = document.createElement('input');
  inputEl.type = 'text';
  inputEl.autocomplete = 'off';
  inputEl.spellcheck = false;
  inputEl.placeholder = 'Command, then Enter';
  inputEl.className = 'flex-1 border border-slate-300 rounded px-3 py-1.5 font-mono text-xs';
  runBtn = document.createElement('button');
  runBtn.type = 'submit';
  runBtn.textContent = 'Run';
  runBtn.className =
    'px-4 py-1.5 bg-slate-800 text-white text-xs rounded hover:bg-slate-700 disabled:opacity-50';
  form.appendChild(inputEl);
  form.appendChild(runBtn);
  form.addEventListener('submit', onSubmit);
  dockEl.appendChild(form);

  // Ctrl+` toggles the dock, like an IDE terminal.
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === '`') {
      e.preventDefault();
      toggleConsole();
    }
  });
}

// show === undefined → toggle; true → show; false → hide.
export function toggleConsole(show) {
  if (!built) initConsoleDock();
  if (!dockEl) return;
  const willShow = show === undefined ? dockEl.hidden : show;
  dockEl.hidden = !willShow;
  if (willShow) {
    refreshEngagements();
    inputEl.focus();
    outEl.scrollTop = outEl.scrollHeight;
  }
}

// Paste a command into the console input (opening the dock) — used by the
// suggestion cards' "→ console" buttons. Does not auto-run; the user reviews it.
export function pasteToConsole(cmd) {
  if (!built) initConsoleDock();
  toggleConsole(true);
  if (inputEl) {
    // The command belongs to the engagement on screen, not to the last one used.
    if (!running) selEl.value = currentEngagementId;
    inputEl.value = cmd;
    inputEl.focus();
  }
}

function refreshEngagements() {
  const cur = selEl.value || currentEngagementId;
  selEl.innerHTML = '';
  for (const e of engagements) {
    const o = document.createElement('option');
    o.value = e.id;
    o.textContent = e.name || e.id;
    if (e.id === (cur || currentEngagementId)) o.selected = true;
    selEl.appendChild(o);
  }
}

async function onSubmit(e) {
  e.preventDefault();
  const cmd = inputEl.value.trim();
  if (!cmd || running) return;
  running = true;
  runBtn.disabled = true;
  inputEl.disabled = true;
  let ticks = 0;
  const runTimer = setInterval(() => {
    ticks += 1;
    runBtn.textContent = `Running ${ticks}s`;
  }, 1000);
  adviceEl.hidden = true;
  adviceEl.innerHTML = '';
  outEl.textContent += `\n$ ${cmd}\n`;
  outEl.scrollTop = outEl.scrollHeight;

  try {
    const resp = await fetch(`${API_BASE}/exec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cmd, engagement: selEl.value }),
    });
    if (!resp.ok || !resp.body) {
      outEl.textContent += `\n[error] server responded ${resp.status}\n`;
    } else {
      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      let sawMark = false;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const i = buf.indexOf(RESULT_MARK);
        if (i >= 0 && !sawMark) {
          sawMark = true;
          outEl.textContent += buf.slice(0, i).replace(/\n$/, '');
          buf = buf.slice(i + RESULT_MARK.length);
        } else if (!sawMark) {
          outEl.textContent += buf;
          buf = '';
        }
        outEl.scrollTop = outEl.scrollHeight;
      }
      if (sawMark) {
        const s = buf.indexOf('{'); // tolerate any stray bytes before the JSON
        if (s >= 0) {
          try {
            showResult(JSON.parse(buf.slice(s)));
          } catch {
            /* partial */
          }
        }
      }
    }
  } catch (err) {
    outEl.textContent += `\n[error] ${err}\n`;
  } finally {
    clearInterval(runTimer);
    runBtn.textContent = 'Run';
    running = false;
    runBtn.disabled = false;
    inputEl.disabled = false;
    inputEl.value = '';
    inputEl.focus();
    outEl.scrollTop = outEl.scrollHeight;
    // A scan may have created/updated an engagement — refresh sidebar + selector.
    try {
      await loadEngagements();
      renderSidebar();
      refreshEngagements();
    } catch {
      /* ignore */
    }
    try {
      await refreshOpenEngagement();
    } catch {
      outEl.textContent +=
        '\n[carto] Could not reload this engagement. Reopen it before editing.\n';
    }
    // Re-render the suggestion cards so they reflect the new scan data.
    import('./renderSuggestions.js').then((m) => m.refreshSuggestions()).catch(() => {});
  }
}

function showResult(payload) {
  const r = payload.result;
  if (r && r.ingested) {
    const ports =
      r.summary && r.summary.totalPorts != null ? `, ${r.summary.totalPorts} ports` : '';
    let html = '<div class="px-3 py-2">';
    html += `<div class="text-xs font-semibold text-emerald-700">${esc(r.tool)}: ${r.added} new, ${r.updated} updated${ports} → ${esc(r.engagement)}</div>`;
    if (r.graphWarning)
      html += `<div class="text-xs text-amber-600 mt-1">! ${esc(r.graphWarning)}</div>`;
    if (payload.advice && payload.advice.text) {
      html += `<div class="mt-1 text-xs text-slate-500">next step (${esc(payload.advice.source)})</div>`;
      html += `<div class="mt-1 text-sm text-slate-800 whitespace-pre-wrap font-mono">${esc(payload.advice.text)}</div>`;
    }
    html += '</div>';
    adviceEl.innerHTML = html;
    adviceEl.hidden = false;
  } else if (r && !r.ingested) {
    let html = '<div class="px-3 py-2">';
    html += `<div class="text-xs text-slate-500">Ran (exit ${payload.exitCode}) — not a parseable scan.</div>`;
    if (payload.advice && payload.advice.text) {
      html += `<div class="mt-1 text-xs text-slate-500">carto (${esc(payload.advice.source)})</div>`;
      html += `<div class="mt-1 text-sm text-slate-800 whitespace-pre-wrap font-mono">${esc(payload.advice.text)}</div>`;
    }
    html += '</div>';
    adviceEl.innerHTML = html;
    adviceEl.hidden = false;
  } else if (payload.error) {
    adviceEl.innerHTML = `<div class="px-3 py-2 text-xs text-red-600">${esc(payload.error)}</div>`;
    adviceEl.hidden = false;
  }
}

function esc(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]);
}
