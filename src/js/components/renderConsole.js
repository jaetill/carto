// renderConsole.js — an in-app command console.
// Type a command; the local API server runs it (PowerShell), streams stdout/
// stderr back live, then ingests the output and shows carto's next-step advice.
// The exec endpoint is a local-only RCE surface — see server.mjs handleExec.

import { API_BASE } from '../config.js';
import { engagements, loadEngagements } from '../data/index.js';
import { currentEngagementId } from '../nav.js';
import { renderSidebar } from './renderEngagements.js';

const RESULT_MARK = 'CARTO_RESULT';

export function renderConsole() {
  const container = document.getElementById('app-content');
  container.innerHTML = '';

  const wrap = document.createElement('div');
  wrap.className = 'flex flex-col h-full';

  // ── header: title + engagement selector ──
  const bar = document.createElement('div');
  bar.className = 'flex items-center gap-3 mb-3';
  const title = document.createElement('h2');
  title.className = 'text-sm font-semibold text-slate-700';
  title.textContent = 'Console';
  bar.appendChild(title);
  const selLabel = document.createElement('span');
  selLabel.className = 'text-xs text-slate-500 ml-auto';
  selLabel.textContent = 'feed into:';
  bar.appendChild(selLabel);
  const sel = document.createElement('select');
  sel.className = 'text-xs border border-slate-300 rounded px-2 py-1';
  for (const e of engagements) {
    const o = document.createElement('option');
    o.value = e.id; o.textContent = e.name || e.id;
    if (e.id === currentEngagementId) o.selected = true;
    sel.appendChild(o);
  }
  bar.appendChild(sel);
  wrap.appendChild(bar);

  // ── output pane ──
  const out = document.createElement('pre');
  out.className = 'flex-1 overflow-auto bg-slate-900 text-slate-100 text-xs font-mono p-3 rounded whitespace-pre-wrap';
  out.style.minHeight = '48vh';
  out.textContent = 'Ready. Type a command below — e.g.\n  nmap -sV -p- 192.168.1.194 -oX scan.xml\n';
  wrap.appendChild(out);

  // ── advice panel (populated after each run) ──
  const advice = document.createElement('div');
  advice.className = 'mt-3';
  advice.hidden = true;
  wrap.appendChild(advice);

  // ── input row ──
  const form = document.createElement('form');
  form.className = 'flex gap-2 mt-3';
  const input = document.createElement('input');
  input.type = 'text';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.placeholder = 'Command, then Enter';
  input.className = 'flex-1 border border-slate-300 rounded px-3 py-2 font-mono text-xs';
  const runBtn = document.createElement('button');
  runBtn.type = 'submit';
  runBtn.textContent = 'Run';
  runBtn.className = 'px-4 py-2 bg-slate-800 text-white text-xs rounded hover:bg-slate-700 disabled:opacity-50';
  form.appendChild(input);
  form.appendChild(runBtn);
  wrap.appendChild(form);

  container.appendChild(wrap);
  input.focus();

  let running = false;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const cmd = input.value.trim();
    if (!cmd || running) return;
    running = true;
    runBtn.disabled = true;
    input.disabled = true;
    advice.hidden = true;
    advice.innerHTML = '';
    out.textContent += `\n$ ${cmd}\n`;
    out.scrollTop = out.scrollHeight;

    try {
      const resp = await fetch(`${API_BASE}/exec`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cmd, engagement: sel.value }),
      });
      if (!resp.ok || !resp.body) {
        out.textContent += `\n[error] server responded ${resp.status}\n`;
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
            out.textContent += buf.slice(0, i).replace(/\n$/, '');
            buf = buf.slice(i + RESULT_MARK.length);
          } else if (!sawMark) {
            out.textContent += buf;
            buf = '';
          }
          out.scrollTop = out.scrollHeight;
        }
        if (sawMark) {
          const s = buf.indexOf('{'); // tolerate any stray bytes before the JSON
          if (s >= 0) { try { showResult(JSON.parse(buf.slice(s))); } catch { /* partial/invalid */ } }
        }
      }
    } catch (err) {
      out.textContent += `\n[error] ${err}\n`;
    } finally {
      running = false;
      runBtn.disabled = false;
      input.disabled = false;
      input.value = '';
      input.focus();
      out.scrollTop = out.scrollHeight;
      // Refresh the sidebar so a newly-created engagement appears.
      try { await loadEngagements(); renderSidebar(); } catch { /* ignore */ }
    }
  });

  function showResult(payload) {
    const r = payload.result;
    if (r && r.ingested) {
      const ports = r.summary && r.summary.totalPorts != null ? `, ${r.summary.totalPorts} ports` : '';
      let html = '<div class="p-3 rounded bg-emerald-50 border border-emerald-200">';
      html += `<div class="text-xs font-semibold text-emerald-700">${esc(r.tool)}: ${r.added} new, ${r.updated} updated${ports} → ${esc(r.engagement)}</div>`;
      if (r.graphWarning) html += `<div class="text-xs text-amber-600 mt-1">! ${esc(r.graphWarning)}</div>`;
      if (payload.advice && payload.advice.text) {
        html += `<div class="mt-2 text-xs text-slate-500">next step (${esc(payload.advice.source)})</div>`;
        html += `<div class="mt-1 text-sm text-slate-800 whitespace-pre-wrap font-mono">${esc(payload.advice.text)}</div>`;
      }
      html += '</div>';
      advice.innerHTML = html;
      advice.hidden = false;
    } else if (r && !r.ingested) {
      advice.innerHTML = `<div class="p-3 rounded bg-slate-100 text-xs text-slate-500">Ran (exit ${payload.exitCode}). Nothing carto could parse from this one.</div>`;
      advice.hidden = false;
    } else if (payload.error) {
      advice.innerHTML = `<div class="p-3 rounded bg-red-50 text-xs text-red-600">${esc(payload.error)}</div>`;
      advice.hidden = false;
    }
  }

  function esc(s) {
    return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  }
}
