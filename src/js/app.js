import { DEBUG_MODE } from './config.js';
import { loadEngagements } from './data/index.js';
import { renderSidebar } from './components/renderEngagements.js';
import { renderEngagement } from './components/renderEngagement.js';
import { initConsoleDock, toggleConsole } from './components/renderConsole.js';
import { setNavigate, setCurrentEngagement } from './nav.js';

async function navigate(engagementId) {
  setCurrentEngagement(engagementId);
  renderSidebar();
  if (engagementId) {
    await renderEngagement(engagementId);
  } else {
    showWelcome();
  }
}

function showWelcome() {
  const el = document.getElementById('app-content');
  el.innerHTML = '<p class="text-slate-400 text-sm text-center py-24">Select an engagement from the sidebar.</p>';
}

document.getElementById('new-eng-btn').addEventListener('click', () => {
  import('./components/renderEngagements.js').then(m => m.showNewEngagementForm());
});

document.getElementById('console-btn')?.addEventListener('click', () => toggleConsole());

async function init() {
  // Single-user local tool (see ADR-0002) — no auth gate.
  setNavigate(navigate);
  initConsoleDock(); // build the persistent console dock once (hidden until toggled)

  try {
    await loadEngagements();
  } catch (err) {
    console.warn('[App] Could not load engagements:', err);
  }

  if (DEBUG_MODE) {
    const badge = document.getElementById('debug-badge');
    badge.innerHTML = '<span class="text-xs text-amber-400 font-mono">DEBUG</span>';
  }

  renderSidebar();
  showWelcome();
}

window.addEventListener('DOMContentLoaded', init);
