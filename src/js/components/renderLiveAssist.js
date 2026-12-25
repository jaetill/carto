import { loadShellEvents, saveShellEvents, newShellEvent, newGoal, saveEngagementData } from '../data/index.js';
import { btn } from '../ui/elements.js';
import { toastSuccess, toastError } from '../ui/toast.js';

// ── Flag display config ──────────────────────────────────

const FLAG_STYLES = {
  new_ports:        { label: 'New ports',        bg: 'bg-blue-100 text-blue-700' },
  new_host:         { label: 'New host',         bg: 'bg-blue-100 text-blue-700' },
  new_shares:       { label: 'Shares found',     bg: 'bg-blue-100 text-blue-700' },
  new_users:        { label: 'New users',        bg: 'bg-blue-100 text-blue-700' },
  new_access:       { label: 'New access',       bg: 'bg-green-100 text-green-700' },
  credential_found: { label: 'Cred found',       bg: 'bg-red-100 text-red-700' },
  credential_valid: { label: 'Cred valid',       bg: 'bg-red-100 text-red-700' },
  credential_cracked:{ label: 'Hash cracked',    bg: 'bg-red-100 text-red-700' },
  hash_dump:        { label: 'Hash dump',        bg: 'bg-red-100 text-red-700' },
  admin_access:     { label: 'Admin access',     bg: 'bg-orange-100 text-orange-700' },
  shell_access:     { label: 'Shell',            bg: 'bg-orange-100 text-orange-700' },
  command_exec:     { label: 'Cmd exec',         bg: 'bg-orange-100 text-orange-700' },
  privesc_possible: { label: 'Privesc possible', bg: 'bg-yellow-100 text-yellow-700' },
  connections_mapped:{ label: 'Connections',      bg: 'bg-slate-100 text-slate-600' },
};

// ── Suggestion engine (rule-based v1) ────────────────────

function generateSuggestions(events, hosts, data) {
  const suggestions = [];
  const allTargets = new Set();
  const scannedPorts = new Map();   // ip → Set of services found
  const testedCreds = new Set();    // 'user@host' combos tried
  const shellsOn = new Set();       // hosts with shell access
  const dumpedHosts = new Set();    // hosts with credential dumps

  for (const evt of events) {
    if (evt.targetHost) allTargets.add(evt.targetHost);

    for (const flag of evt.flags) {
      if (flag === 'new_ports' && evt.targetHost) {
        if (!scannedPorts.has(evt.targetHost)) scannedPorts.set(evt.targetHost, new Set());
        // Parse port lines from nmap-like output
        const portLines = evt.output.match(/\d+\/tcp\s+open\s+\S+/g) || [];
        for (const line of portLines) {
          const svc = line.split(/\s+/)[2];
          scannedPorts.get(evt.targetHost).add(svc);
        }
      }
      if (flag === 'shell_access') shellsOn.add(evt.targetHost);
      if (flag === 'hash_dump') dumpedHosts.add(evt.targetHost);
    }

    if (evt.command.includes('-u ') || evt.command.includes('-U ')) {
      testedCreds.add(evt.targetHost);
    }
  }

  // Suggest enumeration for services found but not yet explored
  for (const [ip, services] of scannedPorts) {
    if (services.has('ms-sql-s') && !events.some(e => e.command.includes('mssqlclient') && e.targetHost === ip)) {
      suggestions.push({ icon: 'db', text: `Try MSSQL access on ${ip}`, cmd: `mssqlclient.py CORP/user:pass@${ip} -windows-auth` });
    }
    if (services.has('http') && !events.some(e => e.command.includes('gobuster') && e.targetHost === ip)) {
      suggestions.push({ icon: 'web', text: `Run web enumeration on ${ip}`, cmd: `gobuster dir -u http://${ip} -w /usr/share/wordlists/dirb/common.txt` });
    }
    if ((services.has('microsoft-ds') || services.has('smb')) && !events.some(e => e.command.includes('--shares') && e.targetHost === ip)) {
      suggestions.push({ icon: 'share', text: `Enumerate SMB shares on ${ip}`, cmd: `crackmapexec smb ${ip} -u user -p pass --shares` });
    }
  }

  // Suggest credential spraying on untested hosts
  const knownHosts = hosts.map(h => h.ip);
  const untestedHosts = knownHosts.filter(ip => !testedCreds.has(ip) && !shellsOn.has(ip));
  if (untestedHosts.length > 0 && events.some(e => e.flags.includes('credential_found'))) {
    suggestions.push({ icon: 'key', text: `Test found creds on ${untestedHosts.length} untested host(s)`, cmd: `crackmapexec smb ${untestedHosts[0]} -u user -p pass -d CORP` });
  }

  // Suggest privesc if SeImpersonate found
  if (events.some(e => e.flags.includes('privesc_possible'))) {
    const target = events.find(e => e.flags.includes('privesc_possible'))?.targetHost;
    if (target && !shellsOn.has(target)) {
      suggestions.push({ icon: 'up', text: `Attempt potato privesc on ${target}`, cmd: `JuicyPotatoNG.exe -t * -p cmd.exe -a "/c whoami"` });
    }
  }

  // Suggest secretsdump on hosts with admin access but no dump
  for (const evt of events) {
    if (evt.flags.includes('admin_access') && evt.output) {
      const pwn3dHosts = [...evt.output.matchAll(/(\d+\.\d+\.\d+\.\d+).*Pwn3d/g)].map(m => m[1]);
      for (const ip of pwn3dHosts) {
        if (!dumpedHosts.has(ip)) {
          suggestions.push({ icon: 'dump', text: `Dump credentials from ${ip}`, cmd: `secretsdump.py CORP/user:pass@${ip}` });
        }
      }
    }
  }

  return suggestions;
}

// ── Time formatting ──────────────────────────────────────

function formatTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatDuration(secs) {
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}

function timeAgo(ts) {
  const diff = Date.now() - ts;
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m ago`;
}

// ── Main render function ─────────────────────────────────

export async function renderLiveAssist(engagementId, container, data, snapshots, onRefresh) {
  const allEvents = await loadShellEvents(engagementId);
  const hosts = data.hosts || [];
  const allGoals = data.liveAssistGoals || [];

  // Resolve targetHostId from IP where possible
  const hostByIp = Object.fromEntries(hosts.map(h => [h.ip, h]));
  for (const evt of allEvents) {
    if (evt.targetHost && !evt.targetHostId && hostByIp[evt.targetHost]) {
      evt.targetHostId = hostByIp[evt.targetHost].id;
    }
  }

  // Replay state — events/goals are fed in incrementally during replay
  let events = [...allEvents];
  let goals = [...allGoals];
  let replayActive = false;
  let replayTimer = null;

  // Track which event is expanded
  let expandedEventId = null;
  // Track which target is pinned for the context panel
  let pinnedTarget = events.length > 0 ? events[events.length - 1].targetHost : null;

  render();

  function startReplay() {
    if (replayActive) return;
    replayActive = true;
    events = [];
    goals = [];
    expandedEventId = null;
    pinnedTarget = null;

    // Sort allEvents by timestamp so they replay in order
    const sorted = [...allEvents].sort((a, b) => a.timestamp - b.timestamp);
    // Sort goals by createdAt
    const sortedGoals = [...allGoals].sort((a, b) => a.createdAt - b.createdAt);

    let eventIdx = 0;
    let goalIdx = 0;
    render();

    function tick() {
      if (eventIdx >= sorted.length && goalIdx >= sortedGoals.length) {
        replayActive = false;
        render();
        return;
      }

      // Decide whether to add the next event or goal (interleave by original timestamp)
      const nextEvtTs = eventIdx < sorted.length ? sorted[eventIdx].timestamp : Infinity;
      const nextGoalTs = goalIdx < sortedGoals.length ? sortedGoals[goalIdx].createdAt : Infinity;

      if (nextEvtTs <= nextGoalTs && eventIdx < sorted.length) {
        const evt = { ...sorted[eventIdx], timestamp: Date.now() };
        events.push(evt);
        pinnedTarget = evt.targetHost || pinnedTarget;
        eventIdx++;
      } else if (goalIdx < sortedGoals.length) {
        goals.push({ ...sortedGoals[goalIdx] });
        goalIdx++;
      }

      render();

      // Vary delay: longer for events with more output or significant flags
      const lastEvt = events[events.length - 1];
      let delay = 1500;
      if (lastEvt?.flags?.length > 0) delay = 2500;
      if (lastEvt?.flags?.some(f => f.startsWith('credential') || f === 'hash_dump' || f === 'admin_access')) delay = 3000;

      replayTimer = setTimeout(tick, delay);
    }

    replayTimer = setTimeout(tick, 800);
  }

  function stopReplay() {
    if (replayTimer) clearTimeout(replayTimer);
    replayActive = false;
    events = [...allEvents];
    goals = [...allGoals];
    pinnedTarget = events.length > 0 ? events[events.length - 1].targetHost : null;
    render();
  }

  function render() {
    container.innerHTML = '';

    // ── Replay controls ────────────────────────────────
    const controls = document.createElement('div');
    controls.className = 'flex items-center gap-3 mb-3';

    if (!replayActive) {
      const replayBtn = btn('\u25b6 Replay Session', 'secondary');
      replayBtn.className += ' text-xs';
      replayBtn.onclick = startReplay;
      controls.appendChild(replayBtn);

      if (events.length > 0) {
        const count = document.createElement('span');
        count.className = 'text-xs text-slate-500';
        count.textContent = `${events.length} events`;
        controls.appendChild(count);
      }
    } else {
      const stopBtn = btn('\u25a0 Stop Replay', 'danger');
      stopBtn.className += ' text-xs';
      stopBtn.onclick = stopReplay;
      controls.appendChild(stopBtn);

      const progress = document.createElement('span');
      progress.className = 'text-xs text-slate-400';
      progress.textContent = `${events.length} / ${allEvents.length} events`;
      controls.appendChild(progress);

      const dot = document.createElement('span');
      dot.className = 'inline-block w-2 h-2 rounded-full bg-green-500 animate-pulse';
      controls.appendChild(dot);

      const liveLabel = document.createElement('span');
      liveLabel.className = 'text-xs text-green-400 font-medium';
      liveLabel.textContent = 'REPLAYING';
      controls.appendChild(liveLabel);
    }

    container.appendChild(controls);

    // ── 4-panel grid ───────────────────────────────────
    const grid = document.createElement('div');
    grid.className = 'grid grid-cols-2 gap-4';
    grid.style.height = 'calc(100vh - 240px)';

    grid.appendChild(renderCommandFeed());
    grid.appendChild(renderGoalsAndSuggestions());
    grid.appendChild(renderNoteworthy());
    grid.appendChild(renderTargetContext());

    container.appendChild(grid);
  }

  // ── Panel: Command Feed (top-left) ─────────────────

  function renderCommandFeed() {
    const panel = makePanel('Command Feed', 'slate');

    const list = document.createElement('div');
    list.className = 'space-y-2 overflow-y-auto flex-1 pr-1';

    if (events.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'text-sm text-slate-400 italic';
      empty.textContent = 'No shell events yet. Start a session or load mock data.';
      list.appendChild(empty);
    }

    for (const evt of events) {
      list.appendChild(makeEventCard(evt));
    }

    panel.appendChild(list);

    // Auto-scroll to bottom
    requestAnimationFrame(() => { list.scrollTop = list.scrollHeight; });

    return panel;
  }

  function makeEventCard(evt) {
    const card = document.createElement('div');
    card.className = 'bg-slate-800 rounded-lg p-3 cursor-pointer hover:bg-slate-750 transition-colors border border-slate-700';

    // Header row: time + target + duration
    const header = document.createElement('div');
    header.className = 'flex items-center gap-2 mb-1';

    const time = document.createElement('span');
    time.className = 'text-xs text-slate-400 font-mono';
    time.textContent = formatTime(evt.timestamp);

    header.appendChild(time);

    if (evt.targetHost) {
      const target = document.createElement('span');
      target.className = 'text-xs px-1.5 py-0.5 rounded bg-slate-700 text-slate-300 font-mono';
      target.textContent = evt.targetHost;
      target.onclick = (e) => { e.stopPropagation(); pinnedTarget = evt.targetHost; render(); };
      target.title = 'Pin this target in context panel';
      header.appendChild(target);
    }

    if (evt.duration > 0) {
      const dur = document.createElement('span');
      dur.className = 'text-xs text-slate-500';
      dur.textContent = formatDuration(evt.duration);
      header.appendChild(dur);
    }

    if (evt.exitCode !== 0) {
      const exitBadge = document.createElement('span');
      exitBadge.className = 'text-xs px-1.5 py-0.5 rounded bg-red-900/40 text-red-400';
      exitBadge.textContent = `exit ${evt.exitCode}`;
      header.appendChild(exitBadge);
    }

    card.appendChild(header);

    // Command line
    const cmdLine = document.createElement('div');
    cmdLine.className = 'font-mono text-sm text-green-400 mb-1 break-all';
    cmdLine.textContent = `$ ${evt.command}`;
    card.appendChild(cmdLine);

    // Flag badges
    if (evt.flags.length > 0) {
      const flagRow = document.createElement('div');
      flagRow.className = 'flex flex-wrap gap-1 mb-1';
      for (const flag of evt.flags) {
        const style = FLAG_STYLES[flag] || { label: flag, bg: 'bg-slate-600 text-slate-300' };
        const badge = document.createElement('span');
        badge.className = `text-xs px-1.5 py-0.5 rounded font-medium ${style.bg}`;
        badge.textContent = style.label;
        flagRow.appendChild(badge);
      }
      card.appendChild(flagRow);
    }

    // Output (collapsed by default, expandable)
    const isExpanded = expandedEventId === evt.id;
    if (evt.output) {
      if (isExpanded) {
        const output = document.createElement('pre');
        output.className = 'text-xs text-slate-300 mt-2 p-2 bg-slate-900 rounded overflow-x-auto max-h-48 overflow-y-auto whitespace-pre-wrap break-all font-mono';
        output.textContent = evt.output;
        card.appendChild(output);
      } else {
        // Show first line preview
        const firstLine = evt.output.split('\n').find(l => l.trim()) || '';
        if (firstLine) {
          const preview = document.createElement('div');
          preview.className = 'text-xs text-slate-500 truncate font-mono';
          preview.textContent = firstLine.substring(0, 80) + (firstLine.length > 80 ? '...' : '');
          card.appendChild(preview);
        }
      }
    }

    card.onclick = () => {
      expandedEventId = expandedEventId === evt.id ? null : evt.id;
      render();
    };

    return card;
  }

  // ── Panel: Goals & Suggestions (top-right) ─────────

  function renderGoalsAndSuggestions() {
    const panel = makePanel('Goals & Suggestions', 'slate');

    // Goals section
    const goalsHeader = document.createElement('div');
    goalsHeader.className = 'flex items-center justify-between mb-2';
    const goalsTitle = document.createElement('h4');
    goalsTitle.className = 'text-xs font-semibold text-slate-400 uppercase tracking-wider';
    goalsTitle.textContent = 'Session Goals';
    goalsHeader.appendChild(goalsTitle);

    const addGoalBtn = btn('+', 'ghost');
    addGoalBtn.className += ' text-xs px-2 py-0.5';
    addGoalBtn.onclick = () => showGoalInput();
    goalsHeader.appendChild(addGoalBtn);
    panel.appendChild(goalsHeader);

    const goalsList = document.createElement('div');
    goalsList.className = 'space-y-1 mb-4';

    if (goals.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'text-xs text-slate-500 italic mb-4';
      empty.textContent = 'No goals set for this session.';
      goalsList.appendChild(empty);
    }

    // Show incomplete first, then completed
    const sorted = [...goals].sort((a, b) => {
      if (a.completed !== b.completed) return a.completed ? 1 : -1;
      return a.createdAt - b.createdAt;
    });

    for (const goal of sorted) {
      goalsList.appendChild(makeGoalRow(goal));
    }
    panel.appendChild(goalsList);

    // Suggestions section
    const sugTitle = document.createElement('h4');
    sugTitle.className = 'text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2 mt-2 pt-2 border-t border-slate-700';
    sugTitle.textContent = 'Suggested Next Steps';
    panel.appendChild(sugTitle);

    const suggestions = generateSuggestions(events, hosts, data);
    const sugList = document.createElement('div');
    sugList.className = 'space-y-2 overflow-y-auto flex-1';

    if (suggestions.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'text-xs text-slate-500 italic';
      empty.textContent = events.length === 0 ? 'Run some commands to get suggestions.' : 'No suggestions right now.';
      sugList.appendChild(empty);
    }

    for (const sug of suggestions) {
      sugList.appendChild(makeSuggestionCard(sug));
    }
    panel.appendChild(sugList);

    return panel;
  }

  function makeGoalRow(goal) {
    const row = document.createElement('div');
    row.className = `flex items-start gap-2 px-2 py-1.5 rounded ${goal.completed ? 'opacity-50' : ''}`;

    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = goal.completed;
    checkbox.className = 'mt-0.5 accent-green-500';
    checkbox.onclick = async (e) => {
      e.stopPropagation();
      goal.completed = !goal.completed;
      goal.completedAt = goal.completed ? Date.now() : null;
      data.liveAssistGoals = goals;
      try {
        await saveEngagementData(engagementId, data);
      } catch (err) { console.warn('Goal save failed:', err); }
      render();
    };

    const text = document.createElement('span');
    text.className = `text-sm ${goal.completed ? 'line-through text-slate-500' : 'text-slate-200'}`;
    text.textContent = goal.text;

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'ml-auto text-xs text-slate-600 hover:text-red-400';
    deleteBtn.textContent = '\u00d7';
    deleteBtn.onclick = async (e) => {
      e.stopPropagation();
      const idx = goals.findIndex(g => g.id === goal.id);
      if (idx !== -1) goals.splice(idx, 1);
      data.liveAssistGoals = goals;
      try {
        await saveEngagementData(engagementId, data);
      } catch (err) { console.warn('Goal delete failed:', err); }
      render();
    };

    row.appendChild(checkbox);
    row.appendChild(text);
    row.appendChild(deleteBtn);
    return row;
  }

  function showGoalInput() {
    const overlay = document.createElement('div');
    overlay.className = 'fixed inset-0 bg-black/40 z-50 flex items-center justify-center';

    const modal = document.createElement('div');
    modal.className = 'bg-slate-800 rounded-xl shadow-xl p-4 w-full max-w-md space-y-3 border border-slate-700';

    const title = document.createElement('h3');
    title.className = 'text-sm font-semibold text-slate-200';
    title.textContent = 'Add session goal';
    modal.appendChild(title);

    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'field w-full text-sm bg-slate-900 text-slate-200 border-slate-600';
    input.placeholder = 'e.g. Enumerate SQLDB01 for lateral movement paths';
    modal.appendChild(input);

    const btnRow = document.createElement('div');
    btnRow.className = 'flex justify-end gap-2';

    const cancelBtn = btn('Cancel', 'ghost');
    cancelBtn.onclick = () => overlay.remove();

    const addBtn = btn('Add', 'primary');
    addBtn.onclick = async () => {
      const text = input.value.trim();
      if (!text) { input.focus(); return; }
      goals.push(newGoal({ text }));
      data.liveAssistGoals = goals;
      try {
        await saveEngagementData(engagementId, data);
        toastSuccess('Goal added.');
      } catch (err) { toastError('Save failed: ' + err.message); }
      overlay.remove();
      render();
    };

    btnRow.appendChild(cancelBtn);
    btnRow.appendChild(addBtn);
    modal.appendChild(btnRow);

    overlay.appendChild(modal);
    overlay.onclick = (e) => { if (e.target === overlay) overlay.remove(); };
    document.body.appendChild(overlay);
    input.focus();
  }

  function makeSuggestionCard(sug) {
    const card = document.createElement('div');
    card.className = 'bg-slate-800 rounded-lg p-2.5 border border-slate-700';

    const text = document.createElement('div');
    text.className = 'text-sm text-slate-300 mb-1';
    text.textContent = sug.text;
    card.appendChild(text);

    if (sug.cmd) {
      const cmd = document.createElement('div');
      cmd.className = 'font-mono text-xs text-indigo-400 bg-slate-900 rounded px-2 py-1 cursor-pointer hover:bg-slate-850';
      cmd.textContent = `$ ${sug.cmd}`;
      cmd.title = 'Click to copy';
      cmd.onclick = () => {
        navigator.clipboard.writeText(sug.cmd).then(() => toastSuccess('Command copied.'));
      };
      card.appendChild(cmd);
    }

    return card;
  }

  // ── Panel: Noteworthy Findings (bottom-left) ───────

  function renderNoteworthy() {
    const panel = makePanel('Noteworthy Findings', 'slate');

    const list = document.createElement('div');
    list.className = 'space-y-2 overflow-y-auto flex-1';

    // Collect findings from events — most recent first
    const findings = [];
    for (const evt of [...events].reverse()) {
      for (const flag of evt.flags) {
        const style = FLAG_STYLES[flag];
        if (!style) continue;
        findings.push({
          flag,
          label: style.label,
          bg: style.bg,
          target: evt.targetHost,
          command: evt.command,
          time: evt.timestamp,
          detail: extractFindingDetail(evt, flag),
        });
      }
    }

    if (findings.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'text-sm text-slate-400 italic';
      empty.textContent = 'No noteworthy findings yet.';
      list.appendChild(empty);
    }

    for (const finding of findings.slice(0, 20)) {
      list.appendChild(makeFindingCard(finding));
    }

    panel.appendChild(list);
    return panel;
  }

  function extractFindingDetail(evt, flag) {
    switch (flag) {
      case 'new_ports': {
        const ports = evt.output.match(/\d+\/tcp\s+open\s+\S+/g) || [];
        return ports.map(p => p.trim()).join(', ');
      }
      case 'credential_found': {
        // Look for password-like patterns
        if (evt.output.includes('DB_PASS=')) return 'Database credentials in .env file';
        if (evt.output.includes('DefaultPassword')) return 'Auto-logon credentials in registry';
        if (evt.output.includes('SMTP_PASS=')) return 'SMTP credentials in config';
        return 'Credentials discovered';
      }
      case 'credential_valid':
        return evt.output.includes('Pwn3d') ? 'Admin access confirmed' : 'Authentication successful';
      case 'credential_cracked': {
        const match = evt.output.match(/([a-f0-9]{32}):(.+)/);
        return match ? `Cracked: ${match[2]}` : 'Hash cracked successfully';
      }
      case 'hash_dump':
        return 'SAM hashes + cached domain logons + LSA secrets';
      case 'admin_access': {
        const pwned = [...(evt.output.matchAll(/(\S+)\s+.*Pwn3d/g))].map(m => m[1]);
        return pwned.length > 0 ? `Admin on: ${pwned.join(', ')}` : 'Administrative access confirmed';
      }
      case 'privesc_possible':
        return 'SeImpersonatePrivilege enabled — potato attack viable';
      case 'shell_access':
        return `Interactive shell on ${evt.targetHost}`;
      case 'command_exec':
        return 'Remote command execution confirmed';
      default:
        return null;
    }
  }

  function makeFindingCard(finding) {
    const card = document.createElement('div');
    card.className = 'bg-slate-800 rounded-lg p-2.5 border border-slate-700';

    const header = document.createElement('div');
    header.className = 'flex items-center gap-2 mb-1';

    const badge = document.createElement('span');
    badge.className = `text-xs px-1.5 py-0.5 rounded font-medium ${finding.bg}`;
    badge.textContent = finding.label;
    header.appendChild(badge);

    if (finding.target) {
      const target = document.createElement('span');
      target.className = 'text-xs font-mono text-slate-400';
      target.textContent = finding.target;
      header.appendChild(target);
    }

    const time = document.createElement('span');
    time.className = 'text-xs text-slate-500 ml-auto';
    time.textContent = timeAgo(finding.time);
    header.appendChild(time);

    card.appendChild(header);

    if (finding.detail) {
      const detail = document.createElement('div');
      detail.className = 'text-xs text-slate-400';
      detail.textContent = finding.detail;
      card.appendChild(detail);
    }

    return card;
  }

  // ── Panel: Target Context (bottom-right) ───────────

  function renderTargetContext() {
    const panel = makePanel('Target Context', 'slate');

    if (!pinnedTarget) {
      const empty = document.createElement('p');
      empty.className = 'text-sm text-slate-400 italic';
      empty.textContent = 'Click a target IP in the command feed to pin it here.';
      panel.appendChild(empty);
      return panel;
    }

    const host = hostByIp[pinnedTarget];

    // Target header
    const header = document.createElement('div');
    header.className = 'mb-3';

    const ipEl = document.createElement('div');
    ipEl.className = 'text-lg font-mono font-bold text-slate-200';
    ipEl.textContent = pinnedTarget;
    header.appendChild(ipEl);

    if (host) {
      const hostInfo = document.createElement('div');
      hostInfo.className = 'text-sm text-slate-400';
      hostInfo.textContent = `${host.hostname || 'Unknown'} — ${host.os || 'Unknown OS'}`;
      header.appendChild(hostInfo);

      const statusBadge = document.createElement('span');
      const statusColors = {
        compromised: 'bg-red-900/40 text-red-400',
        observed:    'bg-green-900/40 text-green-400',
        unknown:     'bg-slate-700 text-slate-400',
      };
      statusBadge.className = `inline-block text-xs px-2 py-0.5 rounded mt-1 ${statusColors[host.status] || statusColors.unknown}`;
      statusBadge.textContent = host.status;
      header.appendChild(statusBadge);
    } else {
      const unknown = document.createElement('div');
      unknown.className = 'text-sm text-slate-500 italic';
      unknown.textContent = 'Host not yet in engagement data';
      header.appendChild(unknown);
    }

    panel.appendChild(header);

    // Commands run against this target
    const targetEvents = events.filter(e => e.targetHost === pinnedTarget);
    if (targetEvents.length > 0) {
      const section = makeSection('Commands on this target');
      const cmdList = document.createElement('div');
      cmdList.className = 'space-y-1 max-h-32 overflow-y-auto';
      for (const evt of targetEvents) {
        const row = document.createElement('div');
        row.className = 'text-xs font-mono text-slate-400 truncate';
        row.textContent = `[${formatTime(evt.timestamp)}] ${evt.command}`;
        row.title = evt.command;
        cmdList.appendChild(row);
      }
      section.appendChild(cmdList);
      panel.appendChild(section);
    }

    // Credentials found for this target
    const targetCreds = (data.credentials || []).filter(c => {
      if (!c.sourceHostId || !host) return false;
      return c.sourceHostId === host.id;
    });
    // Also check shell events for creds mentioning this host
    const credEvents = events.filter(e => e.targetHost === pinnedTarget && e.flags.some(f => f.startsWith('credential')));

    if (targetCreds.length > 0 || credEvents.length > 0) {
      const section = makeSection('Credentials');
      for (const cred of targetCreds) {
        const row = document.createElement('div');
        row.className = 'text-xs text-slate-300 font-mono';
        row.textContent = `${cred.domain ? cred.domain + '\\' : ''}${cred.username} (${cred.secretType})`;
        section.appendChild(row);
      }
      if (credEvents.length > 0 && targetCreds.length === 0) {
        const note = document.createElement('div');
        note.className = 'text-xs text-slate-500 italic';
        note.textContent = `${credEvents.length} credential event(s) — not yet added to tracker`;
        section.appendChild(note);
      }
      panel.appendChild(section);
    }

    // Host snapshots (from existing data)
    if (host) {
      const hostSnaps = snapshots.filter(s => s.hostId === host.id);
      const snapTypes = [...new Set(hostSnaps.map(s => s.commandType))];
      if (snapTypes.length > 0) {
        const section = makeSection('Available data');
        const typeList = document.createElement('div');
        typeList.className = 'flex flex-wrap gap-1';
        for (const t of snapTypes) {
          const chip = document.createElement('span');
          chip.className = 'text-xs px-1.5 py-0.5 rounded bg-slate-700 text-slate-300';
          chip.textContent = t;
          typeList.appendChild(chip);
        }
        section.appendChild(typeList);
        panel.appendChild(section);
      }
    }

    // Findings on this target
    const targetFindings = events
      .filter(e => e.targetHost === pinnedTarget && e.flags.length > 0)
      .flatMap(e => e.flags.map(f => FLAG_STYLES[f]?.label).filter(Boolean));
    const uniqueFindings = [...new Set(targetFindings)];

    if (uniqueFindings.length > 0) {
      const section = makeSection('Findings');
      const findingList = document.createElement('div');
      findingList.className = 'flex flex-wrap gap-1';
      for (const f of uniqueFindings) {
        const chip = document.createElement('span');
        chip.className = 'text-xs px-1.5 py-0.5 rounded bg-slate-700 text-slate-300';
        chip.textContent = f;
        findingList.appendChild(chip);
      }
      section.appendChild(findingList);
      panel.appendChild(section);
    }

    return panel;
  }

  // ── Shared helpers ─────────────────────────────────

  function makePanel(title, color) {
    const panel = document.createElement('div');
    panel.className = 'bg-slate-900 rounded-xl border border-slate-700 p-4 flex flex-col overflow-hidden';

    const header = document.createElement('h3');
    header.className = 'text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3';
    header.textContent = title;
    panel.appendChild(header);

    return panel;
  }

  function makeSection(title) {
    const section = document.createElement('div');
    section.className = 'mb-3';
    const h = document.createElement('h4');
    h.className = 'text-xs font-semibold text-slate-500 uppercase tracking-wider mb-1';
    h.textContent = title;
    section.appendChild(h);
    return section;
  }
}
