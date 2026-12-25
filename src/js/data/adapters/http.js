// HTTP adapter — talks to the local carto API (server-backed build).
// Single-user local tool (see ADR-0002): no auth, no Authorization header.

import { API_BASE } from '../../config.js';
import { mergeSave } from '../mergeSave.js';

const API_URL = API_BASE;

// Files that scans also write to. For each: the version the page's copy started
// from, so a save or refresh can tell the page's own changes from a scan's.
const SHARED = /^\/engagements$|^\/engagement\/[^/]+\/(data|imports|snapshots)$/;
const lastSeen = new Map();

// One read-merge-write at a time per file, or two saves could undo each other.
const queues = new Map();
function inTurn(path, job) {
  const turn = (queues.get(path) ?? Promise.resolve()).then(job);
  queues.set(
    path,
    turn.catch(() => {}),
  );
  return turn;
}

const copy = (value) => JSON.parse(JSON.stringify(value));

async function read(path) {
  const res = await fetch(`${API_URL}${path}`);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Fetch failed: ${res.status}`);
  return res.json();
}

export async function apiGet(path) {
  const value = await read(path);
  if (SHARED.test(path)) lastSeen.set(path, copy(value));
  return value;
}

/**
 * Brings the page's copy up to date without losing its unsaved changes.
 * `apply` must put the merged value into the page before it returns.
 */
export function apiRefresh(path, current, apply) {
  return inTurn(path, async () => {
    const disk = await read(path);
    if (disk === null) return;
    apply(mergeSave(lastSeen.get(path) ?? null, copy(current()), disk));
    lastSeen.set(path, copy(disk));
  });
}

async function write(path, body) {
  const res = await fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Request failed: ${res.status}`);
  }
  return res.json();
}

export async function apiPost(path, body) {
  if (!SHARED.test(path)) return write(path, body);
  const mine = copy(body);
  const base = lastSeen.get(path) ?? null;
  return inTurn(path, async () => {
    const result = await write(path, mergeSave(base, mine, await read(path)));
    // Only after it worked, so a retry still counts as a change. A refresh may
    // have run meanwhile: add this save to what it saw.
    lastSeen.set(path, copy(mergeSave(base, mine, lastSeen.get(path) ?? null)));
    return result;
  });
}
