// HTTP adapter — talks to the local carto API (server-backed build).
// Single-user local tool (see ADR-0002): no auth, no Authorization header.

import { API_BASE } from '../../config.js';
import { mergeSave } from '../mergeSave.js';

const API_URL = API_BASE;

// Files that scans also write to. For each, what the page last loaded or saved.
const SHARED = /^\/engagements$|^\/engagement\/[^/]+\/(data|imports|snapshots)$/;
const lastSeen = new Map();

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

export async function apiPost(path, body) {
  let toSave = body;
  if (SHARED.test(path)) {
    const mine = copy(body);
    toSave = mergeSave(lastSeen.get(path) ?? null, mine, await read(path));
    // Not `toSave`: the page doesn't hold what a scan added until it reloads.
    lastSeen.set(path, mine);
  }
  const res = await fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(toSave),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Request failed: ${res.status}`);
  }
  return res.json();
}
