import { getIdToken } from '../../auth.js';
import { API_BASE, LOCAL_API } from '../../config.js';

const API_URL = API_BASE;

// Local backend ignores auth; send a placeholder so no Cognito token is needed.
function authToken() {
  return LOCAL_API ? 'local-dev' : getIdToken();
}

export async function apiGet(path) {
  const token = authToken();
  const res = await fetch(`${API_URL}${path}`, {
    headers: { Authorization: token },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Fetch failed: ${res.status}`);
  return res.json();
}

export async function apiPost(path, body) {
  const token = authToken();
  const res = await fetch(`${API_URL}${path}`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json', Authorization: token },
    body:    JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Request failed: ${res.status}`);
  }
  return res.json();
}
