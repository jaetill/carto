// api.mjs — client for the local carto API.
//
// Low-level get/post plus the few engagement operations the ingest core needs.
// Every capture front-end shares this; none of them talk HTTP directly.

export function makeApi(base = process.env.CARTO_API || 'http://127.0.0.1:8787') {
  const url = (p) => `${base}${p}`;
  const AUTH = { Authorization: 'local-dev' }; // ignored locally

  async function get(p) {
    const res = await fetch(url(p), { headers: AUTH });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`GET ${p} → ${res.status}`);
    return res.json();
  }

  async function post(p, body) {
    const res = await fetch(url(p), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...AUTH },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`POST ${p} → ${res.status}`);
    return res.json().catch(() => ({}));
  }

  return {
    base,
    get,
    post,

    async ensureEngagement(id, name) {
      const list = (await get('/engagements')) || [];
      if (list.find((e) => e.id === id)) return false;
      list.push({ id, name: name || id, status: 'active', createdAt: Date.now() });
      await post('/engagements', list);
      return true;
    },

    getData: (id) => get(`/engagement/${id}/data`),
    saveData: (id, data) => post(`/engagement/${id}/data`, data),
    getImports: (id) => get(`/engagement/${id}/imports`),
    saveImports: (id, imports) => post(`/engagement/${id}/imports`, imports),
    sync: (id) => post(`/engagement/${id}/graph/sync`, {}),
    getGraph: (id) => get(`/engagement/${id}/graph`),
  };
}
