// Lambda: cartoApi — single function, routes all API paths via path detection
//   GET/POST /engagements                     — list/save all engagements
//   GET/POST /engagement/{id}/data            — hosts, notes, credentials (POST triggers Neo4j sync)
//   GET/POST /engagement/{id}/snapshots       — command snapshots (POST triggers Neo4j sync)
//   GET/POST /engagement/{id}/imports         — tool imports (POST triggers Neo4j sync)
//   GET      /engagement/{id}/graph           — topology graph from Neo4j
//   GET/POST /engagement/{id}/graph/paths     — attack paths
//   POST     /engagement/{id}/graph/paths/delete — remove attack path
//   POST     /engagement/{id}/graph/sync      — force full Neo4j resync
//
// Auth: none — single-user local tool (see ADR-0002). All routes are open.
// Storage: local JSON files under CARTO_DATA_DIR (see store.mjs)
// Env vars: NEO4J_URI, NEO4J_USERNAME, NEO4J_DATABASE, NEO4J_PASSWORD
// Note: ES module (.mjs) — use import/export, not require()

import { Sentry } from './lib/sentry.mjs';
import { storeGet, storePut } from './store.mjs';
import {
  getTopology,
  getAttackPaths,
  addAttackPath,
  removeAttackPath,
  getSuggestData,
} from './graph.mjs';
import { buildSuggestions } from './suggest.mjs';
import { afterDataSave, afterSnapshotSave, afterImportSave, syncEngagementFull } from './sync.mjs';

// ── Response helper ───────────────────────────────────────

function respond(statusCode, body) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Authorization,Content-Type',
    },
    body: JSON.stringify(body),
  };
}

// ── Graph sync wrapper — never fails the main request ─────

async function graphSync(label, fn) {
  try {
    await fn();
  } catch (e) {
    console.error(`[graph:${label}]`, e.message);
  }
}

// ── Handler ───────────────────────────────────────────────

export const handler = Sentry.wrapHandler(async (event) => {
  const method = event.httpMethod;
  const path = event.path;

  try {
    // ── Engagements ──────────────────────────────────────

    if (method === 'GET' && path === '/engagements') {
      const data = await storeGet('engagements.json');
      return respond(200, data || []);
    }

    if (method === 'POST' && path === '/engagements') {
      const body = JSON.parse(event.body);
      await storePut('engagements.json', body);
      return respond(200, { ok: true });
    }

    // ── Engagement data (hosts + notes) ──────────────────

    const dataMatch = path.match(/^\/engagement\/([^/]+)\/data$/);

    if (method === 'GET' && dataMatch) {
      const data = await storeGet(`engagements/${dataMatch[1]}/data.json`);
      return respond(data ? 200 : 404, data || {});
    }

    if (method === 'POST' && dataMatch) {
      const engId = dataMatch[1];
      const body = JSON.parse(event.body);
      await storePut(`engagements/${engId}/data.json`, body);
      await graphSync('data', () => afterDataSave(engId, body));
      return respond(200, { ok: true });
    }

    // ── Snapshots ─────────────────────────────────────────

    const snapMatch = path.match(/^\/engagement\/([^/]+)\/snapshots$/);

    if (method === 'GET' && snapMatch) {
      const data = await storeGet(`engagements/${snapMatch[1]}/snapshots.json`);
      return respond(200, data || []);
    }

    if (method === 'POST' && snapMatch) {
      const engId = snapMatch[1];
      const snapshots = JSON.parse(event.body);
      await storePut(`engagements/${engId}/snapshots.json`, snapshots);
      await graphSync('snapshots', async () => {
        const data = await storeGet(`engagements/${engId}/data.json`);
        await afterSnapshotSave(engId, snapshots, data?.hosts || []);
      });
      return respond(200, { ok: true });
    }

    // ── Imports ───────────────────────────────────────────

    const importsMatch = path.match(/^\/engagement\/([^/]+)\/imports$/);

    if (method === 'GET' && importsMatch) {
      const data = await storeGet(`engagements/${importsMatch[1]}/imports.json`);
      return respond(200, data || []);
    }

    if (method === 'POST' && importsMatch) {
      const engId = importsMatch[1];
      const imports = JSON.parse(event.body);
      await storePut(`engagements/${engId}/imports.json`, imports);
      await graphSync('imports', async () => {
        const data = await storeGet(`engagements/${engId}/data.json`);
        await afterImportSave(engId, imports, data?.hosts || []);
      });
      return respond(200, { ok: true });
    }

    // ── Graph: topology ───────────────────────────────────

    const graphMatch = path.match(/^\/engagement\/([^/]+)\/graph$/);

    if (method === 'GET' && graphMatch) {
      const topology = await getTopology(graphMatch[1]);
      return respond(200, topology);
    }

    // ── Suggestions: precomputed enumeration next-steps ───
    const suggMatch = path.match(/^\/engagement\/([^/]+)\/suggestions$/);

    if (method === 'GET' && suggMatch) {
      const data = await getSuggestData(suggMatch[1]);
      const from = event.queryStringParameters?.from || 'local';
      const ran = (await storeGet(`engagements/${suggMatch[1]}/ran.json`)) || [];
      return respond(200, buildSuggestions(data, from, { ran }));
    }

    // ── Graph: attack paths ───────────────────────────────

    const pathsMatch = path.match(/^\/engagement\/([^/]+)\/graph\/paths$/);

    if (method === 'GET' && pathsMatch) {
      const paths = await getAttackPaths(pathsMatch[1]);
      return respond(200, paths);
    }

    if (method === 'POST' && pathsMatch) {
      const engId = pathsMatch[1];
      const body = JSON.parse(event.body);
      await addAttackPath(engId, body);
      return respond(200, { ok: true });
    }

    // ── Graph: delete attack path edge ────────────────────

    const pathDeleteMatch = path.match(/^\/engagement\/([^/]+)\/graph\/paths\/delete$/);

    if (method === 'POST' && pathDeleteMatch) {
      const { edgeId } = JSON.parse(event.body);
      if (!edgeId) return respond(400, { error: 'edgeId required' });
      await removeAttackPath(edgeId);
      return respond(200, { ok: true });
    }

    // ── Graph: full re-sync ───────────────────────────────

    const syncMatch = path.match(/^\/engagement\/([^/]+)\/graph\/sync$/);

    if (method === 'POST' && syncMatch) {
      await syncEngagementFull(syncMatch[1]);
      return respond(200, { ok: true });
    }

    return respond(404, { error: 'Not found' });
  } catch (e) {
    console.error(e);
    return respond(500, { error: 'internal_error' });
  }
});
