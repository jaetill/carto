// server.mjs — run the real cartoApi Lambda handler locally.
//
// This is NOT a reimplementation. It imports the exact production handler from
// ../index.mjs and feeds it API-Gateway-shaped events. Storage and Neo4j are
// redirected to local resources purely via environment variables:
//   • CARTO_DATA_DIR   → s3.mjs writes JSON files here instead of S3
//   • NEO4J_PASSWORD   → graph.mjs skips Secrets Manager
//   • NEO4J_URI/USERNAME/DATABASE → point at the local Neo4j container
//
// Auth: locally there is no Cognito. We inject a carto-users group claim so the
// handler's requireGroup() check passes. Bind to 127.0.0.1 only — never exposed.
//
// Usage:  node lambda/local/server.mjs   (see .env.local / npm run local:api)

import { createServer } from 'node:http';
import { handler } from '../index.mjs';

const PORT = Number(process.env.CARTO_LOCAL_PORT || 8787);
const HOST = '127.0.0.1';

// CORS so the Vite dev server (http://localhost:5173) can call us.
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization,Content-Type',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 25e6) req.destroy(); });
    req.on('end', () => resolve(data || null));
    req.on('error', reject);
  });
}

// Translate an incoming HTTP request into the Lambda event the handler expects.
function toEvent(req, body) {
  const url = new URL(req.url, `http://${HOST}`);
  return {
    httpMethod: req.method,
    path: url.pathname,
    queryStringParameters: Object.fromEntries(url.searchParams),
    headers: req.headers,
    body,
    // Stand in for the API Gateway Cognito authorizer.
    requestContext: {
      authorizer: {
        claims: {
          'cognito:groups': 'carto-users',
          'cognito:username': 'local-dev',
          email: 'local@localhost',
        },
      },
    },
  };
}

const server = createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS);
    return res.end();
  }
  // Liveness probe: process is up and accepting connections. Intentionally
  // dependency-free (does NOT touch Neo4j) — this answers "is the API process
  // alive?", not "is the whole stack ready?". Kept in the local wrapper only;
  // the production handler stays behind the Cognito authorizer. For a readiness
  // check that pings Neo4j, add a separate /ready route.
  if (req.method === 'GET' && req.url.split('?')[0] === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json', ...CORS });
    return res.end(JSON.stringify({ ok: true, service: 'carto-local-api', ts: new Date().toISOString() }));
  }
  try {
    const body = await readBody(req);
    const result = await handler(toEvent(req, body), {});
    res.writeHead(result.statusCode || 200, { ...result.headers, ...CORS });
    res.end(result.body ?? '');
  } catch (e) {
    console.error('[local-server]', e);
    res.writeHead(500, { 'Content-Type': 'application/json', ...CORS });
    res.end(JSON.stringify({ error: e.message }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`carto local API → http://${HOST}:${PORT}`);
  console.log(`  data dir : ${process.env.CARTO_DATA_DIR || '(unset — WILL HIT S3!)'}`);
  console.log(`  neo4j    : ${process.env.NEO4J_URI || '(unset)'}`);
});
