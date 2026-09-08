// server.mjs — the carto local API server.
//
// Serves the request handler from ../index.mjs over plain HTTP on 127.0.0.1.
// The handler keeps an (event, context) contract; this server translates HTTP
// requests into that shape. Storage and Neo4j are local, via environment vars:
//   • CARTO_DATA_DIR   → store.mjs reads/writes JSON files here
//   • NEO4J_PASSWORD   → Neo4j password (read from the environment)
//   • NEO4J_URI/USERNAME/DATABASE → point at the local Neo4j container
//
// No auth: single-user local tool (see ADR-0002). Bind to 127.0.0.1 only.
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
  // Chrome Private Network Access: a localhost page fetching 127.0.0.1 sends a
  // PNA preflight and blocks the response without this header.
  'Access-Control-Allow-Private-Network': 'true',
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
  };
}

const server = createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS);
    return res.end();
  }
  // Liveness probe: process is up and accepting connections. Intentionally
  // dependency-free (does NOT touch Neo4j) — this answers "is the API process
  // alive?", not "is the whole stack ready?". For a readiness check that pings
  // Neo4j, add a separate /ready route.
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
