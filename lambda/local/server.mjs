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
import { spawn } from 'node:child_process';
import { handler } from '../index.mjs';
import { ingest } from './lib/ingest.mjs';
import { advise, adviseError } from './lib/advisor.mjs';
import { readFreshFile } from './lib/scan-file.mjs';
import { requestAllowed } from './lib/request-guard.mjs';
import { storeGet, storePut } from '../store.mjs';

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
    req.on('data', (c) => {
      data += c;
      if (data.length > 25e6) req.destroy();
    });
    req.on('end', () => resolve(data || null));
    req.on('error', reject);
  });
}

// ── Command console (/exec) ───────────────────────────────
// LOCAL REMOTE-CODE-EXECUTION SURFACE BY DESIGN. Runs an arbitrary command and
// streams its output back to the browser, then ingests + advises. Safe only
// because this server binds to 127.0.0.1 (single user). Guardrails:
//   • loopback bind (never expose this server on a LAN),
//   • requestAllowed() rejects other web sites before any route runs.

// Pull an `-oX <file>` target (not '-') out of a command, if present.
function execOutputXmlFile(cmd) {
  const m = cmd.match(/-oX\s+(\S+)/);
  return m && m[1] !== '-' ? m[1] : null;
}

const RESULT_MARK = 'CARTO_RESULT';

async function handleExec(req, res) {
  const raw = await readBody(req);
  let cmd,
    engagement = 'home',
    name;
  try {
    ({ cmd, engagement = 'home', name } = JSON.parse(raw || '{}'));
  } catch {
    cmd = null;
  }
  if (!cmd || typeof cmd !== 'string') {
    res.writeHead(400, { 'Content-Type': 'application/json', ...CORS });
    return res.end(JSON.stringify({ error: 'cmd (string) required' }));
  }

  res.writeHead(200, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-cache',
    'X-Accel-Buffering': 'no',
    ...CORS,
  });

  const startedAt = Date.now();
  const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd], {
    windowsHide: true,
  });
  let stdout = '',
    stderr = '';
  child.stdout.on('data', (c) => {
    const s = c.toString();
    stdout += s;
    res.write(s);
  });
  child.stderr.on('data', (c) => {
    const s = c.toString();
    stderr += s;
    res.write(s);
  });

  const exitCode = await new Promise((resolve) => {
    child.on('close', resolve);
    child.on('error', (e) => {
      res.write(`\n[carto] failed to start: ${e.message}\n`);
      resolve(-1);
    });
  });

  // Parse an -oX file if one was written, else the captured stdout.
  const xmlFile = execOutputXmlFile(cmd);
  let text = stdout,
    sourceFile;
  if (xmlFile) {
    const xml = await readFreshFile(xmlFile, startedAt);
    if (xml !== null) {
      text = xml;
      sourceFile = xmlFile;
    }
  }

  const payload = { exitCode };
  try {
    const result = await ingest({
      command: cmd,
      text,
      sourceFile,
      exitCode,
      engagement,
      engagementName: name,
    });
    payload.result = {
      ingested: result.ingested,
      reason: result.reason,
      tool: result.tool,
      engagement: result.engagement,
      added: result.added,
      updated: result.updated,
      summary: result.summary,
      graphWarning: result.graphWarning,
    };
    if (result.ingested) {
      payload.advice = await advise({ result, event: { command: cmd } });
    } else if (exitCode !== 0 || result.tool) {
      // Only a failed command or an unreadable scan. Output of a command that
      // worked can hold client passwords, and this sends it to an outside API.
      payload.advice = await adviseError({
        command: cmd,
        exitCode,
        output: `${stdout}\n${stderr}`,
      });
    }
  } catch (e) {
    payload.error = e.message;
  }
  // Record what worked, so suggestions can advance past it.
  if (exitCode === 0) {
    try {
      const rkey = `engagements/${engagement}/ran.json`;
      const ran = (await storeGet(rkey)) || [];
      ran.push({ cmd, ts: Date.now() });
      await storePut(rkey, ran.slice(-500));
    } catch {
      /* non-fatal */
    }
  }

  res.write(`\n${RESULT_MARK}${JSON.stringify(payload)}`);
  res.end();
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
  if (!requestAllowed(req.headers)) {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'forbidden origin' }));
  }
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
    return res.end(
      JSON.stringify({ ok: true, service: 'carto-local-api', ts: new Date().toISOString() }),
    );
  }
  // Command console — streams output live, then ingests + advises.
  if (req.method === 'POST' && req.url.split('?')[0] === '/exec') {
    return handleExec(req, res);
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
  console.log(`  data dir : ${process.env.CARTO_DATA_DIR || '(unset — nothing can be saved)'}`);
  console.log(`  neo4j    : ${process.env.NEO4J_URI || '(unset)'}`);
});
