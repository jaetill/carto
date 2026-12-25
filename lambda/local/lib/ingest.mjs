// ingest.mjs — THE SEAM between capture and the graph.
//
// Every capture front-end (run wrapper, feed pipe, a future transcript tailer or
// watch folder) builds an event and calls ingest(event). Nothing tool-specific
// or terminal-specific lives in the front-ends; it all lives behind here.
//
// event = {
//   command,        // the command line that produced the output (for detection)
//   text,           // captured output to parse (an -oX file's contents, else stdout)
//   sourceFile,     // optional: path the text came from (for provenance)
//   exitCode,       // optional
//   engagement,     // engagement id (default 'home')
//   engagementName, // used only if the engagement must be created
//   api,            // optional injected api client (tests / reuse)
// }

import { makeApi } from './api.mjs';
import { detectTool } from './detect.mjs';

// Merge scanned hosts into the engagement's host list, keyed by IP so a re-scan
// updates in place. Existing ids + status (e.g. 'compromised') are preserved.
function mergeHosts(engagementId, existing, scanned) {
  const hosts = [...existing];
  const byIp = new Map(existing.map((h) => [h.ip, h]));
  let added = 0;
  let updated = 0;
  for (const s of scanned) {
    const prev = byIp.get(s.ip);
    if (prev) {
      prev.hostname = s.hostname || prev.hostname;
      prev.os = s.os || prev.os;
      prev.osFamily = s.osFamily && s.osFamily !== 'unknown' ? s.osFamily : prev.osFamily;
      updated++;
    } else {
      const host = {
        // The graph keys hosts by id alone, and private addresses repeat between
        // engagements, so the id has to name the engagement too.
        id: `host-${engagementId}-${s.ip}`,
        ip: s.ip,
        hostname: s.hostname || '',
        os: s.os || '',
        osFamily: s.osFamily || 'unknown',
        status: 'observed',
        notes: '',
        createdAt: Date.now(),
      };
      hosts.push(host);
      byIp.set(s.ip, host);
      added++;
    }
  }
  return { hosts, added, updated };
}

export async function ingest(event) {
  const engId = event.engagement || 'home';
  const ctx = {
    command: event.command || '',
    text: event.text || '',
    sourceFile: event.sourceFile,
    exitCode: event.exitCode,
    cwd: event.cwd,
    ts: event.ts || Date.now(),
  };

  const tool = detectTool(ctx);
  if (!tool) return { ingested: false, reason: 'no matching tool', command: ctx.command };

  const extracted = tool.extract(ctx);
  if (extracted.error) return { ingested: false, reason: extracted.error, tool: tool.name };

  const api = event.api || makeApi();
  await api.ensureEngagement(engId, event.engagementName);

  // hosts → /data
  const data = (await api.getData(engId)) || { hosts: [], notes: '', credentials: [] };
  data.hosts = data.hosts || [];
  const merged = mergeHosts(engId, data.hosts, extracted.hosts || []);
  data.hosts = merged.hosts;
  await api.saveData(engId, data);

  // raw tool output → /imports (drives ports/vulns), if the tool produced any
  if (extracted.imports?.length) {
    const imports = (await api.getImports(engId)) || [];
    imports.push(...extracted.imports);
    await api.saveImports(engId, imports);
  }

  // The graph DB is one consumer, not the source of truth. If Neo4j is down the
  // hosts/imports are already persisted and the terminal advice still works off
  // the parsed scan — so a sync failure degrades, it doesn't abort the capture.
  let graphWarning = null;
  try {
    await api.sync(engId);
  } catch (e) {
    graphWarning = `graph not updated (${e.message}) — data saved; re-sync when Neo4j is up`;
  }
  const graph = await api.getGraph(engId).catch(() => null);

  return {
    ingested: true,
    tool: tool.name,
    engagement: engId,
    added: merged.added,
    updated: merged.updated,
    summary: extracted.summary || {},
    hosts: extracted.hosts || [],
    graph,
    graphWarning,
  };
}
