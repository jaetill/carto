#!/usr/bin/env node
// register-mcp.mjs — add (or refresh) the carto MCP server in the Claude Desktop
// config. Safe + idempotent: backs up once, merges into any existing mcpServers,
// touches nothing else. Re-run after moving the repo. Takes effect on app restart.
//
//   node lambda/local/register-mcp.mjs

import { readFileSync, writeFileSync, existsSync, copyFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CONFIG = join(process.env.APPDATA || '', 'Claude', 'claude_desktop_config.json');
const here = dirname(fileURLToPath(import.meta.url));
const mcpPath = resolve(here, 'mcp.mjs');

let config = {};
if (existsSync(CONFIG)) {
  const raw = readFileSync(CONFIG, 'utf8');
  try {
    config = JSON.parse(raw);
  } catch (e) {
    console.error(`Config exists but is not valid JSON (${e.message}). Aborting — fix it by hand.`);
    process.exit(1);
  }
  // one-time backup
  const bak = CONFIG + '.carto.bak';
  if (!existsSync(bak)) {
    copyFileSync(CONFIG, bak);
    console.log(`Backed up existing config → ${bak}`);
  }
} else {
  console.log('No existing Claude config — creating a new one.');
}

config.mcpServers ??= {};
config.mcpServers.carto = {
  command: 'node',
  args: [mcpPath],
  env: { CARTO_API: process.env.CARTO_API || 'http://127.0.0.1:8787' },
};

writeFileSync(CONFIG, JSON.stringify(config, null, 2) + '\n', 'utf8');
console.log(`Registered "carto" MCP server → ${CONFIG}`);
console.log(`  command: node ${mcpPath}`);
console.log('Restart the Claude app to load it. (The local API must be running.)');
