#!/usr/bin/env node
// feed.mjs — capture front-end #2: pipe or file.
//
//   nmap -oX - 192.168.1.0/24 | node lambda/local/feed.mjs -e home
//   node lambda/local/feed.mjs -e home -f scan.xml
//
// Thin wrapper over the shared ingest core: it just gets XML text (stdin/file)
// and hands an event to ingest(). All parsing/merging/graph logic lives in lib/.

import { readFile } from 'node:fs/promises';
import { ingest } from './lib/ingest.mjs';

function parseArgs(argv) {
  const a = { engagement: 'home', name: null, file: null };
  for (let i = 2; i < argv.length; i++) {
    const v = argv[i];
    if (v === '-e' || v === '--engagement') a.engagement = argv[++i];
    else if (v === '-n' || v === '--name') a.name = argv[++i];
    else if (v === '-f' || v === '--file') a.file = argv[++i];
    else if (v === '-h' || v === '--help') a.help = true;
  }
  return a;
}

const HELP = `carto feed — pipe a scan into the local graph

Usage:
  nmap -oX - <targets> | node lambda/local/feed.mjs -e <id>
  node lambda/local/feed.mjs -e <id> -f scan.xml

Options:
  -e, --engagement <id>   Engagement id (default: home)
  -n, --name <name>       Create the engagement with this name if missing
  -f, --file <path>       Read XML from a file instead of stdin`;

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) { console.log(HELP); return; }

  const text = args.file ? await readFile(args.file, 'utf8') : await readStdin();
  if (!text.trim()) throw new Error('No input. Pipe `nmap -oX -` output in, or pass --file.');

  const result = await ingest({
    command: args.file ? `nmap (file: ${args.file})` : 'nmap (stdin)',
    text,
    sourceFile: args.file || 'stdin',
    engagement: args.engagement,
    engagementName: args.name,
  });

  if (!result.ingested) {
    console.error(`Nothing ingested: ${result.reason}`);
    process.exit(1);
  }
  const s = result.summary || {};
  console.log(
    `→ ${result.engagement}: ${result.added} new host(s), ${result.updated} updated, ` +
      `${s.totalPorts ?? 0} port(s).` + (result.graphWarning ? '' : ' Graph synced.'),
  );
  if (result.graphWarning) console.log(`  ! ${result.graphWarning}`);
}

main().catch((e) => {
  console.error('feed failed:', e.message);
  process.exit(1);
});
