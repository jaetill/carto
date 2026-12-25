#!/usr/bin/env node
// run.mjs — capture front-end #1: the command wrapper.
//
//   node lambda/local/run.mjs -e home -- nmap -oX - 192.168.1.0/24
//   node lambda/local/run.mjs -e home -- nmap -oX scan.xml -sV 192.168.1.0/24
//
// Runs your command normally (output streams live to your terminal), captures
// it, hands it to the ingest core, and prints the advisor's next step. This is
// ONE interchangeable front-end — it only builds an event and calls ingest();
// a transcript tailer, watch folder, or PTY wrapper could replace it wholesale
// without touching lib/. That's the point: pentesters keep their own terminal,
// and we swap how capture happens, not what happens after.

import { spawn } from 'node:child_process';
import { ingest } from './lib/ingest.mjs';
import { advise } from './lib/advisor.mjs';
import { readFreshFile } from './lib/scan-file.mjs';

// ── args ──────────────────────────────────────────────────

function parseArgs(argv) {
  const a = { engagement: 'home', name: null, cmd: [] };
  let i = 2;
  for (; i < argv.length; i++) {
    const v = argv[i];
    if (v === '--') {
      i++;
      break;
    } else if (v === '-e' || v === '--engagement') a.engagement = argv[++i];
    else if (v === '-n' || v === '--name') a.name = argv[++i];
    else if (v === '-h' || v === '--help') {
      a.help = true;
      return a;
    } else break; // first non-flag → start of the command
  }
  a.cmd = argv.slice(i);
  return a;
}

const HELP = `carto run — run a scan, capture it, get the next step

Usage:
  node lambda/local/run.mjs -e <id> -- <command…>

Examples:
  node lambda/local/run.mjs -e home -- nmap -oX - 192.168.1.0/24
  node lambda/local/run.mjs -e home -- nmap -oX scan.xml -sV 10.0.0.0/24

Options:
  -e, --engagement <id>   Engagement id (default: home)
  -n, --name <name>       Create the engagement with this name if missing
  -h, --help

The command must be a program (nmap, nxc, …), not a shell built-in or pipeline.
It runs normally (live output). On exit, carto ingests what it can and
prints a next step. Set ANTHROPIC_API_KEY for Claude-powered advice; otherwise a
rule-based next step is shown.`;

// Pull an -oX <file> target (not '-') out of the command, if present.
function outputXmlFile(cmd) {
  const i = cmd.indexOf('-oX');
  if (i >= 0 && cmd[i + 1] && cmd[i + 1] !== '-') return cmd[i + 1];
  return null;
}

// ── pretty output ─────────────────────────────────────────

const DIM = '\x1b[2m',
  BOLD = '\x1b[1m',
  CYAN = '\x1b[36m',
  RESET = '\x1b[0m';

function banner(result, advice) {
  const s = result.summary || {};
  const head = result.ingested
    ? `${result.tool}: ${result.added} new, ${result.updated} updated` +
      (s.totalPorts != null ? `, ${s.totalPorts} ports` : '') +
      ` → engagement "${result.engagement}"`
    : `not ingested — ${result.reason}`;

  let out = `\n${CYAN}${BOLD}── carto ▸ ${head}${RESET}\n`;
  if (result.graphWarning) out += `${DIM}   ! ${result.graphWarning}${RESET}\n`;
  if (advice?.text) {
    out += `${CYAN}${BOLD}   next step${RESET} ${DIM}(${advice.source})${RESET}\n`;
    for (const line of advice.text.split('\n')) out += `   ${line}\n`;
  }
  return out;
}

// ── main ──────────────────────────────────────────────────

async function main() {
  const args = parseArgs(process.argv);
  if (args.help || !args.cmd.length) {
    console.log(HELP);
    process.exit(args.help ? 0 : 1);
  }

  // Only for recognizing the tool and for display; it is never run.
  const commandLine = args.cmd.map((a) => (/[\s"]|^$/.test(a) ? JSON.stringify(a) : a)).join(' ');
  const startedAt = Date.now();
  // No shell: it would split quoted arguments again and act on any & or ; in them.
  const [program, ...rest] = args.cmd;
  const child = spawn(program, rest, { stdio: ['inherit', 'pipe', 'pipe'] });

  let stdout = '';
  child.stdout.on('data', (c) => {
    stdout += c;
    process.stdout.write(c);
  }); // tee
  child.stderr.on('data', (c) => process.stderr.write(c));

  const exitCode = await new Promise((resolve) => {
    child.on('close', resolve);
    child.on('error', (e) => {
      process.stderr.write(`\n[carto run] failed to start: ${e.message}\n`);
      resolve(-1);
    });
  });

  // Resolve the parseable text: an -oX file if one was written, else stdout.
  const xmlFile = outputXmlFile(args.cmd);
  let text = stdout;
  let sourceFile;
  if (xmlFile) {
    const xml = await readFreshFile(xmlFile, startedAt);
    if (xml !== null) {
      text = xml;
      sourceFile = xmlFile;
    }
  }

  let result;
  try {
    result = await ingest({
      command: commandLine,
      text,
      sourceFile,
      exitCode,
      engagement: args.engagement,
      engagementName: args.name,
    });
  } catch (e) {
    process.stderr.write(`\n[carto run] ingest error: ${e.message}\n`);
    process.exit(exitCode || 0);
  }

  // Stay quiet when nothing matched (e.g. you ran `ls`) — only speak up on a hit.
  if (result.ingested) {
    const advice = await advise({ result, event: { command: commandLine } });
    process.stdout.write(banner(result, advice));
  } else if (result.reason && !/no matching tool/.test(result.reason)) {
    process.stdout.write(`\n${DIM}[carto] ${result.reason}${RESET}\n`);
  }

  process.exit(exitCode === -1 ? 1 : exitCode || 0);
}

main();
