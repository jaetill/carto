// scan-file.mjs — reads the file a scan just wrote (nmap -oX <file>).

import { readFile, stat } from 'node:fs/promises';

// Some file systems store times in steps of up to 2 seconds.
const CLOCK_SLACK_MS = 2000;

/** The file's text, or null if it is missing or older than the scan. */
export async function readFreshFile(path, startedAt) {
  try {
    const { mtimeMs } = await stat(path);
    if (mtimeMs < startedAt - CLOCK_SLACK_MS) return null;
    return await readFile(path, 'utf8');
  } catch {
    return null;
  }
}
