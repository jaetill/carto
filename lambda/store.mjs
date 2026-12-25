// store.mjs — local JSON storage for carto engagement data.
// Exports: storeGet(key), storePut(key, data)
//
// Data lives as JSON files under CARTO_DATA_DIR. The "key"
// (e.g. "engagements/abc/data.json") is a path relative to that directory.
// Single-user local tool (see ADR-0002) — no cloud storage backend.

const DATA_DIR = process.env.CARTO_DATA_DIR;

function requireDataDir() {
  if (!DATA_DIR) {
    throw new Error('CARTO_DATA_DIR is not set — the local store has nowhere to read/write.');
  }
  return DATA_DIR;
}

export async function storeGet(key) {
  const dir = requireDataDir();
  const { readFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  try {
    const body = await readFile(join(dir, key), 'utf8');
    return JSON.parse(body);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

export async function storePut(key, data) {
  const dir = requireDataDir();
  const { writeFile, mkdir } = await import('node:fs/promises');
  const { join, dirname } = await import('node:path');
  const file = join(dir, key);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(data), 'utf8');
}
