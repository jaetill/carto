// s3.mjs — storage helpers for carto engagement data.
// Exports: s3Get(key), s3Put(key, data)
//
// Two backends, selected at runtime:
//   • Cloud  (default)         — S3 bucket jaetill-carto.
//   • Local  (CARTO_DATA_DIR)  — JSON files under that directory. The S3 "key"
//     (e.g. "engagements/abc/data.json") becomes a relative file path. Set by
//     the local dev server; when unset the cloud path is byte-for-byte unchanged.

const DATA_DIR = process.env.CARTO_DATA_DIR;

// ── Local filesystem backend ──────────────────────────────

async function fsGet(key) {
  const { readFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  try {
    const body = await readFile(join(DATA_DIR, key), 'utf8');
    return JSON.parse(body);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

async function fsPut(key, data) {
  const { writeFile, mkdir } = await import('node:fs/promises');
  const { join, dirname } = await import('node:path');
  const file = join(DATA_DIR, key);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(data), 'utf8');
}

// ── S3 backend (lazy — SDK only loaded/instantiated in cloud mode) ─────────

let _s3;
const BUCKET = 'jaetill-carto';

async function s3Client() {
  if (!_s3) {
    const { S3Client } = await import('@aws-sdk/client-s3');
    _s3 = new S3Client({ region: 'us-east-2' });
  }
  return _s3;
}

async function s3GetImpl(key) {
  const { GetObjectCommand } = await import('@aws-sdk/client-s3');
  const s3 = await s3Client();
  try {
    const res  = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    const body = await res.Body.transformToString();
    return JSON.parse(body);
  } catch (e) {
    if (e.name === 'NoSuchKey') return null;
    throw e;
  }
}

async function s3PutImpl(key, data) {
  const { PutObjectCommand } = await import('@aws-sdk/client-s3');
  const s3 = await s3Client();
  await s3.send(new PutObjectCommand({
    Bucket:      BUCKET,
    Key:         key,
    Body:        JSON.stringify(data),
    ContentType: 'application/json',
  }));
}

// ── Public API ────────────────────────────────────────────

export async function s3Get(key) {
  return DATA_DIR ? fsGet(key) : s3GetImpl(key);
}

export async function s3Put(key, data) {
  return DATA_DIR ? fsPut(key, data) : s3PutImpl(key, data);
}
