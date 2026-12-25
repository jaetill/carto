// mergeSave.js — keeps a save from erasing what a scan wrote meanwhile.
//
// The page loads whole files, edits its copy and saves the whole copy back,
// while scans (console, terminal, chat tools) write to the same files.
//
//   base   what the page last loaded or saved
//   mine   what it wants to save now
//   theirs what is on disk now

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isList = (v) => Array.isArray(v) && v.every((x) => isPlain(x) && x.id !== undefined);

function mergeLists(base, mine, theirs) {
  const byId = (list) => new Map(list.map((x) => [x.id, x]));
  const [was, now] = [byId(base), byId(mine)];
  const disk = byId(theirs);
  const kept = mine
    // Unchanged here and gone from disk: something else deleted it.
    .filter((x) => disk.has(x.id) || !same(x, was.get(x.id)))
    .map((x) => (disk.has(x.id) ? mergeSave(was.get(x.id), x, disk.get(x.id)) : x));
  // On disk but never seen here: a scan added it. Seen and missing: deleted here.
  return [...kept, ...theirs.filter((x) => !now.has(x.id) && !was.has(x.id))];
}

export function mergeSave(base, mine, theirs) {
  if (theirs === null || theirs === undefined || same(base, theirs)) return mine;
  if (same(base, mine)) return theirs;
  if (isList(mine) && isList(theirs)) return mergeLists(isList(base) ? base : [], mine, theirs);
  if (isPlain(mine) && isPlain(theirs)) {
    const before = isPlain(base) ? base : {};
    const out = {};
    for (const key of new Set([...Object.keys(theirs), ...Object.keys(mine)])) {
      const deletedHere = !(key in mine) && key in before;
      if (!deletedHere) {
        out[key] = key in mine ? mergeSave(before[key], mine[key], theirs[key]) : theirs[key];
      }
    }
    return out;
  }
  return mine; // both changed the same value: the person's edit wins
}
