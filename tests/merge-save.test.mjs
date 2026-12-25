import { describe, it, expect } from 'vitest';
import { mergeSave } from '../src/js/data/mergeSave.js';

const h = (id, extra = {}) => ({ id, ip: id, status: 'observed', ...extra });

describe('mergeSave', () => {
  const base = { hosts: [h('a'), h('b')], notes: [{ id: 'n1', text: 'x' }], credentials: [] };

  it('keeps hosts a scan added while the page edited something else', () => {
    const mine = { ...base, notes: [] };
    const theirs = { ...base, hosts: [...base.hosts, h('c')] };
    expect(mergeSave(base, mine, theirs)).toEqual({ ...theirs, notes: [] });
  });

  it('combines a scan result and a status change on the same host', () => {
    const mine = { ...base, hosts: [h('a', { status: 'compromised' }), h('b')] };
    const theirs = { ...base, hosts: [h('a', { os: 'Linux' }), h('b')] };
    expect(mergeSave(base, mine, theirs).hosts[0]).toEqual(
      h('a', { status: 'compromised', os: 'Linux' }),
    );
  });

  it('deletes what the page deleted, and does not bring back what others deleted', () => {
    const mine = { ...base, hosts: [h('b')], notes: [] };
    expect(mergeSave(base, mine, base).hosts).toEqual([h('b')]);
    const theirs = { ...base, hosts: [h('a')] };
    expect(mergeSave(base, { ...base, notes: [] }, theirs).hosts).toEqual([h('a')]);
  });

  it('keeps an engagement created from a terminal', () => {
    const theirs = [h('e1'), h('acme')];
    expect(mergeSave([h('e1')], [h('e1'), h('new')], theirs).map((e) => e.id)).toEqual([
      'e1',
      'new',
      'acme',
    ]);
  });

  it('saves as is when nothing is on disk yet, and lets the person win a clash', () => {
    expect(mergeSave(null, base, null)).toEqual(base);
    expect(mergeSave({ a: 1 }, { a: 2 }, { a: 3 })).toEqual({ a: 2 });
  });
});
