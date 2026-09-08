// suggest.mjs — precomputed enumeration suggestions from known hosts/ports.
//
// Instant and offline (no Claude): a service→command map with value weights,
// used to produce per-host command lists and a ranked engagement-level rollup.
// This is the "what could I run right now" floor; the Claude advisor (advisor.mjs)
// is the deeper, output-aware layer that runs after a command.

const MOVES = [
  { test: (s, p) => p === 445 || /smb|microsoft-ds|netbios/.test(s), weight: 90,
    why: 'SMB — enumerate shares & users, lateral movement',
    cmd: (ip) => `nxc smb ${ip} -u '' -p '' --shares` },
  { test: (s, p) => p === 3389 || /ms-wbt|rdp/.test(s), weight: 85,
    why: 'RDP — check auth',
    cmd: (ip) => `nxc rdp ${ip} -u users.txt -p passwords.txt` },
  { test: (s, p) => p === 1433 || /ms-?sql/.test(s), weight: 80,
    why: 'MSSQL — try access',
    cmd: (ip) => `nxc mssql ${ip} -u sa -p '' --local-auth` },
  { test: (s, p) => p === 1080 || /socks/.test(s), weight: 75,
    why: 'SOCKS proxy — test for open pivot',
    cmd: (ip, p) => `nmap -p${p || 1080} --script socks-open-proxy ${ip} -oX socks-${ip.split('.').pop()}.xml` },
  { test: (s, p) => p === 22 || /ssh/.test(s), weight: 70,
    why: 'SSH — banner + weak creds',
    cmd: (ip, p) => `nxc ssh ${ip}${p && p !== 22 ? ` --port ${p}` : ''} -u users.txt -p passwords.txt` },
  { test: (s, p) => p === 3306 || /mysql/.test(s), weight: 60,
    why: 'MySQL — probe',
    cmd: (ip) => `mysql -h ${ip} -u root` },
  { test: (s, p) => p === 5432 || /postgres/.test(s), weight: 60,
    why: 'Postgres — probe',
    cmd: (ip) => `psql -h ${ip} -U postgres` },
  { test: (s, p) => p === 21 || /ftp/.test(s), weight: 55,
    why: 'FTP — check anonymous',
    cmd: (ip) => `ftp ${ip}` },
  { test: (s, p) => p === 80 || p === 443 || p === 8080 || p === 8443 || /http/.test(s), weight: 50,
    why: 'HTTP — fingerprint & content',
    cmd: (ip, p) => `whatweb http://${ip}:${p}` },
];

const octet = (ip) => (ip || '').split('.').pop() || 'host';

// Suggestions for a single host: [{ cmd, why, weight, port }], strongest first.
export function suggestForHost(host) {
  const ip = host.ip;
  const ports = (host.ports || []).filter((p) => p && (!p.state || p.state === 'open') && p.number != null);

  if (!ports.length) {
    return [{ cmd: `nmap -p- -sV ${ip} -oX sweep-${octet(ip)}.xml`, why: 'Host up but no open ports recorded — full TCP sweep', weight: 40 }];
  }

  const out = [];
  const seen = new Set();
  for (const p of ports) {
    const svc = (p.service || '').toLowerCase();
    const m = MOVES.find((mv) => mv.test(svc, p.number));
    if (m && !seen.has(m.why)) {
      seen.add(m.why);
      out.push({ cmd: m.cmd(ip, p.number), why: m.why, weight: m.weight, port: p.number });
    }
  }
  if (!out.length) {
    out.push({ cmd: `nmap -sV -p- ${ip} -oX sweep-${octet(ip)}.xml`, why: 'Open ports, no known service move — deepen the scan', weight: 35 });
  }
  return out.sort((a, b) => b.weight - a.weight);
}

// Engagement rollup: per-host lists plus the top-N most valuable commands across
// the whole engagement (diversified so it isn't five moves against one host).
export function buildSuggestions(hosts, topN = 5) {
  const perHost = {};
  const all = [];
  for (const h of hosts) {
    const s = suggestForHost(h);
    perHost[h.ip] = s;
    for (const c of s) all.push({ ...c, ip: h.ip, hostname: h.hostname || '' });
  }
  all.sort((a, b) => b.weight - a.weight);

  const top = [];
  const usedIps = new Set();
  for (const c of all) { // one best move per host first (diversity)
    if (top.length >= topN) break;
    if (usedIps.has(c.ip)) continue;
    top.push(c); usedIps.add(c.ip);
  }
  for (const c of all) { // then fill remaining slots with next-highest
    if (top.length >= topN) break;
    if (!top.includes(c)) top.push(c);
  }
  return { topCommands: top.slice(0, topN), perHost };
}
