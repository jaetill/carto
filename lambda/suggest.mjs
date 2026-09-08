// suggest.mjs — precomputed enumeration suggestions from known hosts/ports.
//
// Instant and offline (no Claude): a service→command map with value weights,
// used to produce per-host command lists and a ranked engagement-level rollup.
// This is the "what could I run right now" floor; the Claude advisor (advisor.mjs)
// is the deeper, output-aware layer that runs after a command.
//
// Platform-aware: commands run in carto's console on THIS host, so we emit
// commands that actually run here. On Windows we use nmap NSE scripts (nmap is
// the portable common denominator); on a Linux pentest box we prefer the
// sharper tools (netexec/whatweb). Selected via process.platform.

const WIN = process.platform === 'win32';
const octet = (ip) => (ip || '').split('.').pop() || 'host';

// Each move: a matcher, a value weight, a rationale, and a command per platform.
const MOVES = [
  { test: (s, p) => p === 445 || /smb|microsoft-ds|netbios/.test(s), weight: 90,
    why: 'SMB — enumerate shares, users, OS',
    win: (ip) => `nmap -p445 --script smb-os-discovery,smb-enum-shares,smb-enum-users ${ip} -oX smb-${octet(ip)}.xml`,
    nix: (ip) => `nxc smb ${ip} -u '' -p '' --shares` },

  { test: (s, p) => p === 3389 || /ms-wbt|rdp/.test(s), weight: 85,
    why: 'RDP — NTLM info / auth',
    win: (ip) => `nmap -p3389 --script rdp-ntlm-info ${ip} -oX rdp-${octet(ip)}.xml`,
    nix: (ip) => `nxc rdp ${ip} -u users.txt -p passwords.txt` },

  { test: (s, p) => p === 1433 || /ms-?sql/.test(s), weight: 80,
    why: 'MSSQL — instance info',
    win: (ip) => `nmap -p1433 --script ms-sql-info,ms-sql-ntlm-info ${ip} -oX mssql-${octet(ip)}.xml`,
    nix: (ip) => `nxc mssql ${ip} -u sa -p '' --local-auth` },

  { test: (s, p) => p === 1080 || /socks/.test(s), weight: 75,
    why: 'SOCKS proxy — test for open pivot',
    win: (ip, p) => `nmap -p${p || 1080} --script socks-open-proxy ${ip} -oX socks-${octet(ip)}.xml`,
    nix: (ip, p) => `nmap -p${p || 1080} --script socks-open-proxy ${ip} -oX socks-${octet(ip)}.xml` },

  { test: (s, p) => p === 22 || /ssh/.test(s), weight: 70,
    why: 'SSH — algos & auth methods',
    win: (ip, p) => `nmap -p${p || 22} --script ssh2-enum-algos,ssh-auth-methods ${ip} -oX ssh-${octet(ip)}.xml`,
    nix: (ip, p) => `nxc ssh ${ip}${p && p !== 22 ? ` --port ${p}` : ''} -u users.txt -p passwords.txt` },

  { test: (s, p) => p === 3306 || /mysql/.test(s), weight: 60,
    why: 'MySQL — server info',
    win: (ip) => `nmap -p3306 --script mysql-info ${ip} -oX mysql-${octet(ip)}.xml`,
    nix: (ip) => `mysql -h ${ip} -u root` },

  { test: (s, p) => p === 5432 || /postgres/.test(s), weight: 60,
    why: 'Postgres — version/probe',
    win: (ip) => `nmap -p5432 -sV ${ip} -oX pg-${octet(ip)}.xml`,
    nix: (ip) => `psql -h ${ip} -U postgres` },

  { test: (s, p) => p === 21 || /ftp/.test(s), weight: 55,
    why: 'FTP — anonymous / banner',
    win: (ip) => `nmap -p21 --script ftp-anon,ftp-syst ${ip} -oX ftp-${octet(ip)}.xml`,
    nix: (ip) => `ftp ${ip}` },

  { test: (s, p) => p === 80 || p === 443 || p === 8080 || p === 8443 || /http/.test(s), weight: 50,
    why: 'HTTP — title, headers, content',
    win: (ip, p) => `nmap -p${p} --script http-title,http-headers,http-enum ${ip} -oX http-${octet(ip)}-${p}.xml`,
    nix: (ip, p) => `whatweb http://${ip}:${p}` },
];

const runCmd = (m, ip, p) => (WIN ? m.win : m.nix)(ip, p);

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
      out.push({ cmd: runCmd(m, ip, p.number), why: m.why, weight: m.weight, port: p.number });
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
  return { topCommands: top.slice(0, topN), perHost, platform: WIN ? 'windows' : 'nix' };
}
