// suggest.mjs — precomputed enumeration/next-step suggestions.
//
// Suggestions are relative to an EXECUTION CONTEXT — the host you can currently
// run commands from ("run from"). That context determines two things:
//   1. dialect  — the OS/toolset of that box (Windows PowerShell vs Linux shell),
//   2. reach    — which targets that box can even touch (pivots open segments).
//
// Contexts:
//   • 'local'  — the attacker box carto runs on (this machine). Reaches every
//                host in the engagement (they were scanned from here). Commands
//                run in carto's console and re-feed the graph.
//   • <hostIp> — a host marked 'compromised' (a foothold). Reaches hosts in its
//                subnet / connected to it. Commands are meant to be run in YOUR
//                shell on that box (carto can't execute them for you), so they're
//                copy-to-clipboard, not run-in-console.
//
// This is the instant, offline floor; advisor.mjs is the output-aware layer.

const LOCAL_OS = process.platform === 'win32' ? 'windows' : 'linux';
const octet = (ip) => (ip || '').split('.').pop() || 'host';
// Normalize a command for "have I run this?" comparison: drop the -oX/-oN/-oG/-oA
// output-file argument (which varies) and collapse whitespace/case.
const normalizeCmd = (c) => String(c || '').replace(/\s*-o[XNGA]\s+\S+/gi, '').replace(/\s+/g, ' ').trim().toLowerCase();
const slash24 = (ip) => (ip || '').split('.').slice(0, 3).join('.');
const normOs = (os) => (/win/i.test(os || '') ? 'windows' : /lin|nix|unix|mac|darwin/i.test(os || '') ? 'linux' : 'unknown');

// ── External enumeration: from an attacker box toward a target, by box dialect ──
const EXTERNAL = [
  { test: (s, p) => p === 445 || /smb|microsoft-ds|netbios/.test(s), weight: 90,
    why: 'SMB — shares, users, OS',
    windows: (ip) => `nmap -p445 --script smb-os-discovery,smb-enum-shares,smb-enum-users ${ip} -oX smb-${octet(ip)}.xml`,
    linux: (ip) => `nxc smb ${ip} -u '' -p '' --shares` },
  { test: (s, p) => p === 3389 || /ms-wbt|rdp/.test(s), weight: 85,
    why: 'RDP — NTLM info / auth',
    windows: (ip) => `nmap -p3389 --script rdp-ntlm-info ${ip} -oX rdp-${octet(ip)}.xml`,
    linux: (ip) => `nxc rdp ${ip} -u users.txt -p passwords.txt` },
  { test: (s, p) => p === 1433 || /ms-?sql/.test(s), weight: 80,
    why: 'MSSQL — instance info',
    windows: (ip) => `nmap -p1433 --script ms-sql-info,ms-sql-ntlm-info ${ip} -oX mssql-${octet(ip)}.xml`,
    linux: (ip) => `nxc mssql ${ip} -u sa -p '' --local-auth` },
  { test: (s, p) => p === 1080 || /socks/.test(s), weight: 75,
    why: 'SOCKS proxy — test for open pivot',
    windows: (ip, p) => `nmap -p${p || 1080} --script socks-open-proxy ${ip} -oX socks-${octet(ip)}.xml`,
    linux: (ip, p) => `nmap -p${p || 1080} --script socks-open-proxy ${ip} -oX socks-${octet(ip)}.xml` },
  { test: (s, p) => p === 22 || /ssh/.test(s), weight: 70,
    why: 'SSH — algos & auth methods',
    windows: (ip, p) => `nmap -p${p || 22} --script ssh2-enum-algos,ssh-auth-methods ${ip} -oX ssh-${octet(ip)}.xml`,
    linux: (ip, p) => `nxc ssh ${ip}${p && p !== 22 ? ` --port ${p}` : ''} -u users.txt -p passwords.txt` },
  { test: (s, p) => p === 3306 || /mysql/.test(s), weight: 60,
    why: 'MySQL — server info',
    windows: (ip) => `nmap -p3306 --script mysql-info ${ip} -oX mysql-${octet(ip)}.xml`,
    linux: (ip) => `mysql -h ${ip} -u root` },
  { test: (s, p) => p === 5432 || /postgres/.test(s), weight: 60,
    why: 'Postgres — version/probe',
    windows: (ip) => `nmap -p5432 -sV ${ip} -oX pg-${octet(ip)}.xml`,
    linux: (ip) => `psql -h ${ip} -U postgres` },
  { test: (s, p) => p === 21 || /ftp/.test(s), weight: 55,
    why: 'FTP — anonymous / banner',
    windows: (ip) => `nmap -p21 --script ftp-anon,ftp-syst ${ip} -oX ftp-${octet(ip)}.xml`,
    linux: (ip) => `ftp ${ip}` },
  { test: (s, p) => p === 80 || p === 443 || p === 8080 || p === 8443 || /http/.test(s), weight: 50,
    why: 'HTTP — title, headers, content',
    windows: (ip, p) => `nmap -p${p} --script http-title,http-headers,http-enum ${ip} -oX http-${octet(ip)}-${p}.xml`,
    linux: (ip, p) => `whatweb http://${ip}:${p}` },
];

// ── On-foothold: situational awareness / privesc / cred discovery, by OS ──
const ONHOST = {
  windows: [
    { cmd: 'whoami /all', why: 'Identity, groups & token privileges', weight: 95 },
    { cmd: 'net localgroup administrators', why: 'Local administrators', weight: 80 },
    { cmd: 'systeminfo', why: 'Patch level for privesc (feed to WES-NG)', weight: 75 },
    { cmd: 'cmdkey /list', why: 'Stored / cached credentials', weight: 70 },
    { cmd: 'ipconfig /all; arp -a; route print', why: 'Network position & neighbors (pivot recon)', weight: 65 },
    { cmd: 'query user', why: 'Active sessions on this host', weight: 60 },
    { cmd: 'netstat -ano', why: 'Listening / established + owning PIDs', weight: 55 },
    { cmd: 'nltest /dclist:%USERDNSDOMAIN%', why: 'Domain controllers (if domain-joined)', weight: 50 },
  ],
  linux: [
    { cmd: 'id; sudo -l', why: 'Privileges & sudo rights', weight: 95 },
    { cmd: 'ls -la ~/.ssh 2>/dev/null; cat ~/.ssh/id_* 2>/dev/null', why: 'SSH keys for lateral movement', weight: 80 },
    { cmd: 'find / -perm -4000 -type f 2>/dev/null', why: 'SUID binaries (privesc)', weight: 78 },
    { cmd: 'ip neigh; ip route', why: 'Neighbors & routes (pivot recon)', weight: 65 },
    { cmd: 'ss -tulpn 2>/dev/null || netstat -tulpn', why: 'Listening services + PIDs', weight: 60 },
    { cmd: 'cat /etc/passwd', why: 'Local users', weight: 55 },
    { cmd: 'crontab -l 2>/dev/null; ls -la /etc/cron* 2>/dev/null', why: 'Cron jobs (privesc)', weight: 52 },
    { cmd: 'uname -a; cat /etc/os-release 2>/dev/null', why: 'Kernel / distro for privesc', weight: 45 },
  ],
  unknown: [
    { cmd: 'whoami', why: 'Confirm identity on the foothold', weight: 50 },
    { cmd: 'id 2>/dev/null || whoami', why: 'Identity (either OS)', weight: 45 },
  ],
};

// A lateral reach-check from a foothold toward a reachable target.
function lateralFor(os, target) {
  const ip = target.ip;
  const openPorts = (target.ports || []).filter((p) => p && (!p.state || p.state === 'open') && p.number != null).map((p) => p.number);
  if (os === 'windows') {
    const port = openPorts[0] || 445;
    return { cmd: `Test-NetConnection ${ip} -Port ${port}`, why: `Reach-check ${ip}:${port} from this foothold`, weight: 40, ip };
  }
  const plist = (openPorts.slice(0, 6).join(' ')) || '22 80 443 445 3389';
  return { cmd: `for p in ${plist}; do (echo >/dev/tcp/${ip}/$p) 2>/dev/null && echo ${ip}:$p open; done`, why: `TCP reach-check ${ip} from this foothold`, weight: 40, ip };
}

function externalForHost(host, dialect, ranSet = new Set()) {
  const ip = host.ip;
  // -T4 for speed, --open to cut noise, --stats-every so a long sweep streams
  // progress to the console instead of looking frozen.
  const sweepCmd = `nmap -sV -p- -T4 --open --stats-every 15s ${ip} -oX sweep-${octet(ip)}.xml`;
  const ports = (host.ports || []).filter((p) => p && (!p.state || p.state === 'open') && p.number != null);

  let out = [];
  if (!ports.length) {
    out = [{ cmd: sweepCmd, why: 'Host up but no open ports recorded — full TCP sweep', weight: 40 }];
  } else {
    const seen = new Set();
    for (const p of ports) {
      const svc = (p.service || '').toLowerCase();
      const m = EXTERNAL.find((mv) => mv.test(svc, p.number));
      if (m && !seen.has(m.why)) {
        seen.add(m.why);
        out.push({ cmd: (m[dialect] || m.windows)(ip, p.number), why: m.why, weight: m.weight, port: p.number });
      }
    }
  }
  // Drop commands already run, then advance to a full sweep if the obvious moves are done.
  out = out.filter((c) => !ranSet.has(normalizeCmd(c.cmd))).sort((a, b) => b.weight - a.weight);
  if (!out.length && !ranSet.has(normalizeCmd(sweepCmd))) {
    out = [{ cmd: sweepCmd, why: 'Known service moves done — full TCP sweep for more', weight: 35 }];
  }
  return out;
}

function diversify(all, topN) {
  const top = [];
  const usedIps = new Set();
  for (const c of all) { if (top.length >= topN) break; if (usedIps.has(c.ip)) continue; top.push(c); usedIps.add(c.ip); }
  for (const c of all) { if (top.length >= topN) break; if (!top.includes(c)) top.push(c); }
  return top.slice(0, topN);
}

function reachableFrom(foothold, hosts, edges) {
  const fip = foothold.ip;
  const connected = new Set((edges || []).filter((e) => e.source === fip).map((e) => e.target));
  return hosts.filter((h) => {
    if (h.ip === fip) return false;
    const subnetMatch = foothold.subnets && foothold.subnets.length && h.subnets && h.subnets.some((s) => foothold.subnets.includes(s));
    return subnetMatch || slash24(h.ip) === slash24(fip) || connected.has(h.ip);
  });
}

export function listContexts(hosts) {
  const ctx = [{ id: 'local', label: 'local (this PC)', os: LOCAL_OS }];
  for (const h of hosts) {
    if (h.status === 'compromised') {
      ctx.push({ id: h.ip, label: `${h.ip}${h.hostname ? ` (${h.hostname})` : ''} — foothold`, os: normOs(h.osFamily) });
    }
  }
  return ctx;
}

// Main entry. `from` is 'local' or a compromised host's IP.
export function buildSuggestions(data, from = 'local', opts = {}) {
  const hosts = (data && data.hosts) || [];
  const edges = (data && data.edges) || [];
  const topN = opts.topN || 5;
  const ranSet = new Set((opts.ran || []).map((r) => normalizeCmd(typeof r === 'string' ? r : r.cmd)));
  const contexts = listContexts(hosts);

  if (from === 'local') {
    const perHost = {};
    const all = [];
    for (const h of hosts) {
      const s = externalForHost(h, LOCAL_OS, ranSet);
      perHost[h.ip] = s;
      for (const c of s) all.push({ ...c, ip: h.ip, hostname: h.hostname || '' });
    }
    all.sort((a, b) => b.weight - a.weight);
    return { from: 'local', os: LOCAL_OS, runsInConsole: true, contexts, topCommands: diversify(all, topN), perHost };
  }

  const fh = hosts.find((h) => h.ip === from);
  if (!fh) return { from, os: 'unknown', runsInConsole: false, contexts, topCommands: [], perHost: {}, onHost: [], error: 'foothold not found' };

  const fos = normOs(fh.osFamily);
  const onHost = (ONHOST[fos] || ONHOST.unknown)
    .map((c) => ({ ...c, ip: fh.ip }))
    .filter((c) => !ranSet.has(normalizeCmd(c.cmd)))
    .sort((a, b) => b.weight - a.weight);
  const targets = reachableFrom(fh, hosts, edges);
  const perHost = {};
  const lateral = [];
  for (const t of targets) {
    const l = lateralFor(fos, t);
    if (ranSet.has(normalizeCmd(l.cmd))) continue;
    perHost[t.ip] = [l];
    lateral.push(l);
  }
  lateral.sort((a, b) => b.weight - a.weight);

  const top = onHost.slice(0, 3).concat(lateral.slice(0, 2)).slice(0, topN);
  return {
    from, os: fos, runsInConsole: false, contexts,
    footholdIp: fh.ip, footholdName: fh.hostname || '',
    topCommands: top, onHost, perHost, reachable: targets.map((t) => t.ip),
  };
}
