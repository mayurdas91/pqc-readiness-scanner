// Quantum-Safe Check: on-site checker (Cloudflare Worker, free plan).
//
// POST /api/check  {"business": "...", "website": "...", "portal": "..."}
// -> also "report": the full security report (src/report.js), shown on the page.
// -> {"grade", "headline", "explainer", "results": [...], "fixNote"}
//
// How it works: opens a plain TCP connection to the site's port 443 with
// Cloudflare's connect() API, sends a hand-built TLS 1.3 ClientHello that
// offers the hybrid post-quantum group X25519MLKEM768 plus classic X25519
// (what current browsers send), and reads which group and TLS version the
// server picks. Nothing else is exchanged. Same logic as quantumcheck.py.
//
// Workers can't open TCP connections to Cloudflare's own addresses, so sites
// served through Cloudflare are recognised from DNS instead; Cloudflare
// offers X25519MLKEM768 to visitors by default. Outgoing port 25 is blocked
// on Workers, so mail servers are identified (via MX records) but not probed.

import { connect } from "cloudflare:sockets";
import { fullReport } from "./report.js";

const MLKEM = 0x11ec, X25519 = 0x001d, P256 = 0x0017, P384 = 0x0018;
const PQ_GROUPS = new Set([0x11ec, 0x11eb, 0x11ed]);
const GROUP_NAMES = {
  [MLKEM]: "X25519MLKEM768 (hybrid post-quantum)", 0x6399: "X25519Kyber768Draft00 (old draft post-quantum)",
  [X25519]: "X25519 (classic)", [P256]: "P-256 (classic)", [P384]: "P-384 (classic)",
  0x001e: "X448 (classic)", 0x0019: "P-521 (classic)",
};
const VERSION_NAMES = { 0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0" };
const HRR = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
const ALERTS = { 40: "handshake_failure", 70: "protocol_version", 71: "insufficient_security", 47: "illegal_parameter",
  50: "decode_error", 80: "internal_error", 112: "unrecognized_name", 109: "missing_extension" };

const CF_V4 = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
  "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
  "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"];

// ---------- ClientHello ----------

const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const vec8 = (b) => [b.length, ...b];
const vec16 = (b) => [...u16(b.length), ...b];
const ext = (t, body) => [...u16(t), ...vec16(body)];

export function mlkemPublicKey() {
  // 768 coefficients < q=3329, packed 12 bits each (1152 bytes), then a 32-byte seed.
  const out = new Uint8Array(1184);
  const r = new Uint16Array(768);
  crypto.getRandomValues(r);
  for (let i = 0, o = 0; i < 768; i += 2, o += 3) {
    const a = r[i] % 3329, b = r[i + 1] % 3329;
    out[o] = a & 0xff; out[o + 1] = (a >> 8) | ((b & 0x0f) << 4); out[o + 2] = b >> 4;
  }
  out.set(rand(32), 1152);
  return out;
}

function keyShare(group) {
  const data = group === MLKEM ? [...mlkemPublicKey(), ...rand(32)] : [...rand(32)];
  return [...u16(group), ...vec16(data)];
}

export function clientHello(host, groups, shareGroups) {
  const suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d, 0x002f, 0x0035];
  const name = [...new TextEncoder().encode(host)];
  let e = [];
  if (!/^[\d.]+$/.test(host)) e.push(...ext(0x0000, vec16([0, ...vec16(name)])));
  e.push(...ext(0x000a, vec16(groups.flatMap(u16))));
  e.push(...ext(0x000b, vec8([0])));
  e.push(...ext(0x000d, vec16([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201].flatMap(u16))));
  e.push(...ext(0x0010, vec16(vec8([...new TextEncoder().encode("http/1.1")]))));
  e.push(...ext(0x0017, []));
  e.push(...ext(0xff01, [0]));
  e.push(...ext(0x002b, vec8([0x03, 0x04, 0x03, 0x03])));
  e.push(...ext(0x002d, vec8([1])));
  e.push(...ext(0x0033, vec16(shareGroups.flatMap(keyShare))));
  const body = [0x03, 0x03, ...rand(32), ...vec8([...rand(32)]), ...vec16(suites.flatMap(u16)), 1, 0, ...vec16(e)];
  const hs = [1, (body.length >> 16) & 0xff, ...u16(body.length & 0xffff), ...body];
  return new Uint8Array([0x16, 0x03, 0x01, ...vec16(hs)]);
}

// ---------- ServerHello ----------

class Reader {
  constructor(readable) { this.r = readable.getReader(); this.buf = new Uint8Array(0); }
  async need(n) {
    while (this.buf.length < n) {
      const { value, done } = await this.r.read();
      if (done) throw new Error("connection closed by server");
      const nb = new Uint8Array(this.buf.length + value.length);
      nb.set(this.buf); nb.set(value, this.buf.length); this.buf = nb;
    }
    const out = this.buf.slice(0, n); this.buf = this.buf.slice(n); return out;
  }
}

export function parseServerHello(b) {
  let p = 0;
  const rd16 = () => { const v = (b[p] << 8) | b[p + 1]; p += 2; return v; };
  let version = rd16();
  const random = [...b.slice(p, p + 32)].map((x) => x.toString(16).padStart(2, "0")).join(""); p += 32;
  p += 1 + b[p];
  const cipher = rd16(); p += 1;
  let group = null;
  if (p + 2 <= b.length) {
    const end = p + 2 + rd16();
    while (p + 4 <= end) {
      const t = rd16(), len = rd16(), start = p;
      if (t === 0x002b && len >= 2) version = (b[start] << 8) | b[start + 1];
      if (t === 0x0033 && len >= 2) group = (b[start] << 8) | b[start + 1];
      p = start + len;
    }
  }
  return { version, cipher, group, hrr: random === HRR };
}

async function readServerHello(reader) {
  let hs = new Uint8Array(0);
  for (;;) {
    const hdr = await reader.need(5);
    const len = (hdr[3] << 8) | hdr[4];
    const payload = await reader.need(len);
    if (hdr[0] === 21) throw new Error("server refused: " + (ALERTS[payload[1]] || "alert " + payload[1]));
    if (hdr[0] !== 22) throw new Error("unexpected reply");
    const nb = new Uint8Array(hs.length + payload.length); nb.set(hs); nb.set(payload, hs.length); hs = nb;
    if (hs.length >= 4) {
      if (hs[0] !== 2) throw new Error("unexpected reply");
      const mlen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
      if (hs.length >= 4 + mlen) return parseServerHello(hs.slice(4, 4 + mlen));
    }
  }
}

const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), ms))]);

async function probe(host, port, groups, shares, timeoutMs = 6000) {
  const sock = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
  try {
    return await withTimeout((async () => {
      await sock.opened;
      const w = sock.writable.getWriter();
      await w.write(clientHello(host, groups, shares));
      w.releaseLock();
      return await readServerHello(new Reader(sock.readable));
    })(), timeoutMs);
  } finally {
    try { sock.close(); } catch (_) { /* ignore */ }
  }
}

// ---------- DNS and server software ----------

async function doh(name, type) {
  try {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { accept: "application/dns-json" } });
    const j = await r.json();
    return { status: j.Status, answers: j.Answer || [] };
  } catch (_) { return { status: -1, answers: [] }; }
}

function ip4ToInt(ip) { return ip.split(".").reduce((a, o) => (a << 8) + (+o), 0) >>> 0; }
export function isCloudflareIp(ip) {
  if (ip.includes(":")) return /^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2a06:98c0|2a06:98c1|2c0f:f248):/i.test(ip);
  const n = ip4ToInt(ip);
  return CF_V4.some((c) => { const [base, bits] = c.split("/"); const m = bits === "0" ? 0 : (~0 << (32 - +bits)) >>> 0; return (n & m) === (ip4ToInt(base) & m); });
}

async function serverSoftware(host) {
  try {
    const r = await withTimeout(fetch(`https://${host}/`, { method: "HEAD", redirect: "manual",
      headers: { "user-agent": "QuantumSafeCheck/2.0" } }), 6000);
    const h = r.headers;
    // cf-ray is left out: Cloudflare adds it to every response a Worker fetches, so it says nothing
    // about the site (Cloudflare-hosted sites are already recognised from their address).
    return [h.get("server") || "", h.get("x-amz-cf-id") ? "x-amz-cf" : "",
      h.get("x-powered-by") || ""].filter(Boolean).join(" ");
  } catch (_) { return ""; }
}

// ---------- Grading and words ----------

const GREEN = "GREEN", AMBER = "AMBER", RED = "RED", GREY = "UNKNOWN";
const RANK = { GREEN: 0, UNKNOWN: 1, AMBER: 2, RED: 3 };

async function checkHost(host, role, env) {
  const res = { host, role, grade: GREY, pqDefault: false, pqSupported: false, tlsVersion: null, group: null,
    software: "", viaCloudflare: false, error: null };
  const local = env && env.ALLOW_LOCAL === "1" && /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  let hostname = host, port = 443;
  if (local) { [hostname, port] = host.split(":"); port = +(port || 443); }

  if (!local) {
    const a = await doh(hostname, "A");
    if (a.status === 3) { res.error = "name not found (check the spelling)"; return res; }
    const ips = a.answers.filter((x) => x.type === 1).map((x) => x.data);
    if (ips.length === 0) {
      const aaaa = await doh(hostname, "AAAA");
      ips.push(...aaaa.answers.filter((x) => x.type === 28).map((x) => x.data));
    }
    if (ips.length === 0 && a.status === 0) { res.error = "no web server found at this address"; return res; }
    if (ips.some(isCloudflareIp)) {
      // Cloudflare's edge offers X25519MLKEM768 to every visitor by default.
      Object.assign(res, { grade: GREEN, pqDefault: true, pqSupported: true, tlsVersion: "TLS 1.3",
        group: GROUP_NAMES[MLKEM], software: "cloudflare", viaCloudflare: true });
      return res;
    }
  }

  let first;
  try {
    first = await probe(hostname, port, [MLKEM, X25519, P256, P384], [MLKEM, X25519]);
  } catch (e) { res.error = friendly(String(e && e.message || e)); return res; }
  res.tlsVersion = VERSION_NAMES[first.version] || "unknown";
  res.group = first.group ? (GROUP_NAMES[first.group] || "0x" + first.group.toString(16)) : null;
  if (first.version === 0x0304 && PQ_GROUPS.has(first.group)) res.pqDefault = res.pqSupported = true;
  else if (first.version === 0x0304) {
    try {
      const only = await probe(hostname, port, [MLKEM], [MLKEM]);
      res.pqSupported = only.version === 0x0304 && PQ_GROUPS.has(only.group);
    } catch (_) { /* not supported */ }
  }
  res.grade = res.pqDefault ? GREEN : first.version === 0x0304 ? AMBER : RED;
  if (!local) res.software = await serverSoftware(hostname);
  return res;
}

function friendly(s) {
  if (/timed out/i.test(s)) return "no answer (the server is down or not accepting secure connections)";
  if (/refused|connect/i.test(s)) return "couldn't connect to the secure web port";
  if (/protocol_version|handshake_failure|insufficient_security/.test(s)) return "the server only speaks old encryption versions";
  return "the server gave an unexpected reply";
}

async function mailInfo(domain) {
  const mx = await doh(domain, "MX");
  const hosts = mx.answers.filter((x) => x.type === 15).map((x) => x.data.split(" ").pop().replace(/\.$/, "").toLowerCase());
  if (!hosts.length) return null;
  const h = hosts.join(" ");
  const provider = /google\.com|googlemail\.com/.test(h) ? "Google Workspace"
    : /outlook\.com|protection\.outlook/.test(h) ? "Microsoft 365"
    : /zoho\./.test(h) ? "Zoho Mail" : /secureserver\.net/.test(h) ? "GoDaddy"
    : /hostinger/.test(h) ? "Hostinger" : /titan\.email/.test(h) ? "Titan Mail" : "";
  return { host: hosts[0], role: "mail", grade: GREY, provider,
    error: "mail servers can't be tested from a website" };
}

const EXPLAINER = "Criminals and spy agencies can record your encrypted internet traffic today and keep it until " +
  "quantum computers are strong enough to unlock it, perhaps within the next decade. This is called \"harvest now, " +
  "decrypt later\". Anything that still matters in a few years, like patient records, legal files, contracts, ID " +
  "documents or passwords, is at risk even though nobody can read it today. The fix is a newer kind of encryption " +
  "that quantum computers cannot break. All major browsers already use it, so it only needs to be switched on at " +
  "your end, usually as a one-off settings or software update by your web host or IT person.";

const HEADLINES = {
  GREEN: "You're quantum-safe. Your connections already use the new quantum-resistant encryption.",
  AMBER: "Not yet quantum-safe, but you're close. Your encryption is modern, and turning on the quantum-safe option is usually a small update.",
  RED: "Not quantum-safe, and your encryption is out of date. This needs attention now, regardless of quantum computers.",
  UNKNOWN: "We couldn't check your sites. See the details below.",
};

const FIX = {
  nginx: ["Upgrade the server's OpenSSL to version 3.5 or newer (for example Ubuntu 26.04 LTS, Debian 13, RHEL 10, or a current nginx package built against OpenSSL 3.5).",
    "In the nginx config, make sure TLS 1.3 is on and the hybrid group is offered first:\n      ssl_protocols TLSv1.2 TLSv1.3;\n      ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
    "Reload nginx (nginx -t && systemctl reload nginx)."],
  apache: ["Upgrade the server's OpenSSL to version 3.5 or newer (for example Ubuntu 26.04 LTS, Debian 13 or RHEL 10) and use a current Apache 2.4 build linked against it.",
    "In the SSL config, enable TLS 1.3 and offer the hybrid group first:\n      SSLProtocol -all +TLSv1.2 +TLSv1.3\n      SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1",
    "Restart Apache (apachectl configtest && systemctl restart apache2)."],
  caddy: ["Update Caddy to version 2.10 or newer. Quantum-safe key exchange is on by default there, so no config change should be needed."],
  litespeed: ["Ask your hosting provider whether their LiteSpeed servers support the X25519MLKEM768 hybrid key exchange, and to enable it for this site.",
    "If they can't yet, put the site behind a CDN that already provides it (Cloudflare's free plan does)."],
  iis: ["Windows is adding quantum-safe TLS (ML-KEM) through system updates. Apply the latest Windows Server updates and check Microsoft's current guidance for enabling ML-KEM key exchange in TLS.",
    "Until it is available on your server, put the site behind a CDN or reverse proxy that already provides it (Cloudflare's free plan does, as does nginx with OpenSSL 3.5+)."],
  cloudfront: ["In the CloudFront distribution, choose the newest security policy that includes post-quantum (ML-KEM) key exchange."],
  generic: ["Find out what is serving the site (web host, control panel such as cPanel/Plesk, or your own server).",
    "Ask for TLS 1.3 with the hybrid post-quantum key exchange X25519MLKEM768 to be turned on. On Linux this needs OpenSSL 3.5 or newer (or a recent Caddy, or a CDN that supports it).",
    "If your host can't do this, the quickest route is to put the site behind a CDN that already provides it. Cloudflare's free plan does this automatically."],
  old: ["Turn on TLS 1.3. The server currently only speaks TLS 1.2 or older, which is behind today's standard even without quantum computers."],
};

function platform(sw) {
  const s = (sw || "").toLowerCase();
  for (const [k, v] of [["caddy", "caddy"], ["nginx", "nginx"], ["openresty", "nginx"], ["apache", "apache"],
    ["litespeed", "litespeed"], ["microsoft-iis", "iis"], ["x-amz-cf", "cloudfront"], ["cloudfront", "cloudfront"]]) {
    if (s.includes(k)) return v;
  }
  return "generic";
}

const ROLE = { website: "Website", portal: "Login page", mail: "Mail server" };

function fixNote(business, results) {
  const todo = results.filter((r) => r.grade === AMBER || r.grade === RED);
  if (!todo.length) return "";
  const L = [`Subject: Please turn on quantum-safe encryption for ${business || "our sites"}`, "", "Hi,", "",
    "We ran a security check on our online services. The ones below are not yet using quantum-safe encryption " +
    "(the hybrid post-quantum key exchange X25519MLKEM768 in TLS 1.3, which Chrome, Edge, Firefox and Safari " +
    "already use). Could you please turn it on? Here is what's needed for each:", ""];
  for (const r of todo) {
    L.push(`* ${r.host} (${ROLE[r.role]})`);
    L.push(`  Found: ${r.tlsVersion || "unknown"}, key exchange ${r.group || "classic"}${r.software ? ", server: " + r.software : ""}.`);
    if (r.pqSupported && !r.pqDefault) L.push("  Note: the server can do it, but prefers the classic option. Put X25519MLKEM768 first in its list of key-exchange groups.");
    const steps = [...(r.tlsVersion !== "TLS 1.3" ? FIX.old : []), ...FIX[platform(r.software)]];
    steps.forEach((s, i) => L.push(`  ${i + 1}. ${s}`));
    L.push("");
  }
  L.push("This doesn't change our certificates and visitors won't notice anything; older browsers simply keep using today's encryption.", "", "Thanks!");
  return L.join("\n");
}

// ---------- Input and HTTP ----------

const DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
export function cleanHost(v, env) {
  let t = String(v || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0].replace(/\.$/, "");
  if (env && env.ALLOW_LOCAL === "1" && /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(t)) return t;
  t = t.split(":")[0];
  if (!DOMAIN_RE.test(t) || /^[\d.]+$/.test(t)) return null;
  return t;
}

const json = (o, status = 200) => new Response(JSON.stringify(o), { status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

async function handleCheck(request, env, ctx) {
  let body;
  try { body = await request.json(); } catch (_) { return json({ error: "Bad request" }, 400); }
  const business = String(body.business || "").replace(/[^\p{L}\p{N} .,&'()-]/gu, "").slice(0, 80).trim();
  const website = cleanHost(body.website, env);
  if (!website) return json({ error: "Please enter a web address like yourbusiness.com" }, 400);
  const portal = body.portal ? cleanHost(body.portal, env) : null;
  if (body.portal && !portal) return json({ error: "The login page address doesn't look right. Try something like login.example.com" }, 400);

  const site = checkHost(website, "website", env);
  const jobs = [site];
  if (portal && portal !== website) jobs.push(checkHost(portal, "portal", env));
  const local = website.includes(":");
  const reportJob = local ? Promise.resolve(null)
    : fullReport(website.replace(/^www\./, ""), site).catch(() => null);
  const results = (await Promise.all(jobs)).filter(Boolean);
  const report = await reportJob;
  const graded = results.filter((r) => r.grade !== GREY).map((r) => r.grade);
  const grade = graded.length ? graded.sort((a, b) => RANK[b] - RANK[a])[0] : GREY;
  if (env.LEADS && ctx && !local) ctx.waitUntil(saveLead(env.LEADS, body, { business, website, portal, grade, report, country: request.cf && request.cf.country }).catch(() => {}));
  return json({ grade, headline: HEADLINES[grade], explainer: EXPLAINER, results,
    fixNote: report ? itNote(business, results, report) : fixNote(business, results),
    business, report, checkedAt: new Date().toISOString() });
}

// The ready-to-send note for the IT person or web host, built from everything the scan found.
const WHEN = { Critical: "immediately", High: "this week", Medium: "this month", Low: "next quarter", Info: "when convenient" };
const indent = (t, n) => t.split("\n").map((l) => " ".repeat(n) + l).join("\n");

export function itNote(business, results, report) {
  const who = business || "our business";
  const site = results.find((r) => r.role === "website") || {};
  const pqLabel = { GREEN: "Green (quantum-safe)", AMBER: "Amber (not quantum-safe yet)", RED: "Red (outdated encryption)", UNKNOWN: "not assessed" }[report.quantum];
  const seen = new Set();
  const fixes = report.findings.filter((f) => f.fix && f.sev !== "Info" && !seen.has(f.title) && seen.add(f.title));
  const todoHosts = results.filter((r) => r.role === "portal" && (r.grade === AMBER || r.grade === RED));
  const L = [];
  if (!fixes.length && !todoHosts.length) {
    L.push(`Subject: Security check passed for ${report.domain}`, "", "Hi,", "",
      `We ran a security check on ${report.domain} for ${who}. Everything passed: overall grade ${report.grade} ` +
      `(${report.score}/100), quantum readiness ${pqLabel}. No changes are needed right now.`, "",
      "Please keep certificate renewal automated and let us know before any server or hosting changes, " +
      "so we can re-run the check afterwards.", "", "Thanks!");
    return L.join("\n");
  }
  L.push(`Subject: Security fixes needed for ${report.domain}`, "", "Hi,", "",
    `We ran a security check on ${report.domain} for ${who}. It scored grade ${report.grade} (${report.score}/100), ` +
    `with quantum readiness ${pqLabel}${site.software ? `. The site appears to run on: ${site.software}` : ""}.`, "",
    "Could you please make the following changes, in this order:", "");
  let n = 0;
  for (const f of fixes) {
    n++;
    L.push(`${n}. ${f.title} (${f.sev.toLowerCase()} priority, ${WHEN[f.sev]})`);
    L.push(indent(f.evidence, 3));
    if (f.area === "Quantum readiness" && site.grade && site.grade !== GREEN && site.grade !== GREY) {
      const steps = [...(site.tlsVersion && site.tlsVersion !== "TLS 1.3" ? FIX.old : []), ...FIX[platform(site.software)]];
      steps.forEach((st, i) => L.push(indent(`${String.fromCharCode(97 + i)}) ${st}`, 3)));
    } else {
      L.push(indent("Fix: " + f.fix, 3));
      if (f.snippet) L.push(indent(f.snippet, 6));
    }
    L.push("");
  }
  for (const r of todoHosts) {
    n++;
    L.push(`${n}. Turn on quantum-safe encryption for the login page ${r.host}`);
    L.push(indent(`Found ${r.tlsVersion || "unknown"}, key exchange ${r.group || "classic"}. Please enable the hybrid ` +
      "post-quantum key exchange X25519MLKEM768 in TLS 1.3, as for the website.", 3), "");
  }
  L.push("Please let us know when this is done, so we can re-run the check and confirm.", "", "Thanks!");
  return L.join("\n");
}

// --- Lead log (Cloudflare D1, binding LEADS) --------------------------------
// Every scan records the website, business name and the optional email.
const LEAD_TABLE = `CREATE TABLE IF NOT EXISTS leads (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, website TEXT NOT NULL,
  business TEXT, login_page TEXT, grade TEXT, security_grade TEXT, email TEXT, country TEXT)`;

function cleanEmail(v) {
  const e = String(v || "").trim().toLowerCase().slice(0, 120);
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) ? e : "";
}
async function saveLead(db, body, x) {
  await db.prepare(LEAD_TABLE).run();
  await db.prepare(`INSERT INTO leads (created_at, website, business, login_page, grade, security_grade, email, country)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(
    new Date().toISOString(), x.website, x.business || null, x.portal || null, x.grade,
    x.report ? x.report.grade : null, cleanEmail(body.email) || null, x.country || null).run();
}

// Daily clean-up (cron in wrangler.toml): delete lead records older than 12 months,
// as promised on docs/data-policy.html.
async function purgeOldLeads(db) {
  await db.prepare(LEAD_TABLE).run();
  await db.prepare("DELETE FROM leads WHERE created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-12 months')").run();
}

export default {
  async scheduled(event, env, ctx) {
    if (env.LEADS) ctx.waitUntil(purgeOldLeads(env.LEADS));
  },
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/check") {
      if (request.method !== "POST") return json({ error: "Use POST" }, 405);
      try { return await handleCheck(request, env, ctx); }
      catch (_) { return json({ error: "Something went wrong. Please try again." }, 500); }
    }
    return env.ASSETS.fetch(request);
  },
};
