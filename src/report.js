// Quantum-Safe Check: full security report, computed on the Worker and shown
// on the website. Same checks and wording as fullreport.py, within what a
// Cloudflare Worker can reach:
//   * TLS versions and weak cipher suites: raw ClientHello probes (connect())
//   * Certificate: read from a TLS 1.2 handshake (sent unencrypted there),
//     trust checked with an ordinary HTTPS request
//   * HTTP to HTTPS redirect, HSTS, security headers, version disclosure: fetch()
//   * Email and DNS: SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, DNSSEC via DNS over HTTPS
// Not possible from a Worker: connecting to Cloudflare-hosted sites (their TLS
// details are reported as Cloudflare's defaults) and mail servers on port 25.

import { connect } from "cloudflare:sockets";

const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const vec8 = (b) => [b.length, ...b];
const vec16 = (b) => [...u16(b.length), ...b];
const ext = (t, body) => [...u16(t), ...vec16(body)];

const TLS13 = 0x0304, TLS12 = 0x0303, TLS11 = 0x0302, TLS10 = 0x0301;
const X25519 = 0x001d, P256 = 0x0017, P384 = 0x0018, P521 = 0x0019;
const CLASSIC = [X25519, P256, P384, P521];

export const SUITES_12 = {
  0xc02b: ["ECDHE-ECDSA-AES128-GCM-SHA256", "good"], 0xc02f: ["ECDHE-RSA-AES128-GCM-SHA256", "good"],
  0xc02c: ["ECDHE-ECDSA-AES256-GCM-SHA384", "good"], 0xc030: ["ECDHE-RSA-AES256-GCM-SHA384", "good"],
  0xcca9: ["ECDHE-ECDSA-CHACHA20-POLY1305", "good"], 0xcca8: ["ECDHE-RSA-CHACHA20-POLY1305", "good"],
  0x009e: ["DHE-RSA-AES128-GCM-SHA256", "good"], 0x009f: ["DHE-RSA-AES256-GCM-SHA384", "good"],
  0xc023: ["ECDHE-ECDSA-AES128-SHA256", "cbc"], 0xc027: ["ECDHE-RSA-AES128-SHA256", "cbc"],
  0xc024: ["ECDHE-ECDSA-AES256-SHA384", "cbc"], 0xc028: ["ECDHE-RSA-AES256-SHA384", "cbc"],
  0xc009: ["ECDHE-ECDSA-AES128-SHA", "cbc"], 0xc013: ["ECDHE-RSA-AES128-SHA", "cbc"],
  0xc00a: ["ECDHE-ECDSA-AES256-SHA", "cbc"], 0xc014: ["ECDHE-RSA-AES256-SHA", "cbc"],
  0x0033: ["DHE-RSA-AES128-SHA", "cbc"], 0x0039: ["DHE-RSA-AES256-SHA", "cbc"],
  0x009c: ["AES128-GCM-SHA256 (RSA key exchange)", "nofs"], 0x009d: ["AES256-GCM-SHA384 (RSA key exchange)", "nofs"],
  0x003c: ["AES128-SHA256 (RSA key exchange)", "nofs"], 0x003d: ["AES256-SHA256 (RSA key exchange)", "nofs"],
  0x002f: ["AES128-SHA (RSA key exchange)", "nofs"], 0x0035: ["AES256-SHA (RSA key exchange)", "nofs"],
  0x000a: ["DES-CBC3-SHA (3DES)", "broken"], 0xc012: ["ECDHE-RSA-DES-CBC3-SHA (3DES)", "broken"],
  0x0005: ["RC4-SHA", "broken"], 0x0004: ["RC4-MD5", "broken"], 0xc011: ["ECDHE-RSA-RC4-SHA", "broken"],
};
const ALL12 = Object.keys(SUITES_12).map(Number);
const ofKind = (k) => ALL12.filter((c) => SUITES_12[c][1] === k);
const SUITES_13 = [0x1301, 0x1302, 0x1303];

// ---------- TLS probing ----------

export function helloFor(host, { versions, suites, groups, shares = [] }) {
  const name = [...new TextEncoder().encode(host)];
  const max = Math.max(...versions);
  const e = [];
  if (!/^[\d.]+$/.test(host)) e.push(...ext(0x0000, vec16([0, ...vec16(name)])));
  e.push(...ext(0x000a, vec16(groups.flatMap(u16))));
  e.push(...ext(0x000b, vec8([0])));
  e.push(...ext(0x000d, vec16([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0203, 0x0201].flatMap(u16))));
  e.push(...ext(0xff01, [0]));
  if (max === TLS13) {
    e.push(...ext(0x002b, vec8(versions.flatMap(u16))));
    e.push(...ext(0x002d, vec8([1])));
    e.push(...ext(0x0033, vec16(shares.flatMap((g) => [...u16(g), ...vec16([...rand(32)])]))));
  }
  const legacy = max === TLS13 ? TLS12 : max;
  const body = [...u16(legacy), ...rand(32), ...vec8([...rand(32)]), ...vec16(suites.flatMap(u16)), 1, 0, ...vec16(e)];
  const hs = [1, (body.length >> 16) & 0xff, ...u16(body.length & 0xffff), ...body];
  return new Uint8Array([0x16, 0x03, 0x01, ...vec16(hs)]);
}

class Reader {
  constructor(readable) { this.r = readable.getReader(); this.buf = new Uint8Array(0); }
  async need(n) {
    while (this.buf.length < n) {
      const { value, done } = await this.r.read();
      if (done) throw new Error("closed");
      const nb = new Uint8Array(this.buf.length + value.length);
      nb.set(this.buf); nb.set(value, this.buf.length); this.buf = nb;
    }
    const out = this.buf.slice(0, n); this.buf = this.buf.slice(n); return out;
  }
}

function parseHello(b) {
  let p = 0;
  const rd16 = () => { const v = (b[p] << 8) | b[p + 1]; p += 2; return v; };
  let version = rd16(); p += 32; p += 1 + b[p];
  const cipher = rd16(); p += 1;
  let group = null;
  if (p + 2 <= b.length) {
    const end = p + 2 + rd16();
    while (p + 4 <= end) {
      const t = rd16(), len = rd16(), s = p;
      if (t === 0x002b && len >= 2) version = (b[s] << 8) | b[s + 1];
      if (t === 0x0033 && len >= 2) group = (b[s] << 8) | b[s + 1];
      p = s + len;
    }
  }
  return { version, cipher, group };
}

// Reads handshake messages until ServerHello (and, if wantCert, the TLS 1.2 Certificate).
async function readHandshake(reader, wantCert) {
  let hs = new Uint8Array(0), hello = null;
  for (;;) {
    const hdr = await reader.need(5);
    const payload = await reader.need((hdr[3] << 8) | hdr[4]);
    if (hdr[0] === 21) throw new Error("alert");
    if (hdr[0] === 20) { if (hello) return hello; continue; }
    if (hdr[0] !== 22) { if (hello) return hello; throw new Error("unexpected"); }
    const nb = new Uint8Array(hs.length + payload.length); nb.set(hs); nb.set(payload, hs.length); hs = nb;
    while (hs.length >= 4) {
      const len = (hs[1] << 16) | (hs[2] << 8) | hs[3];
      if (hs.length < 4 + len) break;
      const type = hs[0], msg = hs.slice(4, 4 + len);
      hs = hs.slice(4 + len);
      if (type === 2) {
        hello = parseHello(msg);
        if (!wantCert || hello.version === TLS13) return hello;
      } else if (type === 11 && hello) {
        const l = (msg[3] << 16) | (msg[4] << 8) | msg[5];
        hello.certDer = msg.slice(6, 6 + l);
        return hello;
      } else if (type === 14 && hello) return hello;
    }
  }
}

const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), ms))]);

export async function tryHello(host, opts, wantCert = false, timeoutMs = 6000) {
  let sock;
  try {
    sock = connect({ hostname: host, port: 443 }, { secureTransport: "off", allowHalfOpen: false });
    return await withTimeout((async () => {
      await sock.opened;
      const w = sock.writable.getWriter();
      await w.write(helloFor(host, opts));
      w.releaseLock();
      return await readHandshake(new Reader(sock.readable), wantCert);
    })(), timeoutMs);
  } catch (_) {
    return null;
  } finally {
    try { sock && sock.close(); } catch (_) { /* ignore */ }
  }
}

// ---------- Minimal X.509 reader ----------

function tlv(b, p) {
  const tag = b[p];
  let len = b[p + 1], hl = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p + 2 + i]; hl = 2 + n; }
  return { tag, start: p + hl, end: p + hl + len };
}
function children(b, node) {
  const out = []; let p = node.start;
  while (p < node.end) { const c = tlv(b, p); out.push(c); p = c.end; }
  return out;
}
function oid(b, node) {
  const v = b.slice(node.start, node.end), parts = [Math.floor(v[0] / 40), v[0] % 40];
  let n = 0;
  for (let i = 1; i < v.length; i++) { n = n * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { parts.push(n); n = 0; } }
  return parts.join(".");
}
const str = (b, node) => new TextDecoder().decode(b.slice(node.start, node.end));
function nameOf(b, node) {
  const vals = {};
  for (const set of children(b, node)) for (const atv of children(b, set)) {
    const [o, v] = children(b, atv);
    vals[oid(b, o)] = str(b, v);
  }
  return vals["2.5.4.3"] || vals["2.5.4.10"] || "";
}
function time(b, node) {
  let s = str(b, node);
  if (node.tag === 0x17) s = (+s.slice(0, 2) < 50 ? "20" : "19") + s;
  return new Date(Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12), +s.slice(12, 14)));
}
const SIG = { "1.2.840.113549.1.1.4": "MD5", "1.2.840.113549.1.1.5": "SHA1", "1.2.840.10045.4.1": "SHA1",
  "1.2.840.113549.1.1.11": "SHA256", "1.2.840.113549.1.1.12": "SHA384", "1.2.840.113549.1.1.13": "SHA512",
  "1.2.840.10045.4.3.2": "SHA256", "1.2.840.10045.4.3.3": "SHA384", "1.2.840.10045.4.3.4": "SHA512",
  "1.2.840.113549.1.1.10": "SHA256 (PSS)", "1.3.101.112": "Ed25519" };
const CURVES = { "1.2.840.10045.3.1.7": ["P-256", 256], "1.3.132.0.34": ["P-384", 384], "1.3.132.0.35": ["P-521", 521] };

export function parseCert(der) {
  const b = der;
  const cert = tlv(b, 0);
  const [tbs, sigAlg] = children(b, cert);
  let f = children(b, tbs);
  if (f[0].tag === 0xa0) f = f.slice(1);
  const [, , issuer, validity, subject, spki, ...rest] = f;
  const [nb, na] = children(b, validity);
  const [alg, bits] = children(b, spki);
  const algParts = children(b, alg);
  const kOid = oid(b, algParts[0]);
  let keyType = kOid, keyBits = 0;
  if (kOid === "1.2.840.113549.1.1.1") {
    const rsa = tlv(b, bits.start + 1);
    const n = children(b, rsa)[0];
    let s = n.start; while (b[s] === 0 && s < n.end) s++;
    keyType = "RSA"; keyBits = (n.end - s) * 8;
  } else if (kOid === "1.2.840.10045.2.1") {
    const c = CURVES[oid(b, algParts[1])] || ["EC", 0];
    keyType = "ECDSA " + c[0]; keyBits = c[1];
  } else if (kOid === "1.3.101.112") { keyType = "Ed25519"; keyBits = 256; }
  const sans = [];
  const extsWrap = rest.find((x) => x.tag === 0xa3);
  if (extsWrap) for (const e of children(b, children(b, extsWrap)[0])) {
    const parts = children(b, e);
    if (oid(b, parts[0]) === "2.5.29.17") {
      const seq = tlv(b, parts[parts.length - 1].start);
      for (const g of children(b, seq)) if (g.tag === 0x82) sans.push(str(b, g).toLowerCase());
    }
  }
  const iss = nameOf(b, issuer), sub = nameOf(b, subject);
  return { issuer: iss, subject: sub, notBefore: nb && time(b, nb), notAfter: time(b, na), keyType, keyBits,
    sigHash: SIG[oid(b, children(b, sigAlg)[0])] || "other", sans, selfSigned: iss === sub && !!iss };
}

export function nameMatches(host, sans) {
  return sans.some((s) => s === host || (s.startsWith("*.") && host.endsWith(s.slice(1)) &&
    host.split(".").length === s.split(".").length));
}

// ---------- DNS ----------

async function dns(name, type) {
  try {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`,
      { headers: { accept: "application/dns-json" } });
    const j = await r.json();
    const tnum = { A: 1, MX: 15, TXT: 16, CAA: 257, DS: 43 }[type];
    return { answers: (j.Answer || []).filter((a) => a.type === tnum).map((a) => a.data), ad: !!j.AD, status: j.Status };
  } catch (_) { return null; }
}
const txtJoin = (s) => { const m = s.match(/"((?:[^"\\]|\\.)*)"/g); return m ? m.map((x) => x.slice(1, -1)).join("") : s; };

const PROVIDERS = [[/google\.com|googlemail\.com/, "Google Workspace"], [/outlook\.com/, "Microsoft 365"],
  [/zoho\./, "Zoho Mail"], [/secureserver\.net/, "GoDaddy"], [/titan\.email/, "Titan Mail"], [/hostinger/, "Hostinger"],
  [/mimecast/, "Mimecast"], [/pphosted|proofpoint/, "Proofpoint"], [/rediffmail/, "Rediffmail Pro"]];
const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "zoho", "s1", "dkim"];

// ---------- The assessment ----------

const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];
const SEV_PENALTY = { Critical: 40, High: 10, Medium: 4, Low: 1.5, Info: 0 };
export const AREAS = ["Transport encryption", "Quantum readiness", "Certificate", "Web security",
  "Email security", "DNS integrity", "Information disclosure"];
const LOOKED = {
  "Transport encryption": "TLS versions, cipher suites, forward secrecy",
  "Quantum readiness": "Hybrid post-quantum key exchange (X25519MLKEM768)",
  "Certificate": "Trust, hostname, expiry, key strength, signature",
  "Web security": "HTTPS redirect, HSTS, browser security headers",
  "Email security": "SPF, DMARC, DKIM, MTA-STS, TLS-RPT",
  "DNS integrity": "DNSSEC, CAA (which CAs may issue certificates)",
  "Information disclosure": "Software versions exposed in HTTP headers",
};
const CIPHER_SNIP = "nginx:   ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
  "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:" +
  "ECDHE-RSA-CHACHA20-POLY1305;\n         ssl_prefer_server_ciphers off;";
const PROTO_SNIP = "nginx:   ssl_protocols TLSv1.2 TLSv1.3;\nApache:  SSLProtocol -all +TLSv1.2 +TLSv1.3";

export const ROADMAP = [
  ["Now (0-30 days)", "Fix the high-severity items on this report. Enable hybrid post-quantum key exchange " +
    "(X25519MLKEM768) on the website, which protects recorded traffic against future decryption at no cost to compatibility."],
  ["Next quarter", "Make an inventory of where your business uses encryption: website, email, VPN, remote access, " +
    "payment and booking systems, backups. Ask each vendor for their post-quantum timeline in writing."],
  ["6-12 months", "Retire anything that cannot use TLS 1.3. Prefer vendors and hosts that already support ML-KEM. " +
    "Keep certificates short-lived and renewal automated, so switching algorithms later is routine."],
  ["2027-2030", "Adopt post-quantum certificates (ML-DSA) once public certificate authorities and browsers support " +
    "them. NIST guidance (IR 8547) deprecates classic RSA and elliptic-curve key exchange from 2030 and disallows it from 2035."],
];

async function checkTls(ctx) {
  const h = ctx.domain;
  const [r13, r12, r11, r10] = await Promise.all([
    tryHello(h, { versions: [TLS13], suites: SUITES_13, groups: CLASSIC, shares: [X25519] }),
    tryHello(h, { versions: [TLS12], suites: ALL12, groups: CLASSIC }, true),
    tryHello(h, { versions: [TLS11], suites: ALL12, groups: CLASSIC }),
    tryHello(h, { versions: [TLS10], suites: ALL12, groups: CLASSIC }),
  ]);
  const v = { "TLS 1.3": !!(r13 && r13.version === TLS13), "TLS 1.2": !!(r12 && r12.version === TLS12),
    "TLS 1.1": !!(r11 && r11.version === TLS11), "TLS 1.0": !!(r10 && r10.version === TLS10) };
  ctx.facts.tlsVersions = v;
  if (r12 && r12.certDer) { try { ctx.certDer = parseCert(r12.certDer); } catch (_) { /* unreadable */ } }
  if (!Object.values(v).some(Boolean)) {
    ctx.add("Critical", "Transport encryption", "Website does not accept secure (HTTPS) connections",
      "No TLS handshake succeeded on port 443.", "Install a certificate and enable HTTPS (TLS 1.2 and 1.3).");
    return;
  }
  if (!v["TLS 1.3"]) ctx.add("High", "Transport encryption", "TLS 1.3 is not enabled", "The server negotiates at most TLS 1.2.",
    "Enable TLS 1.3. It is faster, removes legacy options, and is required for quantum-safe key exchange.", PROTO_SNIP);
  const old = ["TLS 1.0", "TLS 1.1"].filter((n) => v[n]);
  if (old.length) ctx.add("High", "Transport encryption", `Obsolete protocol${old.length > 1 ? "s" : ""} enabled: ${old.join(", ")}`,
    "Deprecated by RFC 8996 (2021) and rejected by modern browsers; fails PCI DSS.",
    "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.",
    PROTO_SNIP + "\nIIS:     disable TLS 1.0/1.1 in the SCHANNEL registry keys (or IIS Crypto)");
  const best = v["TLS 1.2"] ? TLS12 : v["TLS 1.1"] ? TLS11 : v["TLS 1.0"] ? TLS10 : null;
  if (!best) return;
  const accepted = async (kind) => {
    const r = await tryHello(h, { versions: [best], suites: ofKind(kind), groups: CLASSIC });
    return r && SUITES_12[r.cipher] && SUITES_12[r.cipher][1] === kind ? SUITES_12[r.cipher][0] : null;
  };
  const [broken, nofs, cbc] = await Promise.all([accepted("broken"), accepted("nofs"), accepted("cbc")]);
  ctx.facts.weakSuites = [broken, nofs, cbc].filter(Boolean);
  if (broken) ctx.add("High", "Transport encryption", "Broken cipher suites accepted",
    `${broken}. Vulnerable to known practical attacks (e.g. SWEET32, RC4 biases).`,
    "Remove 3DES and RC4 suites; use the Mozilla 'intermediate' cipher list.", CIPHER_SNIP);
  if (nofs) ctx.add("Medium", "Transport encryption", "Cipher suites without forward secrecy",
    `${nofs}. A stolen server key would decrypt previously recorded traffic.`,
    "Allow only ECDHE (forward-secret) suites.", broken ? "" : CIPHER_SNIP);
  if (cbc) ctx.add("Low", "Transport encryption", "Legacy CBC-mode cipher suites accepted",
    `For example ${cbc}. Not broken, but outside current best practice.`,
    "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) only.", broken || nofs ? "" : CIPHER_SNIP);
}

function checkQuantum(ctx, pq) {
  ctx.facts.pq = pq;
  if (pq.grade === "GREEN") {
    ctx.add("Info", "Quantum readiness", "Hybrid post-quantum key exchange in use",
      "Server negotiates X25519MLKEM768 with modern browsers.");
  } else if (pq.grade === "AMBER" || pq.grade === "RED") {
    ctx.add("High", "Quantum readiness", "Website traffic is exposed to 'harvest now, decrypt later'",
      pq.pqSupported ? "Supported but not preferred: the server picks a classic group when both are offered."
        : `Negotiated ${pq.group || "a classic group"}; X25519MLKEM768 is not offered.`,
      "Enable the hybrid post-quantum key exchange X25519MLKEM768 in TLS 1.3 (OpenSSL 3.5+, Caddy 2.10+, or a CDN that provides it).",
      "nginx (OpenSSL 3.5+):  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n" +
      "Apache (OpenSSL 3.5+): SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n" +
      "Caddy 2.10+ / Cloudflare: enabled by default");
  }
}

async function getPage(url, redirect = "manual") {
  try {
    const r = await withTimeout(fetch(url, { method: "GET", redirect,
      headers: { "user-agent": "QuantumSafeCheck-Report/2.0" } }), 8000);
    const h = {}; r.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
    try { await r.body?.cancel(); } catch (_) { /* ignore */ }
    return { status: r.status, h };
  } catch (e) { return { error: String(e && e.message || e) }; }
}

function checkCert(ctx, https) {
  const d = ctx.certDer || {};
  const now = Date.now();
  let verifyError = null;
  if (https.error && /certificate|ssl|tls|handshake/i.test(https.error)) verifyError = "the certificate was rejected";
  if (https.status === 526 || https.status === 525) verifyError = "the certificate was rejected";
  if (d.notAfter && d.notAfter.getTime() < now) verifyError = "certificate has expired";
  else if (d.sans && d.sans.length && !nameMatches(ctx.domain, d.sans)) verifyError = "hostname mismatch";
  else if (d.selfSigned) verifyError = "self-signed certificate";
  const days = d.notAfter ? Math.floor((d.notAfter.getTime() - now) / 864e5) : null;
  ctx.facts.cert = { issuer: d.issuer || null, keyType: d.keyType || null, keyBits: d.keyBits || 0,
    sigHash: d.sigHash || null, notAfter: d.notAfter ? d.notAfter.toISOString() : null, daysLeft: days,
    trusted: verifyError ? "no: " + verifyError : (https.error ? null : "yes") };
  if (verifyError) {
    let title = "Certificate is not trusted", sev = "Critical";
    if (/expired/.test(verifyError)) title = "Certificate has expired";
    else if (/mismatch/.test(verifyError)) title = "Certificate does not match the domain name";
    else if (/self/.test(verifyError)) title = "Certificate is self-signed (not trusted by browsers)";
    ctx.add(sev, "Certificate", title, `Browser-equivalent validation failed: ${verifyError}.`,
      "Issue a certificate from a public CA (Let's Encrypt is free) covering every hostname, and serve the full chain (leaf + intermediates).",
      `certbot --nginx -d ${ctx.domain} -d www.${ctx.domain}`);
  }
  if (days !== null && days >= 0 && days < 30) {
    ctx.add(days < 14 ? "High" : "Medium", "Certificate", `Certificate expires in ${days} days`,
      `Valid until ${d.notAfter.toUTCString().slice(5, 16)}.`,
      days < 14 ? "Renew now and automate renewal (certbot/ACME or your host's auto-SSL)." : "Renew soon and confirm automated renewal is in place.",
      "systemctl list-timers | grep certbot   # confirm auto-renewal is scheduled");
  }
  if (d.keyType === "RSA" && d.keyBits && d.keyBits < 2048) ctx.add("High", "Certificate", `Weak RSA key (${d.keyBits} bits)`,
    "Below the 2048-bit minimum.", "Reissue with an ECDSA P-256 or RSA 2048+ key.");
  if (d.sigHash === "SHA1" || d.sigHash === "MD5") ctx.add("High", "Certificate", `Weak certificate signature (${d.sigHash})`,
    "Deprecated hash.", "Reissue the certificate (any current CA issues SHA-256).");
}

function checkHttp(ctx, plain, https) {
  if (plain.error) ctx.facts.httpRedirect = "no plain-HTTP listener";
  else {
    const loc = plain.h.location || "";
    ctx.facts.httpRedirect = loc ? `${plain.status} -> ${loc}` : String(plain.status);
    if (!([301, 302, 307, 308].includes(plain.status) && loc.toLowerCase().startsWith("https://")))
      ctx.add("Medium", "Web security", "HTTP is not redirected to HTTPS",
        `http://${ctx.domain}/ answered ${plain.status} without redirecting to HTTPS.`,
        "Permanently redirect all plain-HTTP requests to HTTPS.",
        `nginx:   server { listen 80; server_name ${ctx.domain} www.${ctx.domain}; return 301 https://$host$request_uri; }`);
  }
  if (https.error) { ctx.notChecked.push("Security headers: the HTTPS page could not be fetched."); return; }
  const h = https.h;
  ctx.facts.headers = { server: h.server || "", hsts: h["strict-transport-security"] || "" };
  const hsts = h["strict-transport-security"] || "", m = hsts.match(/max-age=(\d+)/);
  if (!hsts) ctx.add("Medium", "Web security", "HSTS not enabled",
    "No Strict-Transport-Security header; first visits can be downgraded to HTTP.",
    "Send HSTS with at least a 6-month max-age once HTTPS works on all subdomains.",
    'nginx:   add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n' +
    'Apache:  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"');
  else if (m && +m[1] < 15552000) ctx.add("Low", "Web security", "HSTS max-age is short",
    `max-age=${m[1]} (under 6 months).`, "Raise max-age to 31536000 (1 year).");
  const missing = [["Content-Security-Policy", "content-security-policy"], ["X-Content-Type-Options", "x-content-type-options"],
    ["Referrer-Policy", "referrer-policy"]].filter(([, k]) => !(k in h)).map(([n]) => n);
  if (!("x-frame-options" in h) && !(h["content-security-policy"] || "").includes("frame-ancestors")) missing.unshift("X-Frame-Options");
  if (missing.length) ctx.add(missing.length < 3 ? "Low" : "Medium", "Web security", "Missing browser security headers",
    `${missing.join(", ")}. These limit clickjacking, MIME sniffing and data leakage.`,
    "Add the standard headers at the web server or CDN.",
    'add_header X-Frame-Options "SAMEORIGIN" always;\nadd_header X-Content-Type-Options "nosniff" always;\n' +
    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n' +
    "add_header Content-Security-Policy \"frame-ancestors 'self'; upgrade-insecure-requests\" always;");
  const disclosed = [h.server, h["x-powered-by"], h["x-aspnet-version"]].filter((x) => x && /\d/.test(x));
  if (disclosed.length) ctx.add("Low", "Information disclosure", "Software versions disclosed in HTTP headers",
    `${disclosed.join("; ")}. Helps attackers target known vulnerabilities.`,
    "Hide version numbers and keep the stack patched.",
    "nginx:   server_tokens off;\nApache:  ServerTokens Prod  /  ServerSignature Off\nPHP:     expose_php = Off");
}

async function checkEmailDns(ctx) {
  const d = ctx.domain;
  const [mx, txt, dm, sts, rpt, caa, ds, a, ...dkim] = await Promise.all([
    dns(d, "MX"), dns(d, "TXT"), dns("_dmarc." + d, "TXT"), dns("_mta-sts." + d, "TXT"), dns("_smtp._tls." + d, "TXT"),
    dns(d, "CAA"), dns(d, "DS"), dns(d, "A"), ...DKIM_SELECTORS.map((s) => dns(`${s}._domainkey.${d}`, "TXT"))]);
  if (!mx) { ctx.notChecked.push("DNS: the DNS resolver could not be reached, so email and DNS checks were skipped."); return; }
  const hosts = mx.answers.map((r) => r.split(" ")).filter((p) => p.length === 2)
    .sort((x, y) => +x[0] - +y[0]).map((p) => p[1].replace(/\.$/, "").toLowerCase());
  const prov = (PROVIDERS.find(([re]) => hosts.some((h) => re.test(h))) || [])[1] || "";
  ctx.facts.mailProvider = prov || (hosts.length ? "self-hosted / other" : "none");
  const spf = (txt ? txt.answers : []).map(txtJoin).filter((t) => t.toLowerCase().startsWith("v=spf1"));
  ctx.facts.spf = spf.length > 0;
  if (!spf.length) ctx.add("High", "Email security", "No SPF record", `Anyone can send email that claims to be from @${d}.`,
    "Publish an SPF record listing the services allowed to send your mail.",
    `TXT  ${d}  "v=spf1 ${{ "Google Workspace": "include:_spf.google.com ", "Microsoft 365": "include:spf.protection.outlook.com ", "Zoho Mail": "include:zoho.in " }[prov] || "mx "}-all"`);
  else if (spf.length > 1) ctx.add("Medium", "Email security", "Multiple SPF records", `${spf.length} records found; SPF then fails.`,
    "Merge into a single v=spf1 record.");
  else if (/\+all\b/.test(spf[0]) || / all$/.test(spf[0].trim())) ctx.add("High", "Email security", "SPF allows any sender (+all)", spf[0], "End the record with -all or ~all.");
  else if (spf[0].includes("?all")) ctx.add("Medium", "Email security", "SPF is neutral (?all)", spf[0], "End the record with ~all or -all.");

  const dmarc = (dm ? dm.answers : []).map(txtJoin).filter((t) => t.toLowerCase().startsWith("v=dmarc1"));
  const dmSnip = `TXT  _dmarc.${d}  "v=DMARC1; p=quarantine; rua=mailto:dmarc@${d}; adkim=s; aspf=s"`;
  if (!dmarc.length) ctx.add("High", "Email security", "No DMARC policy",
    `Receivers have no instruction to reject mail spoofing @${d}; invoice and payment fraud risk.`,
    "Publish a DMARC record. Start with p=none to collect reports, then move to p=quarantine and p=reject.",
    dmSnip.replace("p=quarantine", "p=none"));
  else {
    const pol = ((dmarc[0].match(/\bp=(\w+)/) || [])[1] || "none").toLowerCase();
    ctx.facts.dmarcPolicy = pol;
    if (pol === "none") ctx.add("Medium", "Email security", "DMARC is in monitoring mode only (p=none)", dmarc[0],
      "After reviewing reports, move to p=quarantine and then p=reject.", dmSnip);
  }
  const found = DKIM_SELECTORS.filter((s, i) => dkim[i] && dkim[i].answers.some((x) => txtJoin(x).includes("p=")));
  ctx.facts.dkim = found;
  if (hosts.length && !found.length) ctx.add("Info", "Email security", "DKIM not found under common selectors",
    `Checked ${DKIM_SELECTORS.length} common selectors; DKIM may still exist under a custom one.`,
    "Confirm DKIM signing is enabled in your mail provider's admin console.");
  ctx.facts.mtaSts = !!(sts && sts.answers.length);
  ctx.facts.tlsRpt = !!(rpt && rpt.answers.length);
  if (hosts.length && !ctx.facts.mtaSts) ctx.add("Low", "Email security", "MTA-STS not configured",
    "Mail sent to you can be downgraded to unencrypted by a network attacker.",
    "Publish an MTA-STS policy (start in 'testing' mode) and a TLS-RPT record.",
    `TXT  _mta-sts.${d}  "v=STSv1; id=20260101"\nTXT  _smtp._tls.${d}  "v=TLSRPTv1; rua=mailto:tls-reports@${d}"\n` +
    `https://mta-sts.${d}/.well-known/mta-sts.txt:\n  version: STSv1\n  mode: testing\n  mx: ${hosts[0]}\n  max_age: 86400`);
  if (!hosts.length && (!spf.length || !dmarc.length)) ctx.add("Medium", "Email security",
    "Domain has no mail server but no anti-spoofing records",
    "No MX record. Domains that send no mail should say so, or they can be spoofed.",
    "Publish a null SPF and a reject DMARC policy.", `TXT  ${d}  "v=spf1 -all"\nTXT  _dmarc.${d}  "v=DMARC1; p=reject"`);
  if (hosts.length) ctx.notChecked.push(`Mail server ${hosts[0]}: its encryption can't be tested from a website (port 25 is blocked for web services).`);
  ctx.facts.caa = !!(caa && caa.answers.length);
  if (caa && !caa.answers.length) ctx.add("Low", "DNS integrity", "No CAA record",
    `Any certificate authority may issue certificates for ${d}.`, "Publish CAA records naming only the CAs you use.",
    `CAA  ${d}  0 issue "letsencrypt.org"\nCAA  ${d}  0 iodef "mailto:security@${d}"`);
  ctx.facts.dnssec = !!((ds && ds.answers.length) || (a && a.ad));
  if (!ctx.facts.dnssec) ctx.add("Low", "DNS integrity", "DNSSEC not enabled",
    `DNS answers for ${d} are not signed, so they can be forged in transit.`,
    "Enable DNSSEC at your DNS host and add the DS record at your registrar (one click on most providers).");
}

function score(findings) {
  let pts = Math.round(Math.max(0, 100 - findings.reduce((s, f) => s + SEV_PENALTY[f.sev], 0)));
  if (findings.some((f) => f.sev === "Critical")) pts = Math.min(pts, 49);
  return { score: pts, grade: pts >= 90 ? "A" : pts >= 75 ? "B" : pts >= 60 ? "C" : pts >= 45 ? "D" : "F" };
}

function summary(ctx, grade, qgrade) {
  const n = Object.fromEntries(SEV_ORDER.map((s) => [s, ctx.findings.filter((f) => f.sev === s).length]));
  const top = ctx.findings.filter((f) => f.sev === "Critical" || f.sev === "High");
  const q = { GREEN: "already uses quantum-safe (hybrid post-quantum) encryption for website visitors",
    AMBER: "uses modern encryption but is not yet quantum-safe, so traffic recorded today could be decrypted once large quantum computers exist (\"harvest now, decrypt later\")",
    RED: "relies on outdated encryption and is not quantum-safe",
    UNKNOWN: "could not be assessed for quantum readiness" }[qgrade];
  const parts = [`This assessment reviewed the internet-facing security of ${ctx.domain}: its website encryption, certificate, ` +
    `browser security settings, email authentication and DNS. Overall the domain scores grade ${grade}. The website ${q}.`];
  parts.push(top.length ? "The most important issues are: " + top.slice(0, 4).map((f) => f.title[0].toLowerCase() + f.title.slice(1)).join("; ") + "."
    : "No critical or high-severity issues were found.");
  parts.push(`In total we recorded ${n.Critical + n.High} high-or-critical, ${n.Medium} medium and ${n.Low} low-severity findings. ` +
    "Most fixes are configuration changes your web host or IT provider can make in under a day; the prioritised plan " +
    "below lists them in order with ready-to-use settings.");
  parts.push("Reasonable security safeguards for personal data are also an obligation under India's Digital " +
    "Personal Data Protection Act, 2023; these fixes directly support that.");
  return parts.join(" ");
}

// pqPromise: the quick check's result for the website (grade, group, pqSupported, viaCloudflare).
export async function fullReport(domain, pqPromise) {
  const ctx = { domain, findings: [], facts: {}, notChecked: [], certDer: null,
    add(sev, area, title, evidence, fix = "", snippet = "") { this.findings.push({ sev, area, title, evidence, fix, snippet }); } };
  const jobs = Promise.all([checkEmailDns(ctx), getPage(`http://${domain}/`), getPage(`https://${domain}/`),
    getPage(`https://${domain}/`, "follow")]);
  const pq = await pqPromise;
  if (!pq.viaCloudflare) await checkTls(ctx);
  const [, plain, https, landed] = await jobs;
  if (pq.viaCloudflare) {
    ctx.facts.tlsVersions = { "TLS 1.3": true, "TLS 1.2": true };
    ctx.notChecked.push("Protocol versions, cipher suites and certificate details: the site is served through " +
      "Cloudflare, whose network can't be probed directly from here. Cloudflare provides TLS 1.3, modern cipher " +
      "suites and quantum-safe key exchange by default; older protocol versions depend on the zone's minimum TLS setting.");
  }
  checkQuantum(ctx, pq);
  checkCert(ctx, https);
  checkHttp(ctx, plain, landed.error ? https : landed);
  const findings = ctx.findings.sort((a, b) => SEV_ORDER.indexOf(a.sev) - SEV_ORDER.indexOf(b.sev) ||
    AREAS.indexOf(a.area) - AREAS.indexOf(b.area));
  const { score: pts, grade } = score(findings);
  const has = { "Transport encryption": "tlsVersions", "Quantum readiness": "pq", "Certificate": "cert",
    "Web security": "headers", "Email security": "spf", "DNS integrity": "caa", "Information disclosure": "headers" };
  const scorecard = AREAS.map((area) => {
    const fs = findings.filter((f) => f.area === area && f.sev !== "Info");
    let status = has[area] in ctx.facts ? "Good" : "Not scanned";
    if (fs.length) status = fs.some((f) => f.sev === "Critical" || f.sev === "High") ? "Action needed" : "Improve";
    return { area, status, looked: LOOKED[area] };
  });
  return { domain, grade, score: pts, quantum: pq.grade, summary: summary(ctx, grade, pq.grade), scorecard,
    findings, facts: ctx.facts, notChecked: ctx.notChecked, roadmap: ROADMAP, checkedAt: new Date().toISOString() };
}
