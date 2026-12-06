#!/usr/bin/env python3
"""
Quantum-Safe Check: full security report (free, emailed on request).

Runs a non-intrusive external assessment of one domain and writes a
professional, roughly three-page PDF report:

  python3 fullreport.py example.com --business "Example Clinic" --out report.pdf

What it checks (standard, passive requests only, the same kind any browser,
mail server or DNS resolver makes):
  * TLS versions offered (1.0 / 1.1 / 1.2 / 1.3) and cipher suites
  * Quantum-safe hybrid key exchange (X25519MLKEM768) on the website and mail server
  * Certificate: trust, hostname, expiry, key type and size, signature, chain
  * HTTP to HTTPS redirect, HSTS and other security headers, version disclosure
  * Email security in DNS: MX provider, SPF, DMARC, DKIM (common selectors),
    MTA-STS, TLS-RPT; mail server STARTTLS
  * CAA and DNSSEC

PDF output uses a locally installed Chrome, Chromium or Edge (headless "print
to PDF"). If none is found, an HTML file is written that can be printed to
PDF from any browser.

Python 3.8+ standard library only. If the optional `cryptography` package is
installed, certificate key details come from it; otherwise the `openssl`
command is used if present.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import html
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quantumcheck as qc  # noqa: E402

BRAND = "Quantum-Safe Check"

# --- Cipher suite catalogue ---------------------------------------------------

SUITES_12 = {
    0xC02B: ("ECDHE-ECDSA-AES128-GCM-SHA256", "strong"), 0xC02C: ("ECDHE-ECDSA-AES256-GCM-SHA384", "strong"),
    0xC02F: ("ECDHE-RSA-AES128-GCM-SHA256", "strong"), 0xC030: ("ECDHE-RSA-AES256-GCM-SHA384", "strong"),
    0xCCA9: ("ECDHE-ECDSA-CHACHA20-POLY1305", "strong"), 0xCCA8: ("ECDHE-RSA-CHACHA20-POLY1305", "strong"),
    0x009E: ("DHE-RSA-AES128-GCM-SHA256", "ok"), 0x009F: ("DHE-RSA-AES256-GCM-SHA384", "ok"),
    0xC023: ("ECDHE-ECDSA-AES128-SHA256", "cbc"), 0xC027: ("ECDHE-RSA-AES128-SHA256", "cbc"),
    0xC024: ("ECDHE-ECDSA-AES256-SHA384", "cbc"), 0xC028: ("ECDHE-RSA-AES256-SHA384", "cbc"),
    0xC009: ("ECDHE-ECDSA-AES128-SHA", "cbc"), 0xC013: ("ECDHE-RSA-AES128-SHA", "cbc"),
    0xC00A: ("ECDHE-ECDSA-AES256-SHA", "cbc"), 0xC014: ("ECDHE-RSA-AES256-SHA", "cbc"),
    0x0033: ("DHE-RSA-AES128-SHA", "cbc"), 0x0039: ("DHE-RSA-AES256-SHA", "cbc"),
    0x009C: ("AES128-GCM-SHA256 (RSA key exchange)", "nofs"), 0x009D: ("AES256-GCM-SHA384 (RSA key exchange)", "nofs"),
    0x003C: ("AES128-SHA256 (RSA key exchange)", "nofs"), 0x003D: ("AES256-SHA256 (RSA key exchange)", "nofs"),
    0x002F: ("AES128-SHA (RSA key exchange)", "nofs"), 0x0035: ("AES256-SHA (RSA key exchange)", "nofs"),
    0x000A: ("DES-CBC3-SHA (3DES)", "broken"), 0xC012: ("ECDHE-RSA-DES-CBC3-SHA (3DES)", "broken"),
    0x0005: ("RC4-SHA", "broken"), 0x0004: ("RC4-MD5", "broken"), 0xC011: ("ECDHE-RSA-RC4-SHA", "broken"),
}
SUITES_13 = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
             0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256"}
CLASSIC_GROUPS = [qc.GROUP_X25519, qc.GROUP_SECP256R1, qc.GROUP_SECP384R1, 0x0019]

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEV_PENALTY = {"Critical": 40, "High": 10, "Medium": 4, "Low": 1.5, "Info": 0}


class Ctx:
    def __init__(self, domain, connect=None, https_port=443, http_port=80, smtp_port=25,
                 mail_host=None, dns_fixture=None, timeout=8.0):
        self.domain = domain
        self.connect = connect
        self.https_port, self.http_port, self.smtp_port = https_port, http_port, smtp_port
        self.mail_host = mail_host
        self.fixture = None
        if dns_fixture:
            with open(dns_fixture) as f:
                self.fixture = json.load(f)
        self.timeout = timeout
        self.findings = []
        self.facts = {}
        self.not_checked = []

    def add(self, sev, area, title, evidence, fix="", snippet="", key=""):
        self.findings.append(dict(sev=sev, area=area, title=title, evidence=evidence, fix=fix,
                                  snippet=snippet, key=key or title))


# --- DNS over HTTPS -----------------------------------------------------------

def dns(ctx, name, rtype):
    """Return (answers, ad_flag, status). answers: list of data strings."""
    if ctx.fixture is not None:
        rec = ctx.fixture.get("%s %s" % (name.lower(), rtype), {})
        return rec.get("answers", []), rec.get("ad", False), rec.get("status", 0 if rec else 3)
    url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": name, "type": rtype, "do": "1"})
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/dns-json"}),
                                    timeout=ctx.timeout) as r:
            j = json.load(r)
    except Exception:
        return None, False, -1
    tnum = {"A": 1, "MX": 15, "TXT": 16, "CAA": 257, "DS": 43, "AAAA": 28}.get(rtype)
    ans = [a["data"] for a in j.get("Answer", []) if a.get("type") == tnum]
    return ans, bool(j.get("AD")), j.get("Status", 0)


def txt_join(s):
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', s)
    return "".join(parts) if parts else s.strip('"')


# --- TLS checks ----------------------------------------------------------------

def _try(ctx, host, port, versions, suites, groups, shares, starttls=False):
    try:
        return qc.probe(host, port, groups, shares, starttls=starttls, timeout=ctx.timeout,
                        connect_host=ctx.connect, versions=versions, suites=suites)
    except (OSError, qc.ProbeError):
        return None


def check_tls(ctx):
    host, port = ctx.domain, ctx.https_port
    v = {}
    r13 = _try(ctx, host, port, (qc.TLS13,), list(SUITES_13), CLASSIC_GROUPS + [qc.GROUP_X25519MLKEM768],
               [qc.GROUP_X25519])
    v["TLS 1.3"] = bool(r13 and r13["version"] == qc.TLS13)
    all12 = list(SUITES_12)
    for name, ver in (("TLS 1.2", 0x0303), ("TLS 1.1", 0x0302), ("TLS 1.0", 0x0301)):
        r = _try(ctx, host, port, (ver,), all12, CLASSIC_GROUPS, [])
        v[name] = bool(r and r["version"] == ver)
    ctx.facts["tls_versions"] = v
    if not any(v.values()):
        ctx.add("Critical", "Transport encryption", "Website does not accept secure (HTTPS) connections",
                "No TLS handshake succeeded on port %d." % port,
                "Install a certificate and enable HTTPS (TLS 1.2 and 1.3).", key="nohttps")
        return False

    # Cipher suites per version (server picks; remove and repeat).
    suites = {}
    for name, ver in (("TLS 1.2", 0x0303), ("TLS 1.1", 0x0302), ("TLS 1.0", 0x0301)):
        if not v[name]:
            continue
        offer, got = list(SUITES_12), []
        for _ in range(len(SUITES_12)):
            r = _try(ctx, host, port, (ver,), offer, CLASSIC_GROUPS, [])
            if not r or r["cipher"] not in offer:
                break
            got.append(r["cipher"])
            offer.remove(r["cipher"])
        suites[name] = got
    if v["TLS 1.3"]:
        offer, got = list(SUITES_13), []
        for _ in range(4):
            r = _try(ctx, host, port, (qc.TLS13,), offer, CLASSIC_GROUPS, [qc.GROUP_X25519])
            if not r or r["version"] != qc.TLS13 or r["cipher"] not in offer:
                break
            got.append(r["cipher"])
            offer.remove(r["cipher"])
        suites["TLS 1.3"] = got
    ctx.facts["suites"] = suites

    if not v["TLS 1.3"]:
        ctx.add("High", "Transport encryption", "TLS 1.3 is not enabled",
                "The server negotiates at most TLS 1.2.",
                "Enable TLS 1.3. It is faster, removes legacy options, and is required for quantum-safe key exchange.",
                "nginx:   ssl_protocols TLSv1.2 TLSv1.3;\nApache:  SSLProtocol -all +TLSv1.2 +TLSv1.3",
                key="notls13")
    old = [n for n in ("TLS 1.0", "TLS 1.1") if v[n]]
    if old:
        ctx.add("High", "Transport encryption", "Obsolete protocol%s enabled: %s" % ("s" if len(old) > 1 else "", ", ".join(old)),
                "Deprecated by RFC 8996 (2021) and rejected by modern browsers; fails PCI DSS.",
                "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.",
                "nginx:   ssl_protocols TLSv1.2 TLSv1.3;\nApache:  SSLProtocol -all +TLSv1.2 +TLSv1.3\nIIS:     disable TLS 1.0/1.1 in the SCHANNEL registry keys (or IIS Crypto)",
                key="oldtls")
    seen = {c for n in ("TLS 1.2", "TLS 1.1", "TLS 1.0") for c in suites.get(n, [])}
    broken = sorted({SUITES_12[c][0] for c in seen if SUITES_12[c][1] == "broken"})
    nofs = sorted({SUITES_12[c][0] for c in seen if SUITES_12[c][1] == "nofs"})
    cbc = sorted({SUITES_12[c][0] for c in seen if SUITES_12[c][1] == "cbc"})
    fix_snip = ("nginx:   ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:"
                "ECDHE-RSA-CHACHA20-POLY1305;\n         ssl_prefer_server_ciphers off;")
    if broken:
        ctx.add("High", "Transport encryption", "Broken cipher suites accepted",
                ", ".join(broken) + ". Vulnerable to known practical attacks (e.g. SWEET32, RC4 biases).",
                "Remove 3DES and RC4 suites; use the Mozilla 'intermediate' cipher list.", fix_snip, key="ciphers")
    if nofs:
        ctx.add("Medium", "Transport encryption", "Cipher suites without forward secrecy",
                ", ".join(nofs[:4]) + (" and %d more" % (len(nofs) - 4) if len(nofs) > 4 else "") +
                ". A stolen server key would decrypt previously recorded traffic.",
                "Allow only ECDHE (forward-secret) suites.", fix_snip if not broken else "", key="ciphers")
    if cbc:
        ctx.add("Low", "Transport encryption", "Legacy CBC-mode cipher suites accepted",
                "%d CBC suites (e.g. %s). Not broken, but outside current best practice." % (len(cbc), cbc[0]),
                "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) only.", fix_snip if not (broken or nofs) else "",
                key="ciphers")
    return True


def check_quantum(ctx):
    r = qc.check_endpoint(ctx.domain, ctx.https_port, "website", ctx.timeout) if not ctx.connect else \
        _quantum_via(ctx)
    ctx.facts["pq"] = r
    hdr = ctx.facts.get("headers") or {}
    sw = r.get("software") or " ".join(x for x in (hdr.get("server", ""), "cf-ray" if "cf-ray" in hdr else "") if x)
    r["software"] = sw
    steps = qc.FIX_STEPS.get(qc._platform(sw), qc.FIX_STEPS["generic"])
    if r["grade"] == qc.GREEN:
        ctx.add("Info", "Quantum readiness", "Hybrid post-quantum key exchange in use",
                "Server negotiates X25519MLKEM768 with modern browsers.", key="pq")
    elif r["grade"] in (qc.AMBER, qc.RED):
        note = "Supported but not preferred: the server picks %s when both are offered." % r["group"] \
            if r["pq_supported"] else "Negotiated %s; X25519MLKEM768 is not offered." % (r["group"] or "a classic group")
        ctx.add("High", "Quantum readiness", "Website traffic is exposed to 'harvest now, decrypt later'",
                note, " ".join(re.sub(r"\s+", " ", s.split(":\n")[0]).rstrip(".") + "." for s in steps[:2]),
                "nginx (OpenSSL 3.5+):  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
                "Apache (OpenSSL 3.5+): SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n"
                "Caddy 2.10+ / Cloudflare: enabled by default", key="pq")


def _quantum_via(ctx):
    """check_endpoint variant that connects to ctx.connect (testing)."""
    res = {"host": ctx.domain, "port": ctx.https_port, "role": "website", "grade": qc.GREY,
           "pq_default": False, "pq_supported": False, "tls_version": None, "group": None, "software": "",
           "error": None}
    b = _try(ctx, ctx.domain, ctx.https_port, (qc.TLS13, qc.TLS12), None,
             [qc.GROUP_X25519MLKEM768, qc.GROUP_X25519, qc.GROUP_SECP256R1], [qc.GROUP_X25519MLKEM768, qc.GROUP_X25519])
    if not b:
        res["error"] = "no answer"
        return res
    res["tls_version"] = qc.VERSION_NAMES.get(b["version"])
    res["group"] = qc.GROUP_NAMES.get(b["group"]) if b["group"] else None
    if b["version"] == qc.TLS13 and b["group"] in qc.PQ_GROUPS:
        res["pq_default"] = res["pq_supported"] = True
    elif b["version"] == qc.TLS13:
        o = _try(ctx, ctx.domain, ctx.https_port, (qc.TLS13,), None, [qc.GROUP_X25519MLKEM768], [qc.GROUP_X25519MLKEM768])
        res["pq_supported"] = bool(o and o["group"] in qc.PQ_GROUPS)
    res["grade"] = qc.GREEN if res["pq_default"] else qc.AMBER if b["version"] == qc.TLS13 else qc.RED
    return res


# --- Certificate ----------------------------------------------------------------

def _cert_details(der):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
        c = x509.load_der_x509_certificate(der)
        k = c.public_key()
        if isinstance(k, rsa.RSAPublicKey):
            ktype, bits = "RSA", k.key_size
        elif isinstance(k, ec.EllipticCurvePublicKey):
            ktype, bits = "ECDSA " + k.curve.name, k.key_size
        elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            ktype, bits = type(k).__name__.replace("PublicKey", ""), 256
        else:
            ktype, bits = type(k).__name__, 0

        def name(n):
            vals = {a.oid._name: a.value for a in n}
            return vals.get("commonName") or vals.get("organizationName") or n.rfc4514_string()
        try:
            sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except Exception:
            sans = []
        nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=dt.timezone.utc)
        na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=dt.timezone.utc)
        sig = c.signature_hash_algorithm.name.upper() if c.signature_hash_algorithm else "n/a"
        return dict(subject=name(c.subject), issuer=name(c.issuer), not_before=nb, not_after=na,
                    key_type=ktype, key_bits=bits, sig_hash=sig, sans=sans,
                    self_signed=c.issuer == c.subject)
    except ImportError:
        pass
    except Exception:
        return {}
    exe = shutil.which("openssl")
    if not exe:
        return {}
    try:
        out = subprocess.run([exe, "x509", "-inform", "DER", "-noout", "-text"], input=der,
                             capture_output=True, timeout=10).stdout.decode("utf-8", "replace")
    except Exception:
        return {}
    d = {}
    m = re.search(r"Public Key Algorithm: (\S+)", out)
    b = re.search(r"Public-Key: \((\d+) bit\)", out)
    if m:
        d["key_type"] = {"rsaEncryption": "RSA", "id-ecPublicKey": "ECDSA"}.get(m.group(1), m.group(1))
        d["key_bits"] = int(b.group(1)) if b else 0
    s = re.search(r"Signature Algorithm: (\S+)", out)
    if s:
        d["sig_hash"] = "SHA1" if "sha1" in s.group(1).lower() else re.sub(r".*?(sha\d+).*", r"\1", s.group(1), flags=re.I).upper()
    for k, pat in (("issuer", r"Issuer:.*?CN ?= ?([^,\n]+)"), ("subject", r"Subject:.*?CN ?= ?([^,\n]+)")):
        mm = re.search(pat, out)
        if mm:
            d[k] = mm.group(1).strip()
    for k, pat in (("not_before", r"Not Before: (.+)"), ("not_after", r"Not After : (.+)")):
        mm = re.search(pat, out)
        if mm:
            try:
                d[k] = dt.datetime.strptime(mm.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            except ValueError:
                pass
    d["sans"] = re.findall(r"DNS:([^,\s]+)", out)
    d["self_signed"] = d.get("issuer") == d.get("subject")
    return d


def check_certificate(ctx):
    host = ctx.connect or ctx.domain
    verify_error, chain_len = None, None
    der = None
    try:
        c = ssl.create_default_context()
        with socket.create_connection((host, ctx.https_port), timeout=ctx.timeout) as s:
            with c.wrap_socket(s, server_hostname=ctx.domain) as t:
                der = t.getpeercert(binary_form=True)
                if hasattr(t, "get_verified_chain"):
                    chain_len = len(t.get_verified_chain())
    except ssl.SSLCertVerificationError as e:
        verify_error = e.verify_message or str(e)
    except Exception as e:
        ctx.not_checked.append("Certificate: could not connect (%s)." % e.__class__.__name__)
        return
    if der is None:
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, ctx.https_port), timeout=ctx.timeout) as s:
                with c.wrap_socket(s, server_hostname=ctx.domain) as t:
                    der = t.getpeercert(binary_form=True)
                    if hasattr(t, "get_unverified_chain"):
                        chain_len = len(t.get_unverified_chain())
        except Exception:
            pass
    d = _cert_details(der) if der else {}
    d["verify_error"], d["chain_len"] = verify_error, chain_len
    ctx.facts["cert"] = d
    now = dt.datetime.now(dt.timezone.utc)
    if verify_error:
        sev = "Critical"
        if "expired" in verify_error:
            title = "Certificate has expired"
        elif "hostname" in verify_error.lower() or "mismatch" in verify_error.lower():
            title = "Certificate does not match the domain name"
        elif "self" in verify_error.lower():
            title = "Certificate is self-signed (not trusted by browsers)"
        elif "issuer" in verify_error.lower():
            title, sev = "Certificate chain is incomplete or untrusted", "High"
        else:
            title = "Certificate is not trusted"
        ctx.add(sev, "Certificate", title, "Browser-equivalent validation failed: %s." % verify_error,
                "Issue a certificate from a public CA (Let's Encrypt is free) covering every hostname, "
                "and serve the full chain (leaf + intermediates).",
                "certbot --nginx -d %s -d www.%s" % (ctx.domain, ctx.domain), key="certtrust")
    na = d.get("not_after")
    if na and na > now:
        days = (na - now).days
        d["days_left"] = days
        if days < 14:
            ctx.add("High", "Certificate", "Certificate expires in %d days" % days,
                    "Valid until %s." % na.strftime("%d %b %Y"),
                    "Renew now and automate renewal (certbot/ACME or your host's auto-SSL).",
                    "systemctl list-timers | grep certbot   # confirm auto-renewal is scheduled", key="certexp")
        elif days < 30:
            ctx.add("Medium", "Certificate", "Certificate expires in %d days" % days,
                    "Valid until %s." % na.strftime("%d %b %Y"),
                    "Renew soon and confirm automated renewal is in place.",
                    "systemctl list-timers | grep certbot   # confirm auto-renewal is scheduled", key="certexp")
    kt, kb = d.get("key_type", ""), d.get("key_bits", 0)
    if kt == "RSA" and kb and kb < 2048:
        ctx.add("High", "Certificate", "Weak RSA key (%d bits)" % kb, "Below the 2048-bit minimum.",
                "Reissue with an ECDSA P-256 or RSA 2048+ key.", key="certkey")
    if d.get("sig_hash") in ("SHA1", "MD5"):
        ctx.add("High", "Certificate", "Weak certificate signature (%s)" % d["sig_hash"], "Deprecated hash.",
                "Reissue the certificate (any current CA issues SHA-256).", key="certsig")


# --- HTTP -------------------------------------------------------------------

def _http_get(ctx, https, path="/"):
    host = ctx.connect or ctx.domain
    try:
        if https:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, ctx.https_port, timeout=ctx.timeout, context=c)
        else:
            conn = http.client.HTTPConnection(host, ctx.http_port, timeout=ctx.timeout)
        conn.request("GET", path, headers={"Host": ctx.domain, "User-Agent": "QuantumSafeCheck-Report/2.0"})
        r = conn.getresponse()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, hdrs
    except Exception:
        return None, {}


def check_http(ctx):
    st, h = _http_get(ctx, False)
    if st is None:
        ctx.facts["http_redirect"] = "no plain-HTTP listener"
    else:
        loc = h.get("location", "")
        ok = st in (301, 302, 307, 308) and loc.lower().startswith("https://")
        ctx.facts["http_redirect"] = "%d -> %s" % (st, loc) if loc else str(st)
        if not ok:
            ctx.add("Medium", "Web security", "HTTP is not redirected to HTTPS",
                    "http://%s/ answered %d without redirecting to HTTPS." % (ctx.domain, st),
                    "Permanently redirect all plain-HTTP requests to HTTPS.",
                    "nginx:   server { listen 80; server_name %s www.%s; return 301 https://$host$request_uri; }" % (ctx.domain, ctx.domain),
                    key="redirect")
    st, h = _http_get(ctx, True)
    if st is None:
        ctx.not_checked.append("Security headers: the HTTPS page could not be fetched.")
        return
    ctx.facts["headers"] = h
    hsts = h.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts)
    if not hsts:
        ctx.add("Medium", "Web security", "HSTS not enabled",
                "No Strict-Transport-Security header; first visits can be downgraded to HTTP.",
                "Send HSTS with at least a 6-month max-age once HTTPS works on all subdomains.",
                'nginx:   add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
                'Apache:  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
                key="hsts")
    elif m and int(m.group(1)) < 15552000:
        ctx.add("Low", "Web security", "HSTS max-age is short",
                "max-age=%s (under 6 months)." % m.group(1), "Raise max-age to 31536000 (1 year).", key="hsts")
    missing = [n for n, k in (("Content-Security-Policy", "content-security-policy"),
                              ("X-Content-Type-Options", "x-content-type-options"),
                              ("Referrer-Policy", "referrer-policy")) if k not in h]
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.insert(0, "X-Frame-Options")
    if missing:
        ctx.add("Low" if len(missing) < 3 else "Medium", "Web security", "Missing browser security headers",
                ", ".join(missing) + ". These limit clickjacking, MIME sniffing and data leakage.",
                "Add the standard headers at the web server or CDN.",
                'add_header X-Frame-Options "SAMEORIGIN" always;\nadd_header X-Content-Type-Options "nosniff" always;\n'
                'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
                "add_header Content-Security-Policy \"frame-ancestors 'self'; upgrade-insecure-requests\" always;",
                key="headers")
    disclosed = [v for v in (h.get("server", ""), h.get("x-powered-by", ""), h.get("x-aspnet-version", ""))
                 if re.search(r"\d", v)]
    if disclosed:
        ctx.add("Low", "Information disclosure", "Software versions disclosed in HTTP headers",
                "; ".join(disclosed) + ". Helps attackers target known vulnerabilities.",
                "Hide version numbers and keep the stack patched.",
                "nginx:   server_tokens off;\nApache:  ServerTokens Prod  /  ServerSignature Off\nPHP:     expose_php = Off",
                key="disclosure")


# --- Email and DNS ------------------------------------------------------------

PROVIDERS = [(r"google\.com|googlemail\.com", "Google Workspace"), (r"outlook\.com", "Microsoft 365"),
             (r"zoho\.", "Zoho Mail"), (r"secureserver\.net", "GoDaddy"), (r"titan\.email", "Titan Mail"),
             (r"hostinger", "Hostinger"), (r"mimecast", "Mimecast"), (r"pphosted|proofpoint", "Proofpoint"),
             (r"rediffmail", "Rediffmail Pro")]
DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "zoho", "zmail", "s1", "s2",
                  "dkim", "mail", "smtp", "mxvault", "titan"]


def check_email_dns(ctx):
    d = ctx.domain
    mx, _, st = dns(ctx, d, "MX")
    if mx is None:
        ctx.not_checked.append("DNS: the DNS-over-HTTPS resolver could not be reached, so email and DNS checks were skipped.")
        return
    hosts = []
    for rec in mx:
        parts = rec.split()
        if len(parts) == 2:
            hosts.append((int(parts[0]), parts[1].rstrip(".").lower()))
    hosts = [h for _p, h in sorted(hosts)]
    ctx.facts["mx"] = hosts
    prov = next((n for pat, n in PROVIDERS if any(re.search(pat, h) for h in hosts)), "")
    ctx.facts["mail_provider"] = prov or ("self-hosted / other" if hosts else "none")

    txt, _, _ = dns(ctx, d, "TXT")
    spf = [t for t in (txt_join(x) for x in (txt or [])) if t.lower().startswith("v=spf1")]
    ctx.facts["spf"] = spf
    if not spf:
        ctx.add("High", "Email security", "No SPF record",
                "Anyone can send email that claims to be from @%s." % d,
                "Publish an SPF record listing the services allowed to send your mail.",
                'TXT  %s  "v=spf1 %s-all"' % (d, {"Google Workspace": "include:_spf.google.com ",
                                                 "Microsoft 365": "include:spf.protection.outlook.com ",
                                                 "Zoho Mail": "include:zoho.in "}.get(prov, "mx ")), key="spf")
    elif len(spf) > 1:
        ctx.add("Medium", "Email security", "Multiple SPF records", "%d records found; SPF then fails." % len(spf),
                "Merge into a single v=spf1 record.", key="spf")
    else:
        s = spf[0]
        if re.search(r"\+all\b", s) or s.strip().endswith(" all"):
            ctx.add("High", "Email security", "SPF allows any sender (+all)", s, "End the record with -all or ~all.", key="spf")
        elif "?all" in s:
            ctx.add("Medium", "Email security", "SPF is neutral (?all)", s, "End the record with ~all or -all.", key="spf")

    dm, _, _ = dns(ctx, "_dmarc." + d, "TXT")
    dmarc = [t for t in (txt_join(x) for x in (dm or [])) if t.lower().startswith("v=dmarc1")]
    ctx.facts["dmarc"] = dmarc
    dm_snip = 'TXT  _dmarc.%s  "v=DMARC1; p=quarantine; rua=mailto:dmarc@%s; adkim=s; aspf=s"' % (d, d)
    if not dmarc:
        ctx.add("High", "Email security", "No DMARC policy",
                "Receivers have no instruction to reject mail spoofing @%s; invoice and payment fraud risk." % d,
                "Publish a DMARC record. Start with p=none to collect reports, then move to p=quarantine and p=reject.",
                dm_snip.replace("p=quarantine", "p=none"), key="dmarc")
    else:
        p = re.search(r"\bp=(\w+)", dmarc[0])
        pol = (p.group(1) if p else "none").lower()
        ctx.facts["dmarc_policy"] = pol
        if pol == "none":
            ctx.add("Medium", "Email security", "DMARC is in monitoring mode only (p=none)", dmarc[0],
                    "After reviewing reports, move to p=quarantine and then p=reject.", dm_snip, key="dmarc")

    found = []
    if hosts:
        for sel in DKIM_SELECTORS:
            a, _, _ = dns(ctx, "%s._domainkey.%s" % (sel, d), "TXT")
            if a and any("p=" in txt_join(x) for x in a):
                found.append(sel)
    ctx.facts["dkim"] = found
    if hosts and not found:
        ctx.add("Info", "Email security", "DKIM not found under common selectors",
                "Checked %d common selectors; DKIM may still exist under a custom one." % len(DKIM_SELECTORS),
                "Confirm DKIM signing is enabled in your mail provider's admin console.", key="dkim")

    sts, _, _ = dns(ctx, "_mta-sts." + d, "TXT")
    rpt, _, _ = dns(ctx, "_smtp._tls." + d, "TXT")
    ctx.facts["mta_sts"] = bool(sts)
    ctx.facts["tls_rpt"] = bool(rpt)
    if hosts and not sts:
        ctx.add("Low", "Email security", "MTA-STS not configured",
                "Mail sent to you can be downgraded to unencrypted by a network attacker.",
                "Publish an MTA-STS policy (start in 'testing' mode) and a TLS-RPT record.",
                'TXT  _mta-sts.%s  "v=STSv1; id=20260101"\nTXT  _smtp._tls.%s  "v=TLSRPTv1; rua=mailto:tls-reports@%s"\n'
                "https://mta-sts.%s/.well-known/mta-sts.txt:\n  version: STSv1\n  mode: testing\n  mx: %s\n  max_age: 86400"
                % (d, d, d, d, hosts[0] if hosts else "mx.example.com"), key="mtasts")

    if not hosts:
        ctx.add("Medium", "Email security", "Domain has no mail server but no anti-spoofing records",
                "No MX record. Domains that send no mail should say so, or they can be spoofed.",
                "Publish a null SPF and a reject DMARC policy.",
                'TXT  %s  "v=spf1 -all"\nTXT  _dmarc.%s  "v=DMARC1; p=reject"' % (d, d), key="nullmx") \
            if not spf or not dmarc else None

    caa, _, _ = dns(ctx, d, "CAA")
    ctx.facts["caa"] = caa or []
    if caa is not None and not caa:
        ctx.add("Low", "DNS integrity", "No CAA record",
                "Any certificate authority may issue certificates for %s." % d,
                "Publish CAA records naming only the CAs you use.",
                'CAA  %s  0 issue "letsencrypt.org"\nCAA  %s  0 iodef "mailto:security@%s"' % (d, d, d), key="caa")

    ds, _, _ = dns(ctx, d, "DS")
    _a, ad, _ = dns(ctx, d, "A")
    ctx.facts["dnssec"] = bool(ds) or ad
    if not ctx.facts["dnssec"]:
        ctx.add("Low", "DNS integrity", "DNSSEC not enabled",
                "DNS answers for %s are not signed, so they can be forged in transit." % d,
                "Enable DNSSEC at your DNS host and add the DS record at your registrar (one click on most providers).",
                key="dnssec")


def check_mail_server(ctx):
    hosts = ctx.facts.get("mx") or []
    target = ctx.mail_host or (hosts[0] if hosts else None)
    if not target:
        return
    try:
        r = qc.probe(target, ctx.smtp_port, [qc.GROUP_X25519MLKEM768, qc.GROUP_X25519, qc.GROUP_SECP256R1],
                     [qc.GROUP_X25519MLKEM768, qc.GROUP_X25519], starttls=True, timeout=ctx.timeout,
                     connect_host=ctx.connect if ctx.mail_host else None)
    except qc.ProbeError as e:
        if "STARTTLS" in str(e):
            ctx.add("High", "Email security", "Mail server does not offer encryption (STARTTLS)",
                    "%s: %s." % (target, e), "Enable STARTTLS with a valid certificate on the mail server.", key="starttls")
        else:
            ctx.not_checked.append("Mail server %s: %s." % (target, e))
        return
    except OSError:
        ctx.not_checked.append("Mail server %s: port 25 was not reachable from the scanning location "
                               "(commonly blocked by ISPs and cloud networks)." % target)
        return
    ver = qc.VERSION_NAMES.get(r["version"], "?")
    grp = qc.GROUP_NAMES.get(r["group"], "classic") if r["group"] else "classic"
    ctx.facts["mail_tls"] = "%s, %s" % (ver, grp)
    if r["version"] != qc.TLS13:
        ctx.add("Medium", "Email security", "Mail server uses %s" % ver, "%s via STARTTLS." % target,
                "Enable TLS 1.3 on the mail server (or ask your provider).", key="mailtls")
    elif r["group"] not in qc.PQ_GROUPS:
        ctx.add("Low", "Quantum readiness", "Mail server key exchange is not quantum-safe",
                "%s negotiated %s." % (target, grp),
                "Ask your mail provider for X25519MLKEM768 support, or upgrade self-hosted Postfix/Exim to OpenSSL 3.5+.",
                key="mailpq")


# --- Scoring and narrative ------------------------------------------------------

AREAS = ["Transport encryption", "Quantum readiness", "Certificate", "Web security",
         "Email security", "DNS integrity", "Information disclosure"]


def score(findings):
    pts = 100 - sum(SEV_PENALTY[f["sev"]] for f in findings)
    pts = int(round(max(0, pts)))
    if any(f["sev"] == "Critical" for f in findings):
        pts = min(pts, 49)
    grade = "A" if pts >= 90 else "B" if pts >= 75 else "C" if pts >= 60 else "D" if pts >= 45 else "F"
    return pts, grade


def area_status(ctx, area):
    fs = [f for f in ctx.findings if f["area"] == area and f["sev"] != "Info"]
    if not fs:
        checked = {"Transport encryption": "tls_versions", "Quantum readiness": "pq", "Certificate": "cert",
                   "Web security": "headers", "Email security": "spf", "DNS integrity": "caa",
                   "Information disclosure": "headers"}[area]
        return ("Good", "ok") if checked in ctx.facts else ("Not checked", "na")
    worst = min(SEV_ORDER.index(f["sev"]) for f in fs)
    return ("Action needed", "bad") if worst <= 1 else ("Improve", "warn")


def summary_text(ctx, grade, qgrade):
    n = {s: sum(1 for f in ctx.findings if f["sev"] == s) for s in SEV_ORDER}
    top = sorted([f for f in ctx.findings if f["sev"] in ("Critical", "High")], key=lambda f: SEV_ORDER.index(f["sev"]))
    q = {"GREEN": "already uses quantum-safe (hybrid post-quantum) encryption for website visitors",
         "AMBER": "uses modern encryption but is not yet quantum-safe, so traffic recorded today could be decrypted "
                  "once large quantum computers exist (\"harvest now, decrypt later\")",
         "RED": "relies on outdated encryption and is not quantum-safe",
         "UNKNOWN": "could not be assessed for quantum readiness"}[qgrade]
    parts = ["This assessment reviewed the internet-facing security of %s: its website encryption, certificate, "
             "browser security settings, email authentication and DNS. Overall the domain scores grade %s. "
             "The website %s." % (ctx.domain, grade, q)]
    if top:
        parts.append("The most important issues are: " + "; ".join(f["title"][0].lower() + f["title"][1:] for f in top[:4]) + ".")
    else:
        parts.append("No critical or high-severity issues were found.")
    parts.append("In total we recorded %d high-or-critical, %d medium and %d low-severity findings. Most fixes are "
                 "configuration changes your web host or IT provider can make in under a day; the prioritised plan "
                 "on page 3 lists them in order with ready-to-use settings." % (n["Critical"] + n["High"], n["Medium"], n["Low"]))
    parts.append("Reasonable security safeguards for personal data are also an obligation under India's Digital "
                 "Personal Data Protection Act, 2023; these fixes directly support that.")
    return " ".join(parts)


ROADMAP = [
    ("Now (0-30 days)", "Fix the high-severity items on this report. Enable hybrid post-quantum key exchange "
     "(X25519MLKEM768) on the website, which protects recorded traffic against future decryption at no cost to compatibility."),
    ("Next quarter", "Make an inventory of where your business uses encryption: website, email, VPN, remote access, "
     "payment and booking systems, backups. Ask each vendor for their post-quantum timeline in writing."),
    ("6-12 months", "Retire anything that cannot use TLS 1.3. Prefer vendors and hosts that already support ML-KEM. "
     "Keep certificates short-lived and renewal automated, so switching algorithms later is routine."),
    ("2027-2030", "Adopt post-quantum certificates (ML-DSA) once public certificate authorities and browsers support "
     "them. NIST guidance (IR 8547) deprecates classic RSA and elliptic-curve key exchange from 2030 and disallows it from 2035."),
]


# --- HTML rendering ---------------------------------------------------------------

CSS = """
@page { size: A4; margin: 13mm 14mm 15mm;
  @bottom-left { content: "FOOTER_LEFT"; font: 7.5pt Helvetica, Arial, sans-serif; color: #8a96a3; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 7.5pt Helvetica, Arial, sans-serif; color: #8a96a3; } }
* { box-sizing: border-box; }
body { font: 9.6pt/1.45 "Helvetica Neue", Helvetica, Arial, sans-serif; color: #1d232b; margin: 0; }
h1 { font-size: 19pt; margin: 0; letter-spacing: -.01em; }
h2 { font-size: 12pt; margin: 14px 0 6px; color: #12344d; border-bottom: 1.5px solid #12344d; padding-bottom: 3px; }
h3 { font-size: 10pt; margin: 10px 0 4px; }
.page { page-break-after: always; }
.page:last-child { page-break-after: auto; }
.band { background: #12344d; color: #fff; padding: 14px 16px; border-radius: 4px; display: flex; justify-content: space-between; align-items: flex-end; }
.band .brand { font-size: 8.5pt; letter-spacing: .12em; text-transform: uppercase; opacity: .85; }
.band .meta { text-align: right; font-size: 8.5pt; opacity: .9; }
.tiles { display: grid; grid-template-columns: 1.1fr 1.1fr 1.6fr; gap: 10px; margin: 10px 0 4px; }
.tile { border: 1px solid #d5dbe2; border-radius: 4px; padding: 10px 12px; }
.tile .lbl { font-size: 7.8pt; text-transform: uppercase; letter-spacing: .08em; color: #5a6675; }
.tile .val { font-size: 26pt; font-weight: 700; line-height: 1.1; }
.tile .sub { font-size: 8.5pt; color: #5a6675; }
.g-A, .g-B, .q-GREEN { color: #1e7a46; } .g-C, .q-AMBER { color: #b86a00; } .g-D, .g-F, .q-RED { color: #b3261e; } .q-UNKNOWN { color: #5a6675; }
.counts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px; margin-top: 4px; }
.counts div { text-align: center; border-radius: 3px; padding: 4px 0; font-size: 8pt; }
.counts b { display: block; font-size: 13pt; }
table { width: 100%; border-collapse: collapse; font-size: 8.8pt; }
th { text-align: left; background: #eef2f6; color: #12344d; font-weight: 600; padding: 5px 6px; border-bottom: 1px solid #c9d2dc; }
td { padding: 5px 6px; border-bottom: 1px solid #e3e8ee; vertical-align: top; }
.sev { display: inline-block; min-width: 54px; text-align: center; border-radius: 3px; padding: 1px 5px; font-size: 7.8pt; font-weight: 700; color: #fff; }
.Critical { background: #7f1d1d; } .High { background: #b3261e; } .Medium { background: #c77700; } .Low { background: #4f6b8a; } .Info { background: #8a96a3; }
.st { font-weight: 600; } .st.ok { color: #1e7a46; } .st.warn { color: #b86a00; } .st.bad { color: #b3261e; } .st.na { color: #8a96a3; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.kv td:first-child { color: #5a6675; width: 38%; }
.fix { border-left: 3px solid #12344d; padding: 2px 0 2px 10px; margin: 6px 0; page-break-inside: avoid; font-size: 9pt; }
.rest { margin: 3px 0 0; padding-left: 16px; } .rest li { margin-bottom: 2px; }
code { font: 7.6pt Menlo, Consolas, monospace; background: #f4f6f8; padding: 0 3px; word-break: break-all; }
.fix .t { font-weight: 700; }
pre { background: #f4f6f8; border: 1px solid #e1e6eb; border-radius: 3px; padding: 5px 7px; font: 7.6pt/1.35 Menlo, Consolas, monospace; white-space: pre-wrap; word-break: break-all; margin: 4px 0 0; }
.road { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
.road div { font-size: 8pt; line-height: 1.38; border-top: 2px solid #12344d; padding-top: 4px; } .road b { color: #12344d; display: block; }
.small { font-size: 8pt; color: #5a6675; }
.findings td { padding: 3px 5px; font-size: 8.2pt; line-height: 1.32; }
.findings td:nth-child(4) { width: 31%; } .findings td:nth-child(3) { width: 13%; } .findings td:nth-child(5) { width: 42%; }
.kv td { padding: 3px 6px; font-size: 8.2pt; }
"""


def e(s):
    return html.escape(str(s if s is not None else ""))


def render_html(ctx, business, ref, sample_note=""):
    pts, grade = score(ctx.findings)
    pq = ctx.facts.get("pq") or {}
    qgrade = pq.get("grade", "UNKNOWN")
    qlabel = {"GREEN": "Green", "AMBER": "Amber", "RED": "Red", "UNKNOWN": "Not assessed"}[qgrade]
    qsub = {"GREEN": "Quantum-safe key exchange in use", "AMBER": "Modern, but not quantum-safe yet",
            "RED": "Outdated encryption", "UNKNOWN": "Could not be assessed"}[qgrade]
    today = dt.datetime.now(dt.timezone.utc)
    findings = sorted(ctx.findings, key=lambda f: (SEV_ORDER.index(f["sev"]), AREAS.index(f["area"]) if f["area"] in AREAS else 9))
    counts = {s: sum(1 for f in findings if f["sev"] == s) for s in SEV_ORDER}
    foot = ""

    # Page 1
    p1 = ['<div class="page">', foot,
          '<div class="band"><div><div class="brand">%s</div><h1>Security &amp; Quantum-Readiness Assessment</h1>'
          '<div>%s</div></div><div class="meta">%s<br>%s<br>Ref %s</div></div>' % (
              BRAND, e(business or ctx.domain), e(ctx.domain), today.strftime("%d %B %Y"), e(ref))]
    if sample_note:
        p1.append('<p class="small" style="margin:6px 0 0"><b>Sample report.</b> %s</p>' % e(sample_note))
    p1.append('<div class="tiles"><div class="tile"><div class="lbl">Overall security grade</div>'
              '<div class="val g-%s">%s</div><div class="sub">Score %d / 100</div></div>' % (grade, grade, pts))
    p1.append('<div class="tile"><div class="lbl">Quantum readiness</div><div class="val q-%s">%s</div>'
              '<div class="sub">%s</div></div>' % (qgrade, qlabel, qsub))
    p1.append('<div class="tile"><div class="lbl">Findings by severity</div><div class="counts">%s</div></div></div>' % "".join(
        '<div class="%s" style="color:#fff"><b>%d</b>%s</div>' % (s, counts[s] + (counts["Critical"] if s == "High" else 0),
                                                                 "Critical/High" if s == "High" else s)
        for s in ("High", "Medium", "Low", "Info")))
    p1.append("<h2>Executive summary</h2><p>%s</p>" % e(summary_text(ctx, grade, qgrade)))
    p1.append("<h2>Scorecard</h2><table class='kv'><tr><th>Area</th><th>Status</th><th>What we looked at</th></tr>")
    looked = {"Transport encryption": "TLS versions, cipher suites, forward secrecy",
              "Quantum readiness": "Hybrid post-quantum key exchange (X25519MLKEM768), website and mail",
              "Certificate": "Trust chain, hostname, expiry, key strength, signature",
              "Web security": "HTTPS redirect, HSTS, browser security headers",
              "Email security": "SPF, DMARC, DKIM, MTA-STS, TLS-RPT, mail server encryption",
              "DNS integrity": "DNSSEC, CAA (which CAs may issue certificates)",
              "Information disclosure": "Software versions exposed in HTTP headers"}
    for a in AREAS:
        st, cls = area_status(ctx, a)
        p1.append('<tr><td>%s</td><td class="st %s">%s</td><td>%s</td></tr>' % (a, cls, st, looked[a]))
    p1.append("</table>")
    p1.append('<h2>Why quantum readiness matters</h2><p>Encrypted traffic can be recorded today and stored until '
              'quantum computers can break the classic key exchange that protects it ("harvest now, decrypt later"). '
              'Patient records, legal files and contracts keep their value for years, so they are exposed today. Hybrid '
              'post-quantum key exchange (NIST ML-KEM, FIPS 203) closes this gap, and all major browsers already use it '
              'when a server offers it.</p></div>')

    p1_scope = []
    p1_scope.append("<h2>Scope and method</h2><p class=\"small\" style=\"margin:0\">External, non-intrusive assessment of %s "
              "performed on %s from the public internet using only standard requests: TLS handshakes (abandoned "
              "before any data exchange), ordinary HTTPS page requests and public DNS lookups. No login, scanning of "
              "ports beyond 80/443/25, exploitation or load testing was performed. Internal systems, application code "
              "and staff practices are out of scope.</p>" % (e(ctx.domain), today.strftime("%d %B %Y %H:%M UTC")))
    if ctx.not_checked:
        p1_scope.append('<p class="small"><b>Not checked:</b> %s</p>' % e(" ".join(ctx.not_checked)))
    p1[-1] = p1[-1][:-len('</div>')] + ''.join(p1_scope) + '</div>'

    # Page 2
    p2 = ['<div class="page">', foot, "<h2>Findings</h2>",
          '<table class="findings"><tr><th>#</th><th>Severity</th><th>Area</th><th>Finding</th><th>Evidence</th></tr>']
    for i, f in enumerate(findings, 1):
        p2.append('<tr><td>%d</td><td><span class="sev %s">%s</span></td><td>%s</td><td><b>%s</b></td><td>%s</td></tr>' % (
            i, f["sev"], f["sev"], e(f["area"]), e(f["title"]), e(f["evidence"])))
    if not findings:
        p2.append('<tr><td colspan="5">No issues found.</td></tr>')
    p2.append("</table>")
    v = ctx.facts.get("tls_versions", {})
    suites = ctx.facts.get("suites", {})
    cert = ctx.facts.get("cert", {})
    ver_txt = ", ".join("%s %s" % (k, "on" if v.get(k) else "off") for k in ("TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0")) if v else "not assessed"
    suite_txt = "; ".join("%s: %d" % (k, len(x)) for k, x in suites.items()) or "n/a"
    na = cert.get("not_after")
    p2.append('<h2>Technical detail</h2><div class="two"><table class="kv">'
              "<tr><th colspan=2>Website %s</th></tr>" % e(ctx.domain))
    rows = [("Protocols", ver_txt), ("Cipher suites accepted", suite_txt),
            ("Key exchange", pq.get("group") or "n/a"),
            ("Quantum-safe option", "preferred" if pq.get("pq_default") else "supported, not preferred" if pq.get("pq_supported") else "not offered"),
            ("Server software", pq.get("software") or (ctx.facts.get("headers") or {}).get("server", "") or "not disclosed"),
            ("HTTP to HTTPS", ctx.facts.get("http_redirect", "n/a")),
            ("HSTS", (ctx.facts.get("headers") or {}).get("strict-transport-security", "not set"))]
    for k, val in rows:
        p2.append("<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(val)))
    p2.append('</table><table class="kv"><tr><th colspan=2>Certificate and email</th></tr>')
    rows = [("Issuer", cert.get("issuer", "n/a")),
            ("Key", "%s %s" % (cert.get("key_type", "n/a"), ("%d-bit" % cert["key_bits"]) if cert.get("key_bits") else "")),
            ("Signature hash", cert.get("sig_hash", "n/a")),
            ("Valid until", na.strftime("%d %b %Y") + (" (%d days)" % cert["days_left"] if "days_left" in cert else "") if na else "n/a"),
            ("Trusted by browsers", "no: " + cert["verify_error"] if cert.get("verify_error") else ("yes" if cert else "n/a")),
            ("Mail provider", ctx.facts.get("mail_provider", "n/a")),
            ("SPF / DMARC", "%s / %s" % ("present" if ctx.facts.get("spf") else "missing",
                                        ("p=" + ctx.facts["dmarc_policy"]) if ctx.facts.get("dmarc_policy") else "missing")),
            ("DKIM selectors found", ", ".join(ctx.facts.get("dkim", [])) or "none found"),
            ("MTA-STS / TLS-RPT", "%s / %s" % ("yes" if ctx.facts.get("mta_sts") else "no", "yes" if ctx.facts.get("tls_rpt") else "no")),
            ("Mail server TLS", ctx.facts.get("mail_tls", "not reachable")),
            ("DNSSEC / CAA", "%s / %s" % ("yes" if ctx.facts.get("dnssec") else "no", "yes" if ctx.facts.get("caa") else "no"))]
    for k, val in rows:
        p2.append("<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(val)))
    p2.append("</table></div></div>")

    # Page 3
    p3 = ['<div class="page">', foot, "<h2>Prioritised remediation plan</h2>"]
    seen, n, rest = set(), 0, []
    for f in findings:
        if f["sev"] == "Info" and f["key"] != "dkim" or not f["fix"] or f["key"] in seen:
            continue
        seen.add(f["key"])
        n += 1
        if n > 5:
            rest.append(f)
            continue
        when = {"Critical": "Immediately", "High": "This week", "Medium": "This month", "Low": "Next quarter",
                "Info": "When convenient"}[f["sev"]]
        p3.append('<div class="fix"><span class="t">%d. %s</span> <span class="sev %s">%s</span> '
                  '<span class="small">%s</span><div>%s</div>%s</div>' % (
                      n, e(f["title"]), f["sev"], f["sev"], when, e(f["fix"]),
                      "<pre>%s</pre>" % e(f["snippet"]) if f["snippet"] else ""))
    if rest:
        p3.append('<div class="fix"><span class="t">Also recommended</span><ul class="rest">%s</ul></div>' % "".join(
            "<li><b>%s</b> (%s). %s</li>" % (e(f["title"]), f["sev"], e(f["fix"]))
            for f in rest))
    if n == 0:
        p3.append("<p>No changes required. Keep certificates auto-renewing and re-check quarterly.</p>")
    p3.append("<h2>Quantum-readiness roadmap</h2><div class=\"road\">")
    for t, d in ROADMAP:
        p3.append("<div><b>%s</b>%s</div>" % (e(t), e(d)))
    p3.append("</div>")
    p3.append('<p class="small">Benchmarks: NIST SP 800-52 Rev. 2, NIST FIPS 203 (ML-KEM), NIST IR 8547, Mozilla TLS '
              'guidelines, RFC 7489 (DMARC), RFC 8461 (MTA-STS), RFC 8996. Prepared by %s. We recommend a re-check after '
              'fixes are applied and every quarter.</p></div>' % BRAND)

    footer_left = ("%s  |  Confidential  |  Prepared for %s  |  Ref %s" % (BRAND, re.sub(r"[\x00-\x1f]", " ", business or ctx.domain), ref)).replace('"', "'")
    css = CSS.replace("FOOTER_LEFT", footer_left.replace("\\", ""))
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s - %s</title><style>%s</style></head><body>%s</body></html>"
            % (BRAND, e(ctx.domain), css, "\n".join(p1 + p2 + p3)))


# --- PDF ---------------------------------------------------------------------

def find_browser():
    cands = [os.environ.get("CHROME_PATH", "")]
    cands += [shutil.which(n) or "" for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
                                                "chrome", "msedge", "microsoft-edge")]
    cands += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
              "/Applications/Chromium.app/Contents/MacOS/Chromium",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
    cands += sorted(glob.glob("/opt/pw-browsers/chromium-*/chrome-linux*/chrome"))
    return next((c for c in cands if c and os.path.isfile(c)), None)


def pdf_pages(path):
    with open(path, "rb") as f:
        return len(re.findall(rb"/Type\s*/Page(?![s\w])", f.read()))


def write_pdf(html_text, out_pdf, target_pages=3):
    """Print to PDF with headless Chrome/Edge. If the report runs past
    target_pages, shrink it slightly (down to 85%) and print again."""
    exe = find_browser()
    tmpdir = tempfile.mkdtemp()
    src = os.path.join(tmpdir, "report.html")
    for zoom in (1.0, 0.95, 0.9, 0.85):
        page = html_text.replace("</style>", "body { zoom: %s; }</style>" % zoom, 1) if zoom < 1 else html_text
        with open(src, "w", encoding="utf-8") as f:
            f.write(page)
        if not exe:
            return None, src
        cmd = [exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
               "--user-data-dir=" + os.path.join(tmpdir, "profile"),
               "--print-to-pdf=" + os.path.abspath(out_pdf), "file://" + os.path.abspath(src).replace("\\", "/")]
        try:
            subprocess.run(cmd, capture_output=True, timeout=90)
        except Exception:
            return None, src
        if not os.path.exists(out_pdf):
            return None, src
        if pdf_pages(out_pdf) <= target_pages:
            break
    return out_pdf, src


# --- Main --------------------------------------------------------------------

def run(ctx):
    if check_tls(ctx):
        check_certificate(ctx)
        check_http(ctx)
        check_quantum(ctx)
    check_email_dns(ctx)
    check_mail_server(ctx)
    return ctx


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate the full Quantum-Safe Check security report (PDF).")
    ap.add_argument("domain", help="the customer's main domain, e.g. example.com")
    ap.add_argument("--business", default="", help="customer's business name for the cover")
    ap.add_argument("--out", default="", help="output PDF path (default: <domain>-report.pdf)")
    ap.add_argument("--ref", default="", help="order or reference number shown on the report")
    ap.add_argument("--html", action="store_true", help="also keep the HTML file next to the PDF")
    ap.add_argument("--json", action="store_true", help="also write the raw findings as JSON")
    ap.add_argument("--timeout", type=float, default=8.0)
    # Testing options (point the checks at a local test server).
    ap.add_argument("--connect", help=argparse.SUPPRESS)
    ap.add_argument("--https-port", type=int, default=443, help=argparse.SUPPRESS)
    ap.add_argument("--http-port", type=int, default=80, help=argparse.SUPPRESS)
    ap.add_argument("--smtp-port", type=int, default=25, help=argparse.SUPPRESS)
    ap.add_argument("--mail-host", help=argparse.SUPPRESS)
    ap.add_argument("--dns-fixture", help=argparse.SUPPRESS)
    ap.add_argument("--sample-note", default="", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    domain, _ = qc.clean_target(a.domain)
    if not domain:
        print("Not a valid domain: %s" % a.domain, file=sys.stderr)
        return 2
    ctx = Ctx(domain, a.connect, a.https_port, a.http_port, a.smtp_port, a.mail_host, a.dns_fixture, a.timeout)
    print("Assessing %s ..." % domain, file=sys.stderr)
    run(ctx)
    ref = a.ref or "QSC-%s-%s" % (dt.datetime.now().strftime("%Y%m%d"), re.sub(r"[^A-Z0-9]", "", domain.upper())[:6])
    page = render_html(ctx, a.business, ref, a.sample_note)
    out = a.out or "%s-report.pdf" % domain
    pdf, src = write_pdf(page, out)
    base = os.path.splitext(out)[0]
    if a.html or not pdf:
        shutil.copy(src, base + ".html")
    if a.json:
        with open(base + ".json", "w") as f:
            json.dump({"domain": domain, "score": score(ctx.findings), "findings": ctx.findings,
                       "facts": ctx.facts, "not_checked": ctx.not_checked}, f, indent=2, default=str)
    pts, grade = score(ctx.findings)
    print("Grade %s (%d/100), %d findings." % (grade, pts, len(ctx.findings)), file=sys.stderr)
    if pdf:
        print("PDF written: %s" % pdf)
    else:
        print("No Chrome/Edge/Chromium found. Open %s in a browser and use Print > Save as PDF." % (base + ".html"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
