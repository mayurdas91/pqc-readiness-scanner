#!/usr/bin/env python3
"""
Quantum-Safe Check: "Is my business quantum-safe?"

Checks a business's website, portal and mail server and answers in plain
English with a Green / Amber / Red grade, plus a ready-to-send "fix note"
for whoever looks after the IT or hosting.

How it detects quantum-safe encryption
--------------------------------------
Most installed OpenSSL builds (3.0 - 3.4) cannot offer post-quantum key
exchange, so asking them "does this server support it?" always says no.
This tool does not depend on OpenSSL for the important part. It writes its
own TLS 1.3 ClientHello (in pure Python) that offers the hybrid group
X25519MLKEM768, exactly like current Chrome, Firefox and Safari do, and reads
which group the server picks in its reply. The handshake is then abandoned:
no keys are derived and no data is exchanged.

Standard library only. Python 3.8+.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import socket
import ssl
import struct
import sys
import urllib.request

VERSION = "2.0.0"

# --- TLS constants -----------------------------------------------------------

GROUP_X25519MLKEM768 = 0x11EC
GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_NAMES = {
    GROUP_X25519MLKEM768: "X25519MLKEM768 (hybrid post-quantum)",
    0x6399: "X25519Kyber768Draft00 (old draft post-quantum)",
    GROUP_X25519: "X25519 (classic)",
    GROUP_SECP256R1: "P-256 (classic)",
    GROUP_SECP384R1: "P-384 (classic)",
    0x001E: "X448 (classic)",
    0x0019: "P-521 (classic)",
}
PQ_GROUPS = {GROUP_X25519MLKEM768, 0x11EB, 0x11ED}  # hybrid ML-KEM groups

TLS13 = 0x0304
TLS12 = 0x0303
VERSION_NAMES = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

ALERTS = {40: "handshake_failure", 70: "protocol_version", 71: "insufficient_security",
          47: "illegal_parameter", 50: "decode_error", 80: "internal_error",
          112: "unrecognized_name", 109: "missing_extension"}

MLKEM768_EK_LEN = 1184
MLKEM768_CT_LEN = 1088


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


class ProbeError(Exception):
    pass


# --- ClientHello builder -------------------------------------------------------

def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!H", ext_type) + _u16(body)


def mlkem768_dummy_public_key() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key.

    384*k bytes of 12-bit coefficients (each < q = 3329, so it passes the
    FIPS 203 modulus check servers perform) followed by a 32-byte seed. We
    never decapsulate, so we don't need the matching private key.
    """
    q = 3329
    out = bytearray()
    rnd = os.urandom(256 * 3 * 2)
    for i in range(0, 256 * 3):
        a = int.from_bytes(rnd[2 * i:2 * i + 2], "little") % q
        if i % 2 == 0:
            prev = a
            continue
        b = a
        out += bytes([prev & 0xFF, (prev >> 8) | ((b & 0x0F) << 4), b >> 4])
    out += os.urandom(32)
    assert len(out) == MLKEM768_EK_LEN
    return bytes(out)


def _key_share_entry(group: int) -> bytes:
    if group == GROUP_X25519MLKEM768:
        data = mlkem768_dummy_public_key() + os.urandom(32)
    elif group == GROUP_X25519:
        data = os.urandom(32)
    else:
        raise ValueError("unsupported key share group")
    return struct.pack("!H", group) + _u16(data)


def build_client_hello(host: str, groups, key_share_groups, tls12_fallback=True,
                       versions=(TLS13, TLS12), suites=None) -> bytes:
    """versions: what to offer. Only TLS 1.3 uses the supported_versions extension;
    offering a single older version (e.g. (0x0301,)) sends a classic hello for it."""
    if suites is None:
        suites = [0x1301, 0x1302, 0x1303]
        if tls12_fallback:
            suites += [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D, 0x002F, 0x0035]
    suites = list(suites) + [0x00FF] if TLS13 not in versions else list(suites)
    cipher_suites = b"".join(struct.pack("!H", s) for s in suites)

    exts = b""
    if host and not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", host):
        name = host.encode("idna")
        exts += _ext(0x0000, _u16(b"\x00" + _u16(name)))                 # server_name
    exts += _ext(0x000A, _u16(b"".join(struct.pack("!H", g) for g in groups)))  # supported_groups
    exts += _ext(0x000B, _u8(b"\x00"))                                     # ec_point_formats
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
    exts += _ext(0x000D, _u16(b"".join(struct.pack("!H", s) for s in sigalgs)))  # signature_algorithms
    exts += _ext(0x0010, _u16(_u8(b"http/1.1")))                           # ALPN
    exts += _ext(0x0017, b"")                                              # extended_master_secret
    if TLS13 in versions:
        exts += _ext(0xFF01, b"\x00")                                      # renegotiation_info
        exts += _ext(0x002B, _u8(b"".join(struct.pack("!H", v) for v in versions)))  # supported_versions
        exts += _ext(0x002D, _u8(b"\x01"))                                 # psk_key_exchange_modes
        shares = b"".join(_key_share_entry(g) for g in key_share_groups)
        exts += _ext(0x0033, _u16(shares))                                 # key_share
    legacy = TLS12 if TLS13 in versions else max(versions)

    body = (struct.pack("!H", legacy) + os.urandom(32) + _u8(os.urandom(32))
            + _u16(cipher_suites) + _u8(b"\x00") + _u16(exts))
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    # Split into records of at most 16 KiB (ours is ~1.6 KiB, one record).
    return b"\x16\x03\x01" + _u16(handshake)


# --- ServerHello parser --------------------------------------------------------

def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProbeError("connection closed by server")
        buf += chunk
    return buf


def read_server_hello(sock) -> bytes:
    """Return the ServerHello handshake body, or raise ProbeError."""
    hs = b""
    while True:
        hdr = _recv_exact(sock, 5)
        ctype, _ver, length = hdr[0], hdr[1:3], struct.unpack("!H", hdr[3:5])[0]
        payload = _recv_exact(sock, length)
        if ctype == 21:  # alert
            desc = payload[1] if len(payload) > 1 else 0
            raise ProbeError("server refused: " + ALERTS.get(desc, "alert %d" % desc))
        if ctype != 22:
            raise ProbeError("unexpected TLS record type %d" % ctype)
        hs += payload
        if len(hs) >= 4:
            if hs[0] != 2:
                raise ProbeError("unexpected handshake message %d" % hs[0])
            mlen = struct.unpack("!I", b"\x00" + hs[1:4])[0]
            if len(hs) >= 4 + mlen:
                return hs[4:4 + mlen]


def parse_server_hello(body: bytes) -> dict:
    p = 0
    legacy_version = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    random = body[p:p + 32]; p += 32
    sid_len = body[p]; p += 1 + sid_len
    cipher = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    p += 1  # compression
    version, group, hrr = legacy_version, None, random == HRR_RANDOM
    if p + 2 <= len(body):
        ext_total = struct.unpack("!H", body[p:p + 2])[0]; p += 2
        end = p + ext_total
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", body[p:p + 4]); p += 4
            edata = body[p:p + elen]; p += elen
            if etype == 0x002B and elen >= 2:
                version = struct.unpack("!H", edata[:2])[0]
            elif etype == 0x0033 and elen >= 2:
                group = struct.unpack("!H", edata[:2])[0]
                if not hrr and elen >= 4:
                    klen = struct.unpack("!H", edata[2:4])[0]
                    if group == GROUP_X25519MLKEM768 and klen != MLKEM768_CT_LEN + 32:
                        raise ProbeError("malformed post-quantum key share from server")
    return {"version": version, "cipher": cipher, "group": group, "hrr": hrr}


def _open_plain(host: str, port: int, timeout: float):
    return socket.create_connection((host, port), timeout=timeout)


def _smtp_starttls(sock, timeout: float):
    f = sock.makefile("rb")

    def reply():
        lines = []
        while True:
            line = f.readline()
            if not line:
                raise ProbeError("mail server closed the connection")
            lines.append(line)
            if len(line) < 4 or line[3:4] != b"-":
                return lines

    if not reply()[0].startswith(b"220"):
        raise ProbeError("mail server did not greet us")
    sock.sendall(b"EHLO quantumcheck.invalid\r\n")
    ehlo = b"".join(reply()).upper()
    if b"STARTTLS" not in ehlo:
        raise ProbeError("mail server does not offer encryption (no STARTTLS)")
    sock.sendall(b"STARTTLS\r\n")
    if not reply()[0].startswith(b"220"):
        raise ProbeError("mail server refused STARTTLS")


def probe(host: str, port: int, groups, key_share_groups, starttls=False, timeout=8.0,
          connect_host=None, versions=(TLS13, TLS12), suites=None) -> dict:
    """host is used for SNI; connect_host (default: host) is where we connect."""
    sock = _open_plain(connect_host or host, port, timeout)
    try:
        sock.settimeout(timeout)
        if starttls:
            _smtp_starttls(sock, timeout)
        sock.sendall(build_client_hello(host, groups, key_share_groups, versions=versions, suites=suites))
        return parse_server_hello(read_server_hello(sock))
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --- Extra facts: certificate and server software ------------------------------

def cert_days_left(host: str, port: int, timeout=8.0):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                cert = t.getpeercert()
        exp = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
        return (exp - _now()).days, None
    except ssl.SSLCertVerificationError as e:
        return None, (e.verify_message or "not trusted")
    except Exception:
        return None, None


def server_software(host: str, timeout=8.0) -> str:
    try:
        req = urllib.request.Request("https://%s/" % host, method="HEAD",
                                     headers={"User-Agent": "quantumcheck/" + VERSION})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            h = r.headers
    except urllib.error.HTTPError as e:
        h = e.headers
    except Exception:
        return ""
    bits = [h.get("Server", ""), "cf-ray" if h.get("CF-RAY") else "",
            "x-amz-cf" if h.get("X-Amz-Cf-Id") else "", h.get("X-Powered-By", ""),
            "akamai" if h.get("X-Akamai-Transformed") else "", h.get("Via", "")]
    return " ".join(b for b in bits if b).strip()


def mx_lookup(domain: str, timeout=8.0):
    """MX records via DNS-over-HTTPS (stdlib has no MX resolver)."""
    url = "https://dns.google/resolve?name=%s&type=MX" % domain
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        recs = []
        for a in data.get("Answer", []):
            if a.get("type") == 15:
                pref, name = a["data"].split(None, 1)
                recs.append((int(pref), name.rstrip(".")))
        return [n for _p, n in sorted(recs)]
    except Exception:
        return []


# --- Classification ------------------------------------------------------------

GREEN, AMBER, RED, GREY = "GREEN", "AMBER", "RED", "UNKNOWN"
RANK = {GREEN: 0, GREY: 1, AMBER: 2, RED: 3}


def check_endpoint(host: str, port: int = 443, role: str = "website", timeout=8.0) -> dict:
    starttls = role == "mail" and port == 25
    res = {"host": host, "port": port, "role": role, "grade": GREY, "pq_default": False,
           "pq_supported": False, "tls_version": None, "group": None, "software": "",
           "cert_days_left": None, "cert_problem": None, "error": None}
    try:
        browser = probe(host, port,
                        [GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
                        [GROUP_X25519MLKEM768, GROUP_X25519], starttls, timeout)
    except (OSError, ProbeError) as e:
        res["error"] = _friendly_error(e)
        return res
    res["tls_version"] = VERSION_NAMES.get(browser["version"], hex(browser["version"]))
    res["group"] = GROUP_NAMES.get(browser["group"], hex(browser["group"])) if browser["group"] else None

    if browser["version"] == TLS13 and browser["group"] in PQ_GROUPS:
        res["pq_default"] = res["pq_supported"] = True
    elif browser["version"] == TLS13:
        # Does it support PQC at all, if a client offers nothing else?
        try:
            only = probe(host, port, [GROUP_X25519MLKEM768], [GROUP_X25519MLKEM768], starttls, timeout)
            res["pq_supported"] = only["version"] == TLS13 and only["group"] in PQ_GROUPS
        except (OSError, ProbeError):
            pass

    if res["pq_default"]:
        res["grade"] = GREEN
    elif browser["version"] == TLS13:
        res["grade"] = AMBER
    else:
        res["grade"] = RED

    if not starttls:
        res["cert_days_left"], res["cert_problem"] = cert_days_left(host, port, timeout)
        if role != "mail":
            res["software"] = server_software(host, timeout)
    return res


def _friendly_error(e: Exception) -> str:
    s = str(e)
    if isinstance(e, socket.gaierror):
        return "name not found (check the spelling)"
    if isinstance(e, socket.timeout) or "timed out" in s:
        return "no answer (server down, or the connection is blocked)"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused (nothing is listening there)"
    if "protocol_version" in s or "handshake_failure" in s or "insufficient_security" in s:
        return "the server only speaks old encryption versions (" + s + ")"
    return s


# --- Plain-English output ------------------------------------------------------

EXPLAINER = (
    "Criminals and spy agencies can record your encrypted internet traffic today "
    "and keep it until quantum computers are strong enough to unlock it, perhaps "
    "within the next decade. This is called \"harvest now, decrypt later\". "
    "Anything that still matters in a few years, like patient records, legal "
    "files, contracts, ID documents or passwords, is at risk even though nobody "
    "can read it today. The fix is a newer kind of encryption that quantum "
    "computers cannot break. All major browsers already use it, so it only needs "
    "to be switched on at your end, usually as a one-off settings or software "
    "update by your web host or IT person."
)

HEADLINES = {
    GREEN: "You're quantum-safe. Your connections already use the new quantum-resistant encryption.",
    AMBER: "Not yet quantum-safe, but you're close. Your encryption is modern, and turning on the "
           "quantum-safe option is usually a small update.",
    RED: "Not quantum-safe, and your encryption is out of date. This needs attention now, "
         "regardless of quantum computers.",
    GREY: "We couldn't check everything. See the details below.",
}

ROLE_LABEL = {"website": "Website", "portal": "Customer portal", "mail": "Mail server"}

ITEM_TEXT = {
    GREEN: "Quantum-safe. Visitors' browsers are using the new encryption.",
    AMBER: "Modern encryption, but not quantum-safe yet.",
    RED: "Old encryption only. Needs updating.",
}


def _hostport(r) -> str:
    default = 25 if r["role"] == "mail" else 443
    return r["host"] if r["port"] == default else "%s:%d" % (r["host"], r["port"])


def overall_grade(results) -> str:
    graded = [r["grade"] for r in results if r["grade"] != GREY]
    if not graded:
        return GREY
    return max(graded, key=lambda g: RANK[g])


def _platform(software: str) -> str:
    s = software.lower()
    for key, name in (("cloudflare", "cloudflare"), ("cf-ray", "cloudflare"), ("caddy", "caddy"),
                      ("nginx", "nginx"), ("openresty", "nginx"), ("apache", "apache"),
                      ("litespeed", "litespeed"), ("microsoft-iis", "iis"), ("x-amz-cf", "cloudfront"),
                      ("cloudfront", "cloudfront"), ("akamai", "akamai"), ("gws", "google"),
                      ("vercel", "vercel"), ("netlify", "netlify"), ("github.com", "github")):
        if key in s:
            return name
    return ""


FIX_STEPS = {
    "nginx": [
        "Upgrade the server's OpenSSL to version 3.5 or newer (for example Ubuntu 26.04 LTS, "
        "Debian 13, RHEL 10, or a current nginx package built against OpenSSL 3.5).",
        "In the nginx config, make sure TLS 1.3 is on and the hybrid group is offered first:\n"
        "      ssl_protocols TLSv1.2 TLSv1.3;\n"
        "      ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
        "Reload nginx (nginx -t && systemctl reload nginx).",
    ],
    "apache": [
        "Upgrade the server's OpenSSL to version 3.5 or newer (for example Ubuntu 26.04 LTS, "
        "Debian 13 or RHEL 10) and use a current Apache 2.4 build linked against it.",
        "In the SSL config, enable TLS 1.3 and offer the hybrid group first:\n"
        "      SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
        "      SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1",
        "Restart Apache (apachectl configtest && systemctl restart apache2).",
    ],
    "caddy": [
        "Update Caddy to version 2.10 or newer. Quantum-safe key exchange is on by default "
        "there, so no config change should be needed.",
    ],
    "litespeed": [
        "Ask your hosting provider whether their LiteSpeed/OpenLiteSpeed servers support the "
        "X25519MLKEM768 hybrid key exchange, and to enable it for this site.",
        "If they can't yet, put the site behind a CDN that already provides it "
        "(Cloudflare's free plan does).",
    ],
    "iis": [
        "Windows is adding quantum-safe TLS (ML-KEM) through system updates. Apply the latest "
        "Windows Server updates and check Microsoft's current guidance for enabling ML-KEM "
        "key exchange in TLS.",
        "Until it is available on your server, put the site behind a CDN or reverse proxy that "
        "already provides it (Cloudflare's free plan does, as does nginx with OpenSSL 3.5+).",
    ],
    "cloudfront": [
        "In the CloudFront distribution, choose the newest security policy that includes "
        "post-quantum (ML-KEM) key exchange.",
    ],
    "cloudflare": [
        "Cloudflare already offers quantum-safe encryption to visitors by default. If this "
        "check still fails, look for a setting or a non-Cloudflare record serving this name.",
    ],
    "generic": [
        "Find out what is serving the site (web host, control panel such as cPanel/Plesk, "
        "or your own server).",
        "Ask for TLS 1.3 with the hybrid post-quantum key exchange X25519MLKEM768 to be "
        "turned on. On Linux this needs OpenSSL 3.5 or newer (or a recent Caddy, or a "
        "CDN that supports it).",
        "If your host can't do this, the quickest route is to put the site behind a CDN "
        "that already provides it. Cloudflare's free plan does this automatically.",
    ],
    "mail": [
        "Ask your email provider or mail-server admin whether they support TLS 1.3 with "
        "X25519MLKEM768 for incoming mail (STARTTLS on port 25).",
        "If you run your own mail server (Postfix, Exim), upgrade it to use OpenSSL 3.5+ "
        "and make sure TLS 1.3 is allowed. Big providers (Google Workspace, Microsoft 365) "
        "control this themselves; ask them for their timeline.",
    ],
    "old": [
        "Turn on TLS 1.3. The server currently only speaks TLS 1.2 or older, which is "
        "behind today's standard even without quantum computers.",
    ],
}


def fix_note(business: str, results) -> str:
    todo = [r for r in results if r["grade"] in (AMBER, RED)]
    if not todo:
        return ""
    lines = [
        "Subject: Please turn on quantum-safe encryption for %s" % (business or "our sites"),
        "",
        "Hi,",
        "",
        "We ran a security check on our online services. The ones below are not yet using "
        "quantum-safe encryption (the hybrid post-quantum key exchange X25519MLKEM768 in TLS "
        "1.3, which Chrome, Edge, Firefox and Safari already use). Could you please turn it "
        "on? Here is what's needed for each:",
        "",
    ]
    for r in todo:
        label = "%s (%s)" % (_hostport(r), ROLE_LABEL.get(r["role"], r["role"]))
        lines.append("* " + label)
        lines.append("  Found: %s, key exchange %s%s." % (
            r["tls_version"] or "unknown", r["group"] or "classic",
            ", server: " + r["software"] if r["software"] else ""))
        if r["pq_supported"] and not r["pq_default"]:
            lines.append("  Note: the server can do it, but prefers the classic option. "
                         "Put X25519MLKEM768 first in its list of key-exchange groups.")
        steps = []
        if r["tls_version"] != "TLS 1.3":
            steps += FIX_STEPS["old"]
        if r["role"] == "mail":
            steps += FIX_STEPS["mail"]
        else:
            steps += FIX_STEPS.get(_platform(r["software"]), FIX_STEPS["generic"])
        for i, s in enumerate(steps, 1):
            lines.append("  %d. %s" % (i, s))
        lines.append("")
    lines += [
        "This doesn't change our certificates and visitors won't notice anything; older "
        "browsers simply keep using today's encryption.",
        "",
        "To confirm it worked, you can run: python3 quantumcheck.py <domain> "
        "(the free Quantum-Safe Check tool) and look for GREEN.",
        "",
        "Thanks!",
    ]
    return "\n".join(lines)


def render_markdown(business: str, results, upsell=True) -> str:
    g = overall_grade(results)
    badge = {GREEN: "🟢 GREEN", AMBER: "🟠 AMBER", RED: "🔴 RED", GREY: "⚪ COULDN'T CHECK"}[g]
    out = ["# Is %s quantum-safe?" % (business or "your business"), "",
           "## %s" % badge, "", HEADLINES[g], "", "### What we checked", ""]
    for r in results:
        label = ROLE_LABEL.get(r["role"], r["role"])
        if r["grade"] == GREY:
            text = "Couldn't check: %s." % r["error"]
            icon = "⚪"
        else:
            text = ITEM_TEXT[r["grade"]]
            icon = {GREEN: "🟢", AMBER: "🟠", RED: "🔴"}[r["grade"]]
            if r["pq_supported"] and not r["pq_default"]:
                text += " (It's installed but switched off by default. A one-line settings change.)"
        out.append("- %s **%s**: `%s`. %s" % (icon, label, _hostport(r), text))
        if r["cert_problem"]:
            out.append("  - ⚠️ Also: the security certificate has a problem (%s). Visitors may see a warning." % r["cert_problem"])
        elif r["cert_days_left"] is not None and r["cert_days_left"] < 21:
            out.append("  - ⚠️ Also: the security certificate expires in %d days." % r["cert_days_left"])
    out += ["", "### Why this matters", "", EXPLAINER, ""]
    note = fix_note(business, results)
    if note:
        out += ["### Send this to your IT person or web host", "",
                "Copy and paste the message below. It tells them exactly what to change.", "",
                "```text", note, "```", ""]
    out += ["<details><summary>Technical details</summary>", "", "| Host | Port | TLS | Key exchange | Quantum-safe by default | Supported if asked | Server |",
            "|---|---|---|---|---|---|---|"]
    for r in results:
        out.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            r["host"], r["port"], r["tls_version"] or "-", r["group"] or (r["error"] or "-"),
            "yes" if r["pq_default"] else "no", "yes" if r["pq_supported"] else "no",
            r["software"] or "-"))
    out += ["", "Checked %s UTC with quantumcheck %s. The tool offers the same quantum-safe option "
            "current browsers do and records what the server picks. It cannot see inside your "
            "network, your other software, or how your data is stored." % (
                _now().strftime("%Y-%m-%d %H:%M"), VERSION),
            "", "</details>", ""]
    if upsell:
        out += ["---", "",
                "**Want the full picture?** The full report is a free 3-page "
                "security review of your website and email with a prioritised fix plan. Request it on the Quantum-Safe Check "
                "website and it arrives by email. Powered by Studio Ra Hu (https://studiorahu.vercel.app): "
                "want a free demo of AI-powered software built for your business? Get in touch there.", ""]
    return "\n".join(out)


# --- CLI -------------------------------------------------------------------

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")


def clean_target(t: str):
    t = t.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t).split("/")[0]
    port = None
    if t.count(":") == 1:
        t, p = t.split(":")
        if p.isdigit():
            port = int(p)
    t = t.rstrip(".")
    if not DOMAIN_RE.match(t):
        return None, None
    return t, port


def parse_targets(raw_items):
    """Accept 'example.com', 'portal:portal.example.com', 'mail:mx.example.com'."""
    targets = []
    for item in raw_items:
        for piece in re.split(r"[\s,]+", item):
            if not piece:
                continue
            role = "website"
            m = re.match(r"^(website|portal|mail)[:=](.+)$", piece, re.I)
            if m:
                role, piece = m.group(1).lower(), m.group(2)
            host, port = clean_target(piece)
            if host:
                targets.append((role, host, port or (25 if role == "mail" else 443)))
    seen, uniq = set(), []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Is my business quantum-safe? Plain-English check.")
    ap.add_argument("targets", nargs="+",
                    help="domains to check, e.g. example.com portal:portal.example.com mail:mx.example.com")
    ap.add_argument("--business", default="", help="business name for the report")
    ap.add_argument("--mail", action="store_true",
                    help="also look up and check the mail servers (MX) of the first domain")
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--no-upsell", action="store_true", help="leave out the full-report footer")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--max", type=int, default=6, help="maximum number of hosts to check")
    a = ap.parse_args(argv)

    targets = parse_targets(a.targets)
    if not targets:
        print("No valid domain names given.", file=sys.stderr)
        return 2
    if a.mail:
        first = next((h for r, h, _p in targets if r == "website"), targets[0][1])
        for mx in mx_lookup(first)[:2]:
            targets.append(("mail", mx, 25))
    targets = targets[:a.max]

    results = [check_endpoint(h, p, role, a.timeout) for role, h, p in targets]
    if a.format == "json":
        print(json.dumps({"grade": overall_grade(results), "results": results,
                          "fix_note": fix_note(a.business, results)}, indent=2))
    else:
        print(render_markdown(a.business, results, upsell=not a.no_upsell))
    g = overall_grade(results)
    return {GREEN: 0, AMBER: 1, RED: 2, GREY: 3}[g]


if __name__ == "__main__":
    sys.exit(main())
