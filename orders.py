#!/usr/bin/env python3
"""
Send a free full report: build the PDF for a website and email it to the
person who asked for it on the site. Run by the "Full report by email" GitHub
Actions workflow, which the website starts when someone fills in the form.

  python3 orders.py                       # read the request from the workflow event
  python3 orders.py example.com you@x.com # send one report by hand

Privacy: the request (email, website, business name) is read from the event
file, never from workflow inputs, and is registered as GitHub log secrets
("::add-mask::") before anything else runs, so it shows as *** in the public
Actions log. Nothing is uploaded as an artifact.

Environment:
  BREVO_API_KEY            Brevo transactional email key
  SENDER_EMAIL             verified sender address in Brevo
  OWNER_EMAIL              optional, gets a copy of each request and any problems
  GITHUB_EVENT_PATH        set by GitHub Actions
  BREVO_API                optional base URL (tests)
  FULLREPORT_TEST_ARGS     optional JSON list of extra fullreport args (tests)
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
import traceback
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quantumcheck as qc  # noqa: E402

BRAND = "Quantum-Safe Check"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
# Shown at the end of every report email. Fill in COFFEE_URL to show the tip line.
COFFEE_URL = ""  # PLACEHOLDER: paste the "Buy me a coffee" link here (same as docs/index.html)
STUDIO_URL = "https://studiorahu.vercel.app"


def mask(*values):
    """Hide values in GitHub Actions logs."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    for v in values:
        for part in {str(v), str(v).lower()}:
            if part and len(part) > 2:
                print("::add-mask::" + part.replace("\n", " "), flush=True)


def _req(url, method="GET", headers=None, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    h = {"accept": "application/json", **(headers or {})}
    if data is not None:
        h["content-type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return r.status, (json.loads(raw) if raw else {})


def send_email(to, subject, html_body, attachment=None, attachment_name="report.pdf"):
    body = {"sender": {"name": BRAND, "email": os.environ["SENDER_EMAIL"]},
            "to": [{"email": to}], "subject": subject, "htmlContent": html_body}
    if os.environ.get("OWNER_EMAIL") and os.environ["OWNER_EMAIL"].lower() != to.lower():
        body["replyTo"] = {"email": os.environ["OWNER_EMAIL"], "name": BRAND}
    if attachment:
        body["attachment"] = [{"content": base64.b64encode(attachment).decode(), "name": attachment_name}]
    base = os.environ.get("BREVO_API", "https://api.brevo.com/v3")
    status, _ = _req(base + "/smtp/email", "POST", {"api-key": os.environ["BREVO_API_KEY"]}, body)
    if status not in (200, 201, 202):
        raise RuntimeError("email API returned %s" % status)


def build_report(domain, business, ref):
    import fullreport as fr
    extra = json.loads(os.environ.get("FULLREPORT_TEST_ARGS", "[]"))
    out = os.path.join(tempfile.mkdtemp(), "report.pdf")
    args = [domain, "--business", business, "--ref", ref, "--out", out] + extra
    # Quiet: fullreport prints the domain; it is masked, but keep the log short anyway.
    fr.main(args)
    if not os.path.exists(out):
        raise RuntimeError("PDF was not produced (is Chrome installed?)")
    with open(out, "rb") as f:
        return f.read()


def resolves(domain):
    import socket
    try:
        socket.getaddrinfo(domain, 443)
        return True
    except OSError:
        return False


def footer_html():
    tip = ""
    if COFFEE_URL:
        tip = ('<p>This report is free. If it helped, you can <a href="%s">buy us a coffee</a>. '
               'Any amount you think is fair keeps the checker running.</p>' % COFFEE_URL)
    return tip + ('<p style="font-size:13px;color:#4a525c;border-top:1px solid #e4e1da;padding-top:12px">'
                  'Quantum-Safe Check is built by <a href="%s">Studio Ra Hu</a>, an AI-powered software studio. '
                  'Want a free demo of what we could build for your business? '
                  '<a href="%s">Book it here</a>.</p>' % (STUDIO_URL, STUDIO_URL))


CUSTOMER_EMAIL = """<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.55;color:#1d232b;max-width:560px">
<p>Hello{name},</p>
<p>Your free Quantum-Safe Check security report for <b>{domain}</b> is attached as a PDF.</p>
<p>Page 1 has your overall grade and a plain-English summary. Page 3 lists the fixes in priority order, with settings
your web host or IT person can apply directly. You can forward the PDF to them as it is.</p>
<p>If anything is unclear, just reply to this email.</p>
<p>Regards,<br>{brand}</p>
{footer}</div>"""


def owner_alert(subject, text):
    owner = os.environ.get("OWNER_EMAIL")
    if not owner:
        return
    try:
        send_email(owner, "[%s] %s" % (BRAND, subject),
                   "<pre style='font:13px/1.5 monospace;white-space:pre-wrap'>%s</pre>" % (
                       text.replace("&", "&amp;").replace("<", "&lt;")))
    except Exception:
        print("Could not email the owner.", file=sys.stderr)


def clean_request(domain, email, business=""):
    """Return (domain, email, business) or raise ValueError."""
    email = (email or "").strip()
    if not EMAIL_RE.match(email):
        raise ValueError("invalid email address")
    host, _ = qc.clean_target(domain or "")
    if not host or ":" in host:
        raise ValueError("invalid website address")
    if host.startswith("www."):
        host = host[4:]
    business = re.sub(r"[^\w .,&'()-]", "", business or "")[:80].strip()
    return host, email, business


def fulfil(domain, email, business=""):
    mask(email, domain, business)
    try:
        domain, email, business = clean_request(domain, email, business)
    except ValueError as e:
        print("Request ignored: %s." % e)
        return 0
    mask(domain)
    print("Report request received.", flush=True)
    if not os.environ.get("FULLREPORT_TEST_ARGS") and not resolves(domain):
        print("Website address does not exist in DNS; nothing sent.")
        return 0
    try:
        pdf = build_report(domain, business, "")
    except Exception:
        owner_alert("A report failed to build", "Website: %s\nEmail: %s\n\n%s" % (
            domain, email, traceback.format_exc(limit=3)))
        return 1
    send_email(email, "Your Quantum-Safe Check security report for %s" % domain,
               CUSTOMER_EMAIL.format(name=(" " + business) if business else "", domain=domain,
                                     brand=BRAND, footer=footer_html()),
               pdf, "Quantum-Safe-Check-%s.pdf" % re.sub(r"[^A-Za-z0-9.-]", "", domain))
    owner_alert("New report request", "Report for %s (%s) was emailed to %s." % (domain, business or "-", email))
    print("Report emailed.", flush=True)
    return 0


def from_event():
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path:
        print("No workflow event; nothing to do.", file=sys.stderr)
        return 2
    with open(path) as f:
        payload = (json.load(f).get("client_payload") or {})
    return fulfil(str(payload.get("domain", "")), str(payload.get("email", "")), str(payload.get("business", "")))


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    try:
        if not argv:
            return from_event()
        if len(argv) in (2, 3):
            return fulfil(*argv)
        print("usage: orders.py [domain email [business]]", file=sys.stderr)
        return 2
    except Exception:
        owner_alert("A report request failed", traceback.format_exc(limit=4))
        print("Report request failed; owner notified.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
