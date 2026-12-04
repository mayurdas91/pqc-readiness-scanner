#!/usr/bin/env python3
"""
Fulfil a paid order: look up the Razorpay payment, build the full report and
email it to the buyer. Run by the "Paid report" GitHub Actions workflow, which
the website's Razorpay webhook starts with just the payment ID.

  python3 orders.py               # check Razorpay for new paid orders (runs every 15 minutes)
  python3 orders.py pay_XXXXXXXX  # (re)send the report for one payment

Privacy: customer details are fetched here (never passed in the workflow
trigger) and are registered as GitHub log secrets ("::add-mask::") before
anything else runs, so they show as *** in the public Actions log. Nothing is
uploaded as an artifact.

Environment:
  RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET   Razorpay API key (read-only use)
  BREVO_API_KEY                          Brevo transactional email key
  SENDER_EMAIL                           verified sender address in Brevo
  OWNER_EMAIL                            where failures and order copies go
  MIN_AMOUNT_PAISE                       optional, ignore smaller payments (default 50000)
  REPORT_PRICE_PAISE                     optional, report price in paise (default 99900)
  RAZORPAY_API, BREVO_API                optional base URLs (tests)
  FULLREPORT_TEST_ARGS                   optional JSON list of extra fullreport args (tests)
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
FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "icloud.com",
             "rediffmail.com", "proton.me", "protonmail.com", "zoho.com", "aol.com", "gmx.com", "ymail.com"}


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


def razorpay(path, method="GET", body=None):
    base = os.environ.get("RAZORPAY_API", "https://api.razorpay.com/v1")
    tok = base64.b64encode(("%s:%s" % (os.environ["RAZORPAY_KEY_ID"], os.environ["RAZORPAY_KEY_SECRET"])).encode()).decode()
    return _req(base + path, method, {"authorization": "Basic " + tok}, body)[1]


MARK = "qsc_report"   # note we add to a payment once it has been handled


def mark(payment, value):
    """Record on the Razorpay payment that this order was handled, so it is
    never processed twice (Razorpay keeps up to 15 notes per payment)."""
    notes = dict(_notes(payment))
    notes[MARK] = value
    try:
        razorpay("/payments/" + payment["id"], "PATCH", {"notes": notes})
        return True
    except Exception:
        print("Could not mark the payment as handled.", file=sys.stderr)
        return False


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


def _notes(entity):
    n = entity.get("notes") or {}
    return n if isinstance(n, dict) else {}


def extract_order(payment, order=None):
    """Find the website and business name in the payment (and order) notes."""
    notes = {**_notes(order or {}), **_notes(payment)}
    domain, business = None, ""
    keyed = sorted(notes.items(), key=lambda kv: 0 if re.search(r"web|site|domain|url", kv[0], re.I) else 1)
    for k, v in keyed:
        if not isinstance(v, str):
            continue
        host, _ = qc.clean_target(v)
        if host and not re.search(r"@", v):
            domain = host
            break
    for k, v in notes.items():
        if isinstance(v, str) and re.search(r"business|company|organi[sz]ation|clinic|firm|name", k, re.I) \
                and not qc.clean_target(v)[0] and "@" not in v:
            business = re.sub(r"[^\w .,&'()-]", "", v)[:80].strip()
            if re.search(r"business|company|organi", k, re.I):
                break
    if not domain:
        # Fall back to the buyer's email domain if it is a business address.
        em = (payment.get("email") or "").lower()
        d = em.split("@")[-1] if "@" in em else ""
        if d and d not in FREE_MAIL:
            domain = qc.clean_target(d)[0]
    if domain and domain.startswith("www."):
        domain = domain[4:]
    return domain, business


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


CUSTOMER_EMAIL = """<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.55;color:#1d232b;max-width:560px">
<p>Hello{name},</p>
<p>Thank you for your order. Your Quantum-Safe Check security report for <b>{domain}</b> is attached as a PDF.</p>
<p>Page 1 has your overall grade and a plain-English summary. Page 3 lists the fixes in priority order, with settings
your web host or IT person can apply directly. You can forward the PDF to them as it is.</p>
<p>If anything is unclear, just reply to this email.</p>
<p>Regards,<br>{brand}</p>
<p style="font-size:12px;color:#6b7480">Order reference {ref}</p></div>"""

DELAY_EMAIL = """<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.55;color:#1d232b;max-width:560px">
<p>Hello,</p>
<p>Thank you for your order. We have received your payment and are preparing your Quantum-Safe Check security
report. {reason} You will receive it by email within 2 working days.</p>
<p>Regards,<br>{brand}</p>
<p style="font-size:12px;color:#6b7480">Order reference {ref}</p></div>"""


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


def fulfil(payment_id, force=False):
    """force=True (manual re-run from the Actions tab) resends even if already handled."""
    if not re.fullmatch(r"pay_[A-Za-z0-9]{6,40}", payment_id or ""):
        print("Invalid payment id.", file=sys.stderr)
        return 2
    payment = razorpay("/payments/" + payment_id)
    if _notes(payment).get(MARK) and not force:
        print("Order %s was already handled." % payment_id)
        return 0
    email, contact = payment.get("email") or "", payment.get("contact") or ""
    mask(email, contact, *[v for v in _notes(payment).values() if isinstance(v, str)])
    order = None
    if payment.get("order_id"):
        try:
            order = razorpay("/orders/" + payment["order_id"])
            mask(*[v for v in _notes(order).values() if isinstance(v, str)])
        except Exception:
            order = None
    if payment.get("status") != "captured":
        print("Payment is not captured; nothing to do.")
        return 0
    if int(payment.get("amount") or 0) < int(os.environ.get("MIN_AMOUNT_PAISE", "50000")):
        print("Payment below the report price; ignored.")
        return 0

    domain, business = extract_order(payment, order)
    if domain:
        mask(domain, business)
    ref = payment_id
    print("Order %s received." % ref, flush=True)

    def hold(reason_for_owner, reason_for_customer=""):
        owner_alert("Order %s needs attention" % ref,
                    "%s\n\nPayment: %s\nEmail: %s\nPhone: %s\nDomain found: %s\nBusiness: %s\nNotes: %s\n\n"
                    "To send the report yourself: python3 fullreport.py <domain> --business \"<name>\" --ref %s"
                    % (reason_for_owner, ref, email, contact, domain or "-", business or "-",
                       json.dumps({**_notes(order or {}), **_notes(payment)}), ref))
        if email:
            try:
                send_email(email, "Your Quantum-Safe Check report is being prepared",
                           DELAY_EMAIL.format(reason=reason_for_customer, brand=BRAND, ref=ref))
            except Exception:
                pass
        mark(payment, "held")
        print("Order held for manual follow-up.", flush=True)
        return 0

    if not email:
        return hold("The payment has no customer email address.")
    if not domain:
        return hold("No website address was found in the order.")
    if not os.environ.get("FULLREPORT_TEST_ARGS") and not resolves(domain):
        return hold("The website address does not exist in DNS (typo?).",
                    "We could not find the website address you entered, so we will confirm it with you first.")
    try:
        pdf = build_report(domain, business, ref)
    except Exception:
        return hold("Building the report failed:\n" + traceback.format_exc(limit=3))
    try:
        send_email(email, "Your Quantum-Safe Check security report for %s" % domain,
                   CUSTOMER_EMAIL.format(name=(" " + business) if business else "", domain=domain, brand=BRAND, ref=ref),
                   pdf, "Quantum-Safe-Check-%s.pdf" % re.sub(r"[^A-Za-z0-9.-]", "", domain))
    except Exception:
        return hold("The report was built but emailing it failed:\n" + traceback.format_exc(limit=2))
    mark(payment, "sent")
    owner_alert("Report sent for order %s" % ref, "Report for %s (%s) was emailed to %s." % (domain, business or "-", email))
    print("Report emailed.", flush=True)
    return 0


def is_report_order(p):
    """A captured payment for the report that hasn't been handled yet."""
    if p.get("status") != "captured" or _notes(p).get(MARK):
        return False
    price = int(os.environ.get("REPORT_PRICE_PAISE", "99900"))
    notes = _notes(p)
    has_site_field = any(re.search(r"web|site|domain|url", k, re.I) for k in notes)
    return int(p.get("amount") or 0) == price or (has_site_field and int(p.get("amount") or 0) >= price // 2)


def poll(hours=48):
    """Find new paid report orders in Razorpay and fulfil each one."""
    import time
    since = int(time.time()) - hours * 3600
    found, skip = [], 0
    while True:
        page = razorpay("/payments?from=%d&count=100&skip=%d" % (since, skip))
        items = page.get("items", [])
        found += [p for p in items if is_report_order(p)]
        if len(items) < 100:
            break
        skip += 100
    print("%d new order(s)." % len(found), flush=True)
    rc = 0
    for p in found:
        try:
            rc |= fulfil(p["id"])
        except Exception:
            owner_alert("Order %s failed" % p["id"], traceback.format_exc(limit=4))
            rc = 1
    return rc


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if not argv or argv == [""]:
        try:
            return poll()
        except Exception:
            owner_alert("Checking for new orders failed", traceback.format_exc(limit=4))
            print("Checking for new orders failed; owner notified.", file=sys.stderr)
            return 1
    if len(argv) != 1:
        print("usage: orders.py [pay_XXXX]", file=sys.stderr)
        return 2
    try:
        return fulfil(argv[0], force=True)
    except Exception:
        owner_alert("Order %s failed" % argv[0], traceback.format_exc(limit=4))
        print("Order processing failed; owner notified.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
