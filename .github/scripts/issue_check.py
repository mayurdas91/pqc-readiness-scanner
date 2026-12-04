"""Turn a 'Free quantum-safe check' issue into a quantumcheck run.

Reads the issue body from the ISSUE_BODY environment variable (never from the
command line, so nothing in it is interpreted by the shell), validates every
domain, runs the check and writes the Markdown reply to the path in argv[1].
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
import quantumcheck as q  # noqa: E402


def field(body: str, label: str) -> str:
    m = re.search(r"^###\s*" + re.escape(label) + r"[^\n]*\n+(.*?)(?=^###|\Z)", body, re.M | re.S)
    v = (m.group(1).strip() if m else "")
    return "" if v == "_No response_" else v


def main() -> int:
    body = os.environ.get("ISSUE_BODY", "")[:4000]
    business = re.sub(r"[^\w .,&'()-]", "", field(body, "Business name"))[:80]
    targets = q.parse_targets([field(body, "Website")])[:1]
    targets += [("portal", h, p) for _r, h, p in q.parse_targets([field(body, "Customer or patient portal")])[:1]]
    want_mail = bool(re.search(r"-\s*\[x\]\s*Also check the mail server", body, re.I))
    out = sys.argv[1]
    if not targets:
        with open(out, "w") as f:
            f.write("We couldn't find a valid web address in your request. Please edit the issue "
                    "and enter something like `yourbusiness.com`, then add a comment saying `recheck`.\n")
        return 0
    if want_mail:
        for mx in q.mx_lookup(targets[0][1])[:1]:
            targets.append(("mail", mx, 25))
    results = [q.check_endpoint(h, p, role, 8.0) for role, h, p in targets]
    report = q.render_markdown(business, results)
    if any(r["role"] == "mail" and r["grade"] == q.GREY for r in results):
        report += ("\n_About the mail check: our free checker runs on GitHub, which blocks "
                   "outgoing mail-server connections, so mail servers often show as "
                   "\"couldn't check\" here. The full report checks them properly._\n")
    with open(out, "w") as f:
        f.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
