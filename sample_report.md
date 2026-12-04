> Illustrative example. The website and portal results were produced by running the checker against local test servers (classic and quantum-safe); the mail result and names are made up to show a Red case.

# Is Sharma Dental Clinic quantum-safe?

## 🔴 RED

Not quantum-safe, and your encryption is out of date. This needs attention now, regardless of quantum computers.

### What we checked

- 🟠 **Website**: `sharmadental.example`. Modern encryption, but not quantum-safe yet.
- 🟢 **Customer portal**: `portal.sharmadental.example`. Quantum-safe. Visitors' browsers are using the new encryption.
- 🔴 **Mail server**: `mx.sharmadental.example`. Old encryption only. Needs updating.

### Why this matters

Criminals and spy agencies can record your encrypted internet traffic today and keep it until quantum computers are strong enough to unlock it, perhaps within the next decade. This is called "harvest now, decrypt later". Anything that still matters in a few years, like patient records, legal files, contracts, ID documents or passwords, is at risk even though nobody can read it today. The fix is a newer kind of encryption that quantum computers cannot break. All major browsers already use it, so it only needs to be switched on at your end, usually as a one-off settings or software update by your web host or IT person.

### Send this to your IT person or web host

Copy and paste the message below. It tells them exactly what to change.

```text
Subject: Please turn on quantum-safe encryption for Sharma Dental Clinic

Hi,

We ran a security check on our online services. The ones below are not yet using quantum-safe encryption (the hybrid post-quantum key exchange X25519MLKEM768 in TLS 1.3, which Chrome, Edge, Firefox and Safari already use). Could you please turn it on? Here is what's needed for each:

* sharmadental.example (Website)
  Found: TLS 1.3, key exchange X25519 (classic), server: nginx/1.24.0 (Ubuntu).
  1. Upgrade the server's OpenSSL to version 3.5 or newer (for example Ubuntu 26.04 LTS, Debian 13, RHEL 10, or a current nginx package built against OpenSSL 3.5).
  2. In the nginx config, make sure TLS 1.3 is on and the hybrid group is offered first:
      ssl_protocols TLSv1.2 TLSv1.3;
      ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  3. Reload nginx (nginx -t && systemctl reload nginx).

* mx.sharmadental.example (Mail server)
  Found: TLS 1.2, key exchange classic.
  1. Turn on TLS 1.3. The server currently only speaks TLS 1.2 or older, which is behind today's standard even without quantum computers.
  2. Ask your email provider or mail-server admin whether they support TLS 1.3 with X25519MLKEM768 for incoming mail (STARTTLS on port 25).
  3. If you run your own mail server (Postfix, Exim), upgrade it to use OpenSSL 3.5+ and make sure TLS 1.3 is allowed. Big providers (Google Workspace, Microsoft 365) control this themselves; ask them for their timeline.

This doesn't change our certificates and visitors won't notice anything; older browsers simply keep using today's encryption.

To confirm it worked, you can run: python3 quantumcheck.py <domain> (from https://github.com/mayurdas91/pqc-readiness-scanner) and look for GREEN.

Thanks!
```

<details><summary>Technical details</summary>

| Host | Port | TLS | Key exchange | Quantum-safe by default | Supported if asked | Server |
|---|---|---|---|---|---|---|
| sharmadental.example | 443 | TLS 1.3 | X25519 (classic) | no | no | nginx/1.24.0 (Ubuntu) |
| portal.sharmadental.example | 443 | TLS 1.3 | X25519MLKEM768 (hybrid post-quantum) | yes | yes | cloudflare |
| mx.sharmadental.example | 25 | TLS 1.2 | - | no | no | - |

Checked 2026-12-04 06:24 UTC with quantumcheck 2.0.0. The tool offers the same quantum-safe option current browsers do and records what the server picks. It cannot see inside your network, your other software, or how your data is stored.

</details>

---

**Want it done for you?** The full report ($49) covers every subdomain, your email setup and certificates, with a step-by-step plan, and includes help getting the fix applied. Quarterly re-checks keep you green as standards change. Reply on this page or see the README to get in touch.
