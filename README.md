# Quantum-Safe Check

**"Is my business quantum-safe?"** A two-minute check for small businesses, clinics and law firms.

Enter your website, client portal and mail server. You get:

1. A **Green / Amber / Red** grade, in plain English.
2. A one-paragraph explanation of why it matters ("harvest now, decrypt later").
3. A **ready-to-send fix note** for your IT person or web host, saying exactly what to switch on
   (TLS 1.3 with hybrid post-quantum key exchange `X25519MLKEM768`), matched to what the site runs on.

See [sample_report.md](sample_report.md) for what a report looks like.

| Grade | Meaning |
|---|---|
| 🟢 Green | Quantum-safe: the server picks `X25519MLKEM768` when a modern browser offers it. |
| 🟠 Amber | TLS 1.3, but classic key exchange only (or post-quantum installed but not preferred). |
| 🔴 Red | TLS 1.2 or older only. Out of date even without quantum computers. |
| ⚪ Couldn't check | Not reachable from where the check ran. |

## Two ways to use it (both free)

### 1. The website (Cloudflare Workers, free plan)

The landing page (`docs/index.html`) has the check built in. A visitor types their address, presses
**Check my business**, and sees the grade, the explanation and a copyable fix note on the same page.
Nothing is stored and visitors never leave the site.

`src/worker.js` answers `POST /api/check`. It opens a plain TCP connection to the site's port 443 with
Cloudflare's `connect()` API, sends the same hand-built ClientHello as the CLI and reads the server's
choice. `wrangler.toml` serves `docs/` as static assets and routes `/api/*` to the Worker.

Deploying: in the Cloudflare dashboard, **Workers & Pages → Create → Import a repository**, pick this
repository and keep the default deploy command (`npx wrangler deploy`). Every push to `main` redeploys.

Limits of the website check (all shown to the visitor):

* Workers can't open TCP connections to Cloudflare's own addresses, so a site served through Cloudflare
  is recognised from DNS and graded Green, because Cloudflare offers `X25519MLKEM768` to every visitor.
* Workers can't use outgoing port 25, so for email the site only names the provider (from MX records).
  Use the CLI for mail servers.
* Certificate details aren't checked on the website; the grade covers TLS version and key exchange.

To try it locally: `npx wrangler dev --var ALLOW_LOCAL:1` (which also allows `localhost:port` targets,
for testing against `tests/testserver`).

### 2. Command line (you run it for clients)

Needs only Python 3.8+. No packages to install.

```bash
python3 quantumcheck.py example.com
python3 quantumcheck.py --business "Sharma Dental Clinic" sharmadental.in portal:portal.sharmadental.in --mail
python3 quantumcheck.py mail:mx.example.com           # check a specific mail server (STARTTLS on port 25)
python3 quantumcheck.py example.com --format json      # for scripts
python3 quantumcheck.py example.com --no-upsell > report.md
```

Exit code: 0 Green, 1 Amber, 2 Red, 3 couldn't check.

## The full report (free, emailed on request)

`fullreport.py` produces the full report: a three-page PDF with an executive summary and overall grade
(A to F), quantum readiness (Green/Amber/Red), a findings table with severities, a prioritised fix plan
with ready-to-paste settings, and a quantum-readiness roadmap. See [docs/sample-report.pdf](docs/sample-report.pdf).

It checks, using only standard, non-intrusive requests: TLS versions and cipher suites, quantum-safe key
exchange, certificate (trust, hostname, expiry, key type/size, signature), HTTP to HTTPS redirect, HSTS and
security headers, version disclosure, email DNS (MX provider, SPF, DMARC, DKIM on common selectors,
MTA-STS, TLS-RPT), mail server STARTTLS and its encryption, CAA and DNSSEC. Anything it could not reach
is listed in the report under "Not checked".

**Automatic delivery:** the website has one scanner. A visitor enters their website and email; the page shows
the instant grade (`/api/check`) and at the same time asks for the full report. The Worker (`/api/report`) starts the **Full report by email** workflow, which runs `orders.py`: it builds the PDF and
emails it through Brevo, usually within 15 minutes. The visitor's details are read from the event file and
hidden in the public Actions log; nothing is uploaded. You get a copy of each request at `OWNER_EMAIL`, which
doubles as a lead list. One-time setup: **[SETUP-ORDERS.md](SETUP-ORDERS.md)**.

**Manual (fallback):**

1. On your own computer (Python 3.8+ and Chrome or Edge installed, nothing else needed):

   ```bash
   python3 fullreport.py customerdomain.in --business "Customer Name" 
   ```

   This writes `customerdomain.in-report.pdf`. Add `--html` to also keep an HTML copy, or `--json` for
   the raw findings. If no Chrome/Edge is found, it writes an HTML file instead: open it and use
   Print > Save as PDF. `pip install cryptography` is optional and gives the most detailed certificate data.
2. Read the PDF once before sending it, then email it to the customer.

Running it from home or office internet also lets it test the mail server on port 25, which most
cloud services block.

**Without installing anything:** the **Full report (PDF)** workflow in the Actions tab takes a domain and
produces the PDF as a downloadable artifact. In a public repository those artifacts can be downloaded
by other GitHub users, so use this only if the repository is private.

## How detection works, and its limits

Most installed OpenSSL versions (3.0 to 3.4) cannot offer post-quantum key exchange at all, so tools
built on them report "not supported" for every site. This checker does not rely on OpenSSL for that
part. It builds its own TLS 1.3 ClientHello in pure Python that offers `X25519MLKEM768` and `X25519`,
just as current Chrome, Firefox and Safari do, and reads which group the server chooses. If the server
picks a classic group, a second probe offers *only* `X25519MLKEM768` to tell "installed but not
preferred" apart from "not available". The handshake is abandoned straight after the server's reply:
no keys are derived and no data is sent.

Limits, stated plainly in every report:

* It sees only what is reachable from the internet, from where the check runs. A CDN in front of a
  site (for example Cloudflare) answers for that site; the link from the CDN to your own server is
  not checked.
* It checks key exchange (what protects recorded traffic from "harvest now, decrypt later").
  Post-quantum *certificates* are not yet available from public certificate authorities, so they are
  not graded.
* It can't see inside your network, your other software, or how data is stored.
* Mail server checks need outgoing port 25, which many cloud and home networks block.
* Fix advice is matched to the `Server` header. Hosts that hide it get the general advice.

## Tests

```bash
python3 -m unittest discover -s tests
```

Unit tests cover the ClientHello, the ML-KEM key encoding, ServerHello parsing and input validation.
If Go 1.24+ is installed, live tests start three local TLS servers from `tests/testserver`
(quantum-safe, classic TLS 1.3, TLS 1.2 only) and check the grades come out Green, Amber and Red.

## Tips and Studio Ra Hu

The full report is free. The website and report emails show an honor-based **Buy me a coffee** tip link to a
pay-what-you-like Razorpay page. It is set by `COFFEE_URL` near the bottom of `docs/index.html` and at the top
of `orders.py`; empty hides the tip boxes.

Every page, report email and free CLI report carries a "Powered by Studio Ra Hu" credit that links to
https://studiorahu.vercel.app with an offer of a free demo. Website links carry `utm_source=quantum-safe-check`
so visits from here can be told apart.

* For a **quarterly re-check**, add the customer's addresses to `watchlist.txt`. The **Quarterly re-check**
  workflow runs on the 1st of January, April, July and October (or by hand from the Actions tab) and opens
  one issue with all results.
* Use `--no-upsell` to leave the footer out of reports you send yourself.

## Files

| Path | What it is |
|---|---|
| `quantumcheck.py` | The checker and report writer (single file, standard library only). |
| `docs/index.html` | Landing page (`docs/_headers` adds security headers). |
| `wrangler.toml` | Cloudflare config (Worker + `docs/` as static assets). |
| `src/worker.js` | The website's checker (`/api/check`) and report requests (`/api/report`). |
| `.github/workflows/quarterly-recheck.yml` | Quarterly re-check of `watchlist.txt`. |
| `fullreport.py` | The free full report (three-page PDF). |
| `orders.py` | Fulfils a report request from the website: builds the PDF and emails it. |
| `.github/workflows/report-request.yml` | Runs `orders.py` when someone requests a report on the website. |
| `SETUP-ORDERS.md` | One-time setup for automatic delivery. |
| `docs/sample-report.pdf` | Sample full report (linked from the website). |
| `.github/workflows/full-report.yml` | Generate a full report from the Actions tab. |
| `sample_report.md` | Example free report (CLI). |
| `tests/` | Unit tests and local test servers. |
