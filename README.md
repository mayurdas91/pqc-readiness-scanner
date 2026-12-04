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

## Three ways to use it (all free to host)

### 1. Landing page (Cloudflare Pages, free plan)

`docs/index.html` is a single static page. Cloudflare Pages' free plan allows commercial use, so it
can carry the paid-report link. `wrangler.toml` tells Cloudflare to serve the `docs` folder with no
build step, and `docs/_headers` adds basic security headers.

To deploy: in the Cloudflare dashboard go to **Workers & Pages → Create → Pages → Connect to Git**,
pick `mayurdas91/pqc-readiness-scanner`, set **Framework preset: None**, **Build command: empty**,
**Build output directory: `docs`**, then **Save and Deploy**. It will be at
`https://quantum-safe-check.pages.dev` (or whatever project name you choose), and every push to `main`
redeploys it.

The form on the page opens a pre-filled GitHub issue. That issue triggers the check (below).

### 2. Self-serve check via GitHub issues (GitHub Actions)

`.github/workflows/quantum-check.yml` runs whenever an issue from the **Free quantum-safe check**
form is opened. It checks the addresses and replies on the issue with the report and fix note.
The person who opened it can comment `recheck` after fixing things.

* Runs on GitHub Actions, which is free for public repositories.
* The issue body is treated as untrusted: it is passed through an environment variable and every
  address is validated before anything connects to it.
* Results are public. Offer the paid report for anyone who wants a private check.
* GitHub's runners block outgoing port 25, so mail servers usually show "Couldn't check" there.
  Run the CLI from your own machine for mail checks.

### 3. Command line (you run it for clients)

Needs only Python 3.8+. No packages to install.

```bash
python3 quantumcheck.py example.com
python3 quantumcheck.py --business "Sharma Dental Clinic" sharmadental.in portal:portal.sharmadental.in --mail
python3 quantumcheck.py mail:mx.example.com           # check a specific mail server (STARTTLS on port 25)
python3 quantumcheck.py example.com --format json      # for scripts
python3 quantumcheck.py example.com --no-upsell > report.md
```

Exit code: 0 Green, 1 Amber, 2 Red, 3 couldn't check.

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

## Offering paid services

The report footer offers a **$49 full report** (every subdomain, email and certificates, a step-by-step
plan and help getting the fix applied) and a **quarterly re-check**.

* Add each paying customer's addresses to `watchlist.txt`. The **Quarterly re-check** workflow runs on
  the 1st of January, April, July and October (or by hand from the Actions tab) and opens one issue
  with all results.
* Before launch, replace the "Ask for the full report" link in `docs/index.html` with your own contact
  or payment link (for example a Razorpay or Stripe payment page, a Google Form or WhatsApp link),
  so private requests don't go into public issues.
* Use `--no-upsell` to leave the footer out of reports you send yourself.

## Files

| Path | What it is |
|---|---|
| `quantumcheck.py` | The checker and report writer (single file, standard library only). |
| `docs/index.html` | Landing page (`docs/_headers` adds security headers). |
| `wrangler.toml` | Cloudflare Pages config (serves `docs/`, no build). |
| `.github/ISSUE_TEMPLATE/quantum-check.yml` | The free check request form. |
| `.github/workflows/quantum-check.yml` | Runs the check on new requests and replies. |
| `.github/workflows/quarterly-recheck.yml` | Quarterly re-check of `watchlist.txt`. |
| `sample_report.md` | Example report. |
| `tests/` | Unit tests and local test servers. |
