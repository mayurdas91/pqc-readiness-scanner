# Set up free report delivery (one time, about 10 minutes)

When this is done, anyone who fills in "Email me the full report" on the website gets the 3-page PDF by
email, usually within 15 minutes, with no action from you. You also get a copy of each request, which
works as a list of interested businesses. Until it is set up, the form politely says requests aren't
switched on yet.

| # | Where | What you do | What you note down |
|---|---|---|---|
| 1 | Brevo | Verify a sender address and create an API key | Sender email, API key |
| 2 | GitHub | Create a token the website can use to start the report job | Token |
| 3 | GitHub | Paste the Brevo values in as secrets | |
| 4 | Cloudflare | Paste the token into the Worker | |
| 5 | Website | Request a report for your own site | |

If you already did the Brevo step for paid orders, skip step 1: the same three secrets are reused.

## 1. Brevo: the email sender

1. Sign up free at brevo.com.
2. **Settings** → **Senders, domains & dedicated IPs** → **Senders** → **Add a sender**. From name:
   `Quantum-Safe Check`. From email: an address you can open (a business address works best).
   Click the link in the verification email Brevo sends.
3. **Settings** → **SMTP & API** → **API keys** → **Generate a new API key**, name it `reports`.

**Note down:** the sender email and the API key (starts with `xkeysib-`).

## 2. GitHub: a token for the website

github.com → your picture → **Settings** → **Developer settings** → **Personal access tokens** →
**Fine-grained tokens** → **Generate new token**. Name: `quantum-safe-check site`. Repository access:
**Only select repositories** → this repository. Permissions → **Contents: Read and write**. Generate.

**Note down:** the token (starts with `github_pat_`). It is shown only once.

## 3. GitHub: paste the Brevo values in

Open the repository → **Settings** → **Secrets and variables** → **Actions** → **New repository secret**:

| Name | Value |
|---|---|
| `BREVO_API_KEY` | API key from step 1 |
| `SENDER_EMAIL` | Sender email from step 1 |
| `OWNER_EMAIL` | Where you want a copy of each request and problem alerts |

The old `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` secrets are no longer used and can be deleted.

## 4. Cloudflare: give the website the token

Cloudflare dashboard → **Workers & Pages** → **pqc-readiness-scanner** → **Settings** → **Variables and Secrets**
→ **Add** → type **Secret**, name `GITHUB_TOKEN`, value the token from step 2 → **Deploy**.

## 5. Test it

Open the website, scroll to **Get the full report, free**, and request a report for your own site.

**Check:** the page says "Your report is on its way", the repository's **Actions** tab shows a
**Full report by email** run with a green tick, and the PDF arrives at the email you entered.
A red cross means a Brevo value is wrong: click the run to see the error.

## Day to day

* **Nothing to do.** Each request is emailed to you at `OWNER_EMAIL` as "New report request".
* If a report fails to build, you get an alert with the website and email so you can follow up.
* To make a report by hand, use **Actions → Full report (PDF) → Run workflow** and download the PDF.
* GitHub pauses scheduled jobs (the quarterly re-check) after 60 days without changes and emails you.
  Report requests are not affected.
