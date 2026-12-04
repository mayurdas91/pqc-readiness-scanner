# Set up automatic report delivery (one time, about 15 minutes)

When this is done, every ₹999 payment on your Razorpay page gets its 3-page report emailed to the buyer
within about 15 minutes, with no action from you. You collect four values along the way and paste them
all into GitHub in the last step, so keep a note open while you work.

| # | Where | What you do | What you note down |
|---|---|---|---|
| 1 | Razorpay | Add two fields to the payment page | (nothing) |
| 2 | Razorpay | Create an API key | Key ID, Key Secret |
| 3 | Brevo | Verify a sender address and create an API key | Sender email, API key |
| 4 | GitHub | Paste the values in as secrets | |
| 5 | GitHub | Run a check | |

## 1. Razorpay: ask buyers for their website

Razorpay Dashboard → **Payment Pages** → open your report page → **Edit**. Add an input field
**Website address** (type: text, required) and another **Business name** (optional). Save and publish.

**Check:** open your payment page link; both fields show above the Pay button.

## 2. Razorpay: create an API key

Razorpay Dashboard → **Account & Settings** → **API Keys** → **Generate Key**. Make sure the toggle at the
top says **Live mode**, not Test mode.

**Note down:** the **Key ID** (starts with `rzp_live_`) and the **Key Secret**. The secret is shown only
once; if you lose it, generate a new key.

## 3. Brevo: the email sender

1. Sign up free at brevo.com.
2. **Settings** → **Senders, domains & dedicated IPs** → **Senders** → **Add a sender**. From name:
   `Quantum-Safe Check`. From email: an address you can open (a business address works best).
   Click the link in the verification email Brevo sends.
3. **Settings** → **SMTP & API** → **API keys** → **Generate a new API key**, name it `reports`.

**Check:** the sender shows as verified (green tick) in the Senders list.
**Note down:** the sender email and the API key (starts with `xkeysib-`).

## 4. GitHub: paste the values in

Open the repository → **Settings** → **Secrets and variables** → **Actions** → **New repository secret**,
and add these five, one at a time (name exactly as written, value from your notes):

| Name | Value |
|---|---|
| `RAZORPAY_KEY_ID` | Key ID from step 2 |
| `RAZORPAY_KEY_SECRET` | Key Secret from step 2 |
| `BREVO_API_KEY` | API key from step 3 |
| `SENDER_EMAIL` | Sender email from step 3 |
| `OWNER_EMAIL` | Where you want order notices and problem alerts |

**Check:** the Actions secrets page lists all five names.

## 5. GitHub: test it

Repository → **Actions** → **Paid report** (left side) → **Run workflow** → leave the box empty → **Run workflow**.

**Check:** after about a minute the run shows a green tick, and its log says `0 new order(s).`
A red cross means a key is wrong: click the run to see which service refused it.

Then do one real purchase on your own page (and refund it afterwards in Razorpay). Within about 15 minutes
the report arrives at the email you paid with, and `OWNER_EMAIL` gets a "Report sent" notice.

## Day to day

* **Nothing to do** for normal orders.
* If a buyer leaves out their website or enters one that doesn't exist, they get a polite "your report is
  being prepared" email and you get an alert with their details. Fix it by running **Paid report** with
  their payment ID in the box (it starts with `pay_`), or run `fullreport.py` yourself.
* To resend any report, run **Paid report** with that payment ID.
* GitHub pauses scheduled jobs if the repository has had no changes for 60 days, and emails you when it
  does. If that happens, open **Actions → Paid report** and click **Enable workflow**.
