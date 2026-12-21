# `freelay` User Guide

A practical, day-to-day guide to creating aliases, managing catch-all rules, generating addresses in Bitwarden, and receiving, replying, cold-emailing, and muting mail in Gmail—without ever exposing your real email address.

*(Need initial Cloudflare setup instructions? See [README.md](./README.md#cloudflare-provisioning--deployment).)*

---

## Table of Contents

1. [How `freelay` Works (Quick Mental Model)](#1-how-freelay-works-quick-mental-model)
2. [Signing In & Navigating the Dashboard](#2-signing-in--navigating-the-dashboard)
3. [Creating Aliases (3 Ways)](#3-creating-aliases-3-ways)
   - [Option 1: Bitwarden (Firefox Extension & Android App)](#option-1-bitwarden-firefox-extension--android-app)
   - [Option 2: Quick Create in the Dashboard](#option-2-quick-create-in-the-dashboard)
   - [Option 3: Catch-All Addresses (Make Up Aliases On the Fly)](#option-3-catch-all-addresses-make-up-aliases-on-the-fly)
4. [Receiving Mail & Working With `freelay` in Gmail](#4-receiving-mail--working-with-freelay-in-gmail)
5. [Replying & Sending Cold Emails From Gmail](#5-replying--sending-cold-emails-from-gmail)
6. [Stopping Spam: Mute vs. 1-Click Unsubscribe vs. Delete](#6-stopping-spam-mute-vs-1-click-unsubscribe-vs-delete)
7. [Bounce & Delivery Failure Alerts](#7-bounce--delivery-failure-alerts)
8. [Troubleshooting Quick Reference](#8-troubleshooting-quick-reference)

---

## 1. How `freelay` Works (Quick Mental Model)

`freelay` sits transparently between the outside world and your personal inbox (`OWNER_EMAIL`, e.g., `owner@gmail.com`). Every service or person gets a dedicated alias on your domain (`example.com`), and every external sender gets a unique, opaque **reverse-alias** (`ra_<token>@example.com`) so you can reply straight from Gmail without exposing your real email.

### Receiving Mail (Inbound)

```text
billing@shop.com
   │  (To: shop.a8f3k2@example.com)
   ▼
freelay Worker
   ├─ Checks alias status & sender SPF/DKIM/DMARC
   ├─ Strips spy pixels, CSS beacons, UTMs & static redirect wrappers (Tracker Protection)
   ├─ Creates/reuses opaque reply token: ra_9f8k2m4p...@example.com
   └─ Re-sends to owner@gmail.com with Reply-To: ra_9f8k2m4p...@example.com
   ▼
Your Gmail Inbox
```

> **Tracker Protection (On by Default):** Open the **Tracker Protection** panel in the dashboard to switch modes live (**Off**, **Pixels Only**, or **Full Protection**) and view lifetime counters (**Spy Pixels Blocked**, **Params Stripped**, **Redirects Unwrapped**, and **Emails Cleaned**) plus per-alias badges. No URLs or email content are ever stored, and the visible `[freelay-notice]` banner stays clean (details are placed in an `X-Freelay-Trackers-Stripped` header).

### Replying or Sending (Outbound)

```text
Your Gmail Inbox (From: owner@gmail.com)
   │  (To: ra_9f8k2m4p...@example.com)
   ▼
freelay Worker
   ├─ Verifies your Gmail envelope + DKIM/DMARC authentication
   ├─ Scrubs your real email, redacted names, & Gmail Message-IDs
   └─ Sends to billing@shop.com as shop.a8f3k2@example.com
   ▼
billing@shop.com  (only ever sees shop.a8f3k2@example.com)
```

> **Zero Content Stored at Rest:** `freelay` never writes email bodies, subjects, or attachments to disk or its database. Only alias metadata, opaque reverse-alias mappings, catch-all settings, and deleted-alias tombstones live in D1.

---

## 2. Signing In & Navigating the Dashboard

1. Open your Worker URL in any mobile or desktop browser: `https://freelay.example.com`.
2. Enter your **`ADMIN_API_KEY`** and click **Sign In**.
   - **Never** enter `BITWARDEN_API_KEY` here—that key is create-only and is rejected with `403 Forbidden`.
   - Signing in sets a hardened `__Host-freelay_session` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`) valid for **30 days**.
3. **Mobile tip:** Save `ADMIN_API_KEY` as a login item in Bitwarden for `https://freelay.example.com`, and use your browser's **Add to Home Screen** menu to pin the mobile-first dashboard like a native app.
4. **Signing Out:** Clicking **Sign Out** clears your cookie and increments the server-side `session_epoch`, immediately invalidating any older session cookies across all devices.

---

## 3. Creating Aliases (3 Ways)

### Option 1: Bitwarden (Firefox Extension & Android App)

Use Bitwarden when signing up for websites or apps so every account automatically gets a unique, site-prefixed alias (e.g., `netflix.k8m2p9@example.com`) saved directly into your vault entry.

#### Setup (One-Time Per Device)

Use **`BITWARDEN_API_KEY`** (never `ADMIN_API_KEY`)—it can *only* create new aliases and cannot view, modify, or delete existing ones.

- **SimpleLogin Mode (Recommended):**
  1. Open Bitwarden → **Generator** → **Username** → **Forwarded email alias**.
  2. **Service:** Select **SimpleLogin**.
  3. **Self-host server URL:** `https://freelay.example.com` *(no trailing slash)*.
  4. **API Key:** Paste your **`BITWARDEN_API_KEY`**.
- **addy.io Mode (Alternative):**
  1. Open Bitwarden → **Generator** → **Username** → **Forwarded email alias**.
  2. **Service:** Select **addy.io** (or AnonAddy).
  3. **Self-host server URL:** `https://freelay.example.com` *(no trailing slash)*.
  4. **API Access Token:** Paste your **`BITWARDEN_API_KEY`**.
  5. **Domain:** Enter your `ALIAS_DOMAIN` (e.g., `example.com`).

#### Generating Aliases While Signing Up

- **Firefox Extension:** When creating a new login on `https://auth.netflix.com/login`, click the username generator → **Forwarded email alias**. `freelay` extracts the domain brand and returns `netflix.<6-chars>@example.com`.
- **Android App:** With Bitwarden **Autofill + Inline Autofill** enabled, generating a forwarded email inside a native app sends the `androidapp://` package identifier (e.g., `androidapp://com.chase.sig.android` → `chase.<6-chars>@example.com`).
- **Website/Note Metadata:** Bitwarden's target site/app and optional note are stored automatically on the alias card so you can always see where an alias came from.

---

### Option 2: Quick Create in the Dashboard

Use **Quick Create Alias** on `https://freelay.example.com` when you want a clean, memorable address to say aloud or type manually (for example, at a doctor's office or utility company):

1. **Custom local-part:** Type a short name (e.g., `dentist` → `dentist@example.com`), or **leave it blank** to generate an 8-character random alias.
2. **Optional note:** Add context (up to 500 characters, e.g., `Smile Dental 2026`).
3. Tap **Create & Copy** — the new alias is created and copied straight to your clipboard.

> **Reserved Local-Parts:** `freelay` blocks `ra_*` prefixes (reserved exclusively for reverse-alias reply routing) as well as infrastructure addresses (`postmaster`, `abuse`, `dmarc`, `bounce-alert`, `cf-bounce`, `mailer-daemon`, `hostmaster`, `webmaster`, `noreply`, `no-reply`).

---

### Option 3: Catch-All Addresses (Make Up Aliases On the Fly)

With Catch-All enabled, you don't even have to open the dashboard before giving out an email address. Just invent one on the spot (e.g., `parking-ticket@example.com` or `acme.hardware@example.com`)—when the first email arrives, `freelay` automatically creates the alias record in D1, records `source_hostname: "catch-all"`, and forwards the message to your inbox.

Open the **Catch-All Control Panel** in the dashboard to switch modes **live with zero redeploys**:

| Mode | Button Label | Behavior for Unknown Addresses | Best For |
| :--- | :--- | :--- | :--- |
| **`disabled`** | **Off** | Rejects all mail to addresses that don't already exist (`Address does not exist`). | Maximum spam immunity once your accounts are set up. |
| **`rules`** | **Wildcard Rules** | Auto-creates aliases **only** when the local-part matches an enabled glob rule; rejects everything else. | Structured on-the-fly naming (e.g., `shop.*`, `go-*`, `*.vip`). |
| **`all`** | **Open Catch-All** | Auto-creates **any** valid RFC 5321 local-part on first inbound email (except reserved names and deleted tombstones). | Everyday convenience when giving emails aloud or in person. |

#### Using Wildcard Rules (`rules` mode)

1. Expand **Catch-All Control Panel** and select **Wildcard Rules**.
2. In the **Wildcard pattern** box, enter a glob pattern (`*` matches any characters, `?` matches a single character) plus an optional **Rule note**, then click **Add Rule**:
   - `go-*` — matches `go-airline@example.com`, `go-gym@example.com`
   - `shop.*` — matches `shop.target@example.com`, `shop.rei@example.com`
   - `*.2026` — matches `conference.2026@example.com`
3. Each rule can be toggled **Disable** / **Enable** or **Delete** anytime. *(Patterns starting with `ra_` are always blocked.)*

#### Deleted-Alias Tombstones (`Blocked (Deleted) Addresses`)

If an alias starts getting spam and you **Delete** it:
- `freelay` permanently records its local-part in **Blocked (Deleted) Addresses** (`blocked_local_parts`).
- Even if **Open Catch-All** or **Wildcard Rules** is turned on—or someone calls the Bitwarden API with `BITWARDEN_API_KEY`—that deleted address **cannot be resurrected** and future mail to it is rejected.
- To intentionally bring a blocked address back later, expand **Blocked (Deleted) Addresses** inside **Catch-All Control Panel** and click **Unblock** (or re-create it manually as admin in **Quick Create Alias**).

---

## 4. Receiving Mail & Working With `freelay` in Gmail

### How Messages Look in Your Inbox

When `billing@vendor.com` emails your alias `shop.a8f3k2@example.com`, `freelay` delivers it to your Gmail inbox looking like:

- **From (Display Name):** `Acme Billing (billing@vendor.com via shop.a8f3k2)`
- **From / Reply-To (Email):** `ra_9f8k2m4p7q1x3z5w8y2b1c4d6e8f0a2b@example.com`

Why? Because Gmail sends replies to the `Reply-To` / `From` address (`ra_<token>@example.com`), which routes back through `freelay` to `billing@vendor.com` while rewriting the sender back to `shop.a8f3k2@example.com`.

### Understanding `[freelay-notice]` Banners & `[UNVERIFIED]` Tags

When something needs your attention, `freelay` prepends a yellow **`[freelay-notice]`** box at the top of the email (and automatically strips it out if you reply):

- **`[UNVERIFIED]` in the sender name + `Warning: Sender failed SPF/DKIM/DMARC verification.`:**
  The sender failed email authentication checks. Treat links, invoices, or password-reset requests in that email with extra caution—it may be spoofed or phishing.
- **`Reply-To differs from From: ...`:**
  The external sender set a `Reply-To` address different from their visible `From` address. `freelay` routes your `ra_<token>` to the `Reply-To` target and discloses the mismatch so you aren't tricked into replying to an unexpected third party.
- **`CC reverse-aliases: colleague@partner.com -> ra_...`:**
  If someone CC'd other external recipients on a verified email, `freelay` pre-creates `ra_<token>` reverse-aliases for up to 20 external CC recipients so you can copy them into your reply without leaking your real email.
- **`Note: N additional attachment(s) omitted (32-attachment relay limit).`:**
  Up to 32 attachments are relayed per email; extras beyond 32 are omitted.

*(Note on very large emails: `freelay` enforces a **15 MB** in-memory parse limit (`MAX_PARSE_BYTES`). By default (`ALLOW_RAW_FORWARD_FALLBACK="false"`), oversized inbound messages are rejected with a bounce rather than falling back to raw forwarding, protecting your privacy.)*

### Useful Gmail Search & Filter Tips

- **Find every email sent to a specific alias:** Search `"via shop.a8f3k2"` or `"via dentist"` in Gmail's search bar.
- **Keep delivery alerts visible:** Create a Gmail filter matching `from:(bounce-alert@example.com)` and apply a label like **Freelay Alerts** or mark **Never send to Spam**.
- **Spot unverified senders fast:** Search `"[UNVERIFIED]"` in Gmail.

---

## 5. Replying & Sending Cold Emails From Gmail

### Replying to Any Email

1. Open the email in Gmail and click **Reply** (make sure you are sending from your configured **`OWNER_EMAIL`** Gmail account—not a secondary Gmail account or alias).
2. Confirm the **To** address is `ra_<token>@example.com`.
3. Write your reply and hit **Send**. `freelay` strips your personal metadata, swaps your sender back to your alias (`shop.a8f3k2@example.com`), and sends it to the recipient.

### Sending a Brand-New Cold Email ("Compose as Alias")

When you need to email someone *first* using one of your aliases:

1. Open `https://freelay.example.com` and go to **Compose as Alias (Send Cold Email)**.
2. Select the **Alias** you want to send from (e.g., `support.x8k2@example.com`).
3. Enter the **External recipient** (e.g., `support@vendor.com`) and an **Optional subject**.
4. Tap **Generate Reverse-Alias**.
5. Tap **Open in Gmail / Mail App** (opens a pre-addressed `mailto:` draft) or **Copy Reverse-Alias** and paste `ra_<token>@example.com` into Gmail's **To** field.

### Reusing Past Contacts (`Known Contacts`)

Every alias card on the dashboard has a **Known Contacts** button. Expand it to see every external correspondent linked to that alias, along with **Copy Reverse-Alias** and **Mail** buttons so you can email them again anytime.

### Replying to CC'd Recipients

Cloudflare's outbound `send_email` binding sends to one recipient per message. If you want to reply to someone who was CC'd on an inbound email, copy their pre-created `ra_<token>@example.com` address from the `[freelay-notice]` banner (or from **Known Contacts** on that alias card) and send to that `ra_<token>` address.

### Automatic Outbound Privacy Scrubbing (and Gmail Hygiene Tips)

Before any outbound email leaves `freelay`, the Worker automatically scrubs:
- **`OWNER_EMAIL` variants** (including Gmail dots like `o.w.n.e.r@gmail.com`, `+tags`, `googlemail.com`, and URL-encoded `%2B` / `%40` forms) across body text, HTML, subjects, attachment filenames, `.ics` calendar invites, `.vcf` vCards, and nested `.eml` attachments.
- **Configured `OWNER_REDACT_NAMES`** (even when line-wrapped or separated by non-breaking spaces in Gmail's *"On ..., Jane Doe wrote:"* quote headers).
- **Internal relay artifacts:** `[freelay-notice]` banners, `ra_<token>@example.com` strings, `/api/unsubscribe/...` links, `Received` / `DKIM-Signature` / `ARC-*` / `X-Google-*` headers, and `@mail.gmail.com` / `@example.com` Message-IDs.

**Two quick habits for zero leaks:**
1. **Set `OWNER_REDACT_NAMES`:** If your Gmail account sends with your real name (e.g., `Jane Doe`), run `npx wrangler secret put OWNER_REDACT_NAMES -c wrangler.local.jsonc` and enter `Jane Doe,Jane` so Gmail's quoted reply headers are automatically scrubbed too.
2. **Watch your email signature:** `freelay` scrubs your email and configured `OWNER_REDACT_NAMES`, not arbitrary phone numbers or company names in a custom Gmail signature. Keep your Gmail signature minimal (or delete it) when replying through aliases.

---

## 6. Stopping Spam: Mute vs. 1-Click Unsubscribe vs. Delete

| Action | How to Trigger | What Happens to Future Mail | Reversible? | Notifies Spammer? |
| :--- | :--- | :--- | :--- | :--- |
| **Mute** | Tap **Mute** on the alias card in the Dashboard | Silently accepted and dropped (not forwarded to Gmail) | Yes — tap **Enable** anytime | **No** (quietly absorbed) |
| **1-Click Gmail Unsubscribe** | Click Gmail's **Unsubscribe** link at the top of the email | Same as **Mute** (`enabled = 0`) without contacting the external sender | Yes — tap **Enable** anytime (rotates `unsub_version` so old links expire) | **No** (never contacts sender) |
| **Delete** | Tap **Delete** → **Confirm Delete** on the alias card | Permanently rejected (`Address does not exist`) and added to **Blocked (Deleted) Addresses** | Only by tapping **Unblock** or re-creating as admin | Yes (SMTP bounce) |

> **Safe Link Prefetching:** Opening an unsubscribe URL in a browser (`GET /api/unsubscribe/:token`) only renders a **Mute Alias** confirmation page—it never mutates state until a real `POST` occurs (either from Gmail's RFC 8058 one-click button or by clicking **Mute Alias** on the page).

---

## 7. Bounce & Delivery Failure Alerts

`freelay` alerts you two ways if an outbound email fails to deliver:

1. **Synchronous Send Rejection:** If Cloudflare rejects your outbound relay immediately (for example, an invalid recipient or suppressed domain), `freelay` rejects the message inline so Gmail posts a bounce notice right inside your email thread.
2. **Asynchronous Bounce & Complaint Alerts (`bounce-alert@example.com`):** If a remote mail server bounces your message later or files a spam complaint, the `email-events` queue sends an email titled **`[Delivery Failed] <recipient>`** to your inbox showing:
   - Event type (`Hard Bounce`, `Soft Bounce`, or `Spam Complaint`)
   - Alias used (`your-alias@example.com`)
   - Failed recipient and original subject
   - Remote server SMTP status and diagnostic reason

---

## 8. Troubleshooting Quick Reference

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| **Outbound reply bounces with `Unauthorized outbound sender` or fails DMARC/DKIM** | You replied from a secondary Gmail address instead of `OWNER_EMAIL`, or spoofed the `From` header. | Send strictly from your verified `OWNER_EMAIL` Gmail inbox. |
| **Outbound reply bounces with `Alias is disabled or unknown`** | The `ra_<token>` belongs to a deleted/unknown alias, or the target alias was muted/deleted. | Re-enable the alias in the dashboard (or **Unblock** and re-create it if deleted). |
| **Dashboard login returns `403 Insufficient key scope`** | You entered `BITWARDEN_API_KEY` instead of `ADMIN_API_KEY`. | Sign in using `ADMIN_API_KEY`. Reserve `BITWARDEN_API_KEY` solely for Bitwarden clients. |
| **Bitwarden alias creation fails (`401` / `409` / `429`)** | Wrong key, trailing `/` on server URL, trying to create a deleted/tombstoned local-part, or hitting the 30/min `ALIAS_LIMITER` cap. | Remove any trailing `/` from `https://freelay.example.com`, verify `BITWARDEN_API_KEY`, or **Unblock** the local-part in the dashboard. |
| **Quoted reply in Gmail still showed your display name** | `OWNER_REDACT_NAMES` is empty or missing a variation of your name. | Run `npx wrangler secret put OWNER_REDACT_NAMES -c wrangler.local.jsonc` and enter comma-separated variants (e.g., `Full Name,First Name`). |
| **Need to update `OWNER_DISPLAY_NAME` or `OWNER_REDACT_NAMES` later** | Secrets are managed via Wrangler, not the dashboard UI. | Run `npx wrangler secret put <SECRET_NAME> -c wrangler.local.jsonc`; changes take effect immediately. |
