# freelay

Self-hosted, single-tenant, zero-trust serverless email aliasing and bidirectional reverse-alias relay running **100% natively on Cloudflare** (**Workers Paid**, **Email Routing**, **Email Sending**, **D1**, **Queues**, and **Workers Rate Limiting**) with **zero third-party email providers** and **zero email content stored at rest**.

Designed as a drop-in Apple Hide My Email replacement for a **Firefox + Android (Bitwarden + Gmail)** workflow.

> **Looking for day-to-day usage instructions?** See the **[User Guide](./user-guide.md)** for plain-English walkthroughs covering Bitwarden, catch-all addresses, Gmail workflows, cold emails, muting vs. deleting, and troubleshooting.

---

## Architecture Overview

- **Stateless Pass-Through Relay:** Email bodies, subjects, and attachments are never written to disk or database storage. D1 (`freelay-db`) stores only alias metadata (`aliases`, including per-alias `unsub_version`), opaque reverse-alias contact mappings (`reverse_aliases`), catch-all mode/rules and `session_epoch` (`settings`, `catch_all_rules`), and deleted-alias tombstones (`blocked_local_parts`).
- **Inbound Flow (`external -> alias@mail.example.com -> OWNER_EMAIL`, Flow A):**
  - Validates a single `From` header and verifies the topmost `mx.cloudflare.net` `Authentication-Results` header (with RFC 5322 comment stripping), requiring aligned authentication (`dmarc=pass`, or aligned `dmarc=none` with passing SPF/DKIM and DKIM `header.i` alignment); unverified or unaligned mail is tagged with an `[UNVERIFIED]` warning.
  - Upserts an opaque `ra_<token>@mail.example.com` reverse-alias per external sender (and pre-creates tokens for external `Cc` recipients) and re-originates to `OWNER_EMAIL` via `env.OWNER_EMAIL_SENDER` (when configured for platform-level recipient isolation) or `env.EMAIL.send()`.
  - Runs **Tracker Protection** (`src/services/tracker-stripper.ts`, default `"full"`) via native Rust-backed `HTMLRewriter`: strips spy tracking pixels (ESP domains, CNAME-resilient path patterns, and DOM/CSS + URL-entropy heuristics while protecting `cid:`, `data:`, and static spacer GIFs), CSS `background-image` / `@import` beacons, legacy `background` attributes, tracking stylesheets, UTM/ad/CRM link parameters, and offline static redirect wrappers (zero outbound `fetch()` calls). Records only aggregate integer counters in D1 (`tracker_stats` + per-alias counts) and emits an `X-Freelay-Trackers-Stripped` header without cluttering the visible `[freelay-notice]` banner.
  - Injects an **HKDF-SHA256**-signed RFC 8058 `List-Unsubscribe` + `List-Unsubscribe-Post` header (versioned with per-alias `unsub_version`, stripping external `mailto:` unsubscribes) so Gmail's native **Unsubscribe** button mutes the alias in one tap without leaking `OWNER_EMAIL`.
  - Enforces a pre-stream 15 MB size guard (`MAX_PARSE_BYTES`) and retries attachment send errors body-only before considering fallback. `ALLOW_RAW_FORWARD_FALLBACK` defaults to `"false"` (fail-closed privacy: oversized or unsendable inbound messages are rejected without calling `message.forward()`); opting into `"true"` falls back to `message.forward(OWNER_EMAIL)` while dispatching a threaded `[freelay Security Warning]` email on both `size-limit` and `send-error`.
- **Outbound Flow (`OWNER_EMAIL -> ra_<token>@mail.example.com -> external`, Flow B):**
  - Performs **zero-oracle pre-auth verification** before revealing reverse-alias validity or size rejection: checks envelope sender match against `OWNER_EMAIL`, single-`From` validation, and cryptographic verification of the topmost `mx.cloudflare.net` `Authentication-Results` header (`dmarc=pass` and domain-aligned `dkim=pass` with DKIM `header.i` validation).
  - Scrubs `OWNER_EMAIL` (including Gmail dot/`+tag`/`googlemail.com` variants and URL-encoded `%2B`/`%40` forms), `OWNER_REDACT_NAMES` (including wrapped/whitespace-folded and Unicode-NBSP names), `Subject` headers, attachment filenames, `/api/unsubscribe/<token>` URLs, folded `.ics`/`.vcf` attachments, recursively parsed/rebuilt `.eml` attachments (including Base64/QP inner parts), internal `data-freelay-banner` / `[freelay-notice]` blocks, internal `ra_<token>` strings, and `@mail.gmail.com` / `@ALIAS_DOMAIN` Message-IDs before sending via `env.EMAIL.send()`.
  - Rejects failed deliveries directly (`message.setReject("Outbound relay delivery failed")`) so Gmail posts an immediate bounce in-thread.
- **Asynchronous Bounce & Complaint Alerts (`queue`, Flow C):**
  - Consumes `cf.email.sending.message.bounced` and `cf.email.sending.message.complained` events from the `email-events` queue and sends Delivery Status Notifications from `bounce-alert@mail.example.com` to `OWNER_EMAIL` (routing via `env.OWNER_EMAIL_SENDER` when bound, with strict loop guards).
- **Hardened HTTP & Auth Plane:**
  - Disables default shadow origins (`workers_dev: false`, `preview_urls: false`), enforces strict HTTPS with HSTS (`Strict-Transport-Security`), and caps HTTP request bodies at **16 KB** (`413 Payload Too Large`).
  - Protects endpoints with `AUTH_LIMITER` (`10` req / `60s`) and `ALIAS_LIMITER` (`30` req / `60s`), normalizing native IPv6 addresses to `/64` while isolating embedded IPv4 addresses for `::ffff:0:0/96` and NAT64 `64:ff9b::/96`.
  - Enforces `>= 32`-character non-placeholder secrets for `ADMIN_API_KEY`, `BITWARDEN_API_KEY`, and optional `HMAC_SECRET` (with distinct admin vs. Bitwarden keys), derives domain-separated **HKDF-SHA256** subkeys, and supports instant global logout revocation via D1 `session_epoch`.

---

## Prerequisites

1. **Cloudflare Workers Paid plan** (`$5/mo`) — required for extended Worker CPU limits, unmetered `env.EMAIL.send()` delivery to verified `OWNER_EMAIL`, 3,000 included external outbound emails/month, and 1,000,000 included Queue operations/month.
2. **Custom domain on Cloudflare DNS** — onboarded for your zone apex alias domain (e.g., `example.com`, required for Cloudflare Email Routing's Catch-All rule) and Worker HTTPS origin (e.g., `https://freelay.example.com`).
3. **Destination inbox (`OWNER_EMAIL`)** — e.g., `owner@gmail.com`, verified as a Cloudflare Email Routing destination address.
4. **Node.js & Wrangler CLI** (`wrangler` `^4.171.0` installed as a dev dependency).

---

## Cloudflare Provisioning & Deployment

### 1. Clone (or Fork), Install Dependencies & Authenticate Wrangler

```bash
git clone https://github.com/dubiza/freelay.git
cd freelay
npm install
npx wrangler login
```

Create a personal, gitignored Wrangler config copy so your real D1 `database_id`, personal alias domain, and custom domain route are never accidentally committed to a public fork (and pulling upstream updates into `wrangler.jsonc` won't cause merge conflicts):

```bash
cp wrangler.jsonc wrangler.local.jsonc
```

### 2. Create & Migrate the D1 Database

Create the `freelay-db` database:

```bash
npx wrangler d1 create freelay-db
```

Copy the returned `database_id` into your gitignored **`wrangler.local.jsonc`** under `d1_databases[0].database_id`, replacing the placeholder `00000000-0000-0000-0000-000000000000`:

```jsonc
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "freelay-db",
      "database_id": "<your-d1-database-id>",
      "migrations_dir": "migrations"
    }
  ],
```

Apply the database migrations (`migrations/0001_init.sql` through `migrations/0004_tracker_protection.sql`, which are applied automatically in order) to the remote database:

```bash
npx wrangler d1 migrations apply freelay-db --remote -c wrangler.local.jsonc
```

### 3. Configure `wrangler.local.jsonc` Variables, Bindings & Custom Domain Route

Update `"vars"` in **`wrangler.local.jsonc`** for your domain:

```jsonc
  "vars": {
    "ALIAS_DOMAIN": "mail.example.com",
    "PUBLIC_BASE_URL": "https://freelay.example.com",
    "DEFAULT_CATCH_ALL_MODE": "disabled",
    "ALIAS_PREFIX_MODE": "hostname",
    "MAX_PARSE_BYTES": "15728640",
    "ALLOW_RAW_FORWARD_FALLBACK": "false"
  }
```

| Variable | Description |
| :--- | :--- |
| `ALIAS_DOMAIN` | Domain used for aliases and reverse-aliases. Must be a **zone apex domain** (e.g., `example.com`) for Cloudflare Email Routing's Catch-All → Worker rule (unless a subdomain is configured as its own Cloudflare zone); committed `wrangler.jsonc` uses `mail.example.com` as an offline test placeholder. |
| `PUBLIC_BASE_URL` | HTTPS origin of the Worker (e.g., `https://freelay.example.com`). Required for RFC 8058 `List-Unsubscribe` URLs and HSTS/HTTPS origin checks. Must start with `https://`. |
| `DEFAULT_CATCH_ALL_MODE` | Initial fallback policy before overridden in the Web UI (`"disabled"`, `"rules"`, or `"all"`). |
| `DEFAULT_TRACKER_STRIPPING_MODE` | Initial inbound tracker protection mode before overridden in the Web UI (`"full"` default, `"pixels_only"`, or `"disabled"`). |
| `ALIAS_PREFIX_MODE` | `"hostname"` prepends extracted site/app brand (e.g., `netflix.a8f3k2@...`); `"random"` generates 8 random characters. |
| `MAX_PARSE_BYTES` | Maximum raw MIME bytes parsed in-memory (`"15728640"` = 15 MB). |
| `ALLOW_RAW_FORWARD_FALLBACK` | `"false"` (default, recommended) rejects oversized (>15 MB) or unsendable inbound messages without ever calling `message.forward()`; `"true"` falls back to `message.forward(OWNER_EMAIL)` and dispatches a threaded `[freelay Security Warning]` email on both `size-limit` and `send-error`. |

#### Shadow-Origin Lockdown & Rate Limiters

`wrangler.jsonc` sets `"workers_dev": false` and `"preview_urls": false` so the Worker is never exposed on default `*.workers.dev` or preview subdomains—keep these disabled in `wrangler.local.jsonc`. Both `AUTH_LIMITER` (`10` req / `60s`) and `ALIAS_LIMITER` (`30` req / `60s`) are bound under `"ratelimits"` and apply IPv6 `/64` prefix normalization (with embedded IPv4 extraction for IPv4-mapped `::ffff:0:0/96` and NAT64 `64:ff9b::/96` addresses).

#### Custom Domain Route

Attach your custom domain (e.g., `freelay.example.com`) to the `freelay` Worker in the Cloudflare Dashboard or by adding `"routes"` in `wrangler.local.jsonc`:

```jsonc
  "routes": [
    {
      "pattern": "freelay.example.com",
      "custom_domain": true
    }
  ],
```

#### Optional `OWNER_EMAIL_SENDER` Recipient Isolation

For platform-level recipient isolation on Flow A (inbound mail to owner) and Flow C (bounce/complaint alerts to owner), you can add a second `send_email` binding named `OWNER_EMAIL_SENDER` in your gitignored **`wrangler.local.jsonc`** with `destination_address` locked to your verified `OWNER_EMAIL`:

```jsonc
  "send_email": [
    {
      "name": "EMAIL"
    },
    {
      "name": "OWNER_EMAIL_SENDER",
      "destination_address": "owner@gmail.com"
    }
  ],
```

When `OWNER_EMAIL_SENDER` is bound, Flow A and Flow C send exclusively through it so Cloudflare enforces at the platform layer that those flows can never deliver to any recipient other than `OWNER_EMAIL`, while `EMAIL` continues to handle outbound Flow B replies to external recipients. (Keep `OWNER_EMAIL_SENDER` only in gitignored `wrangler.local.jsonc` so your real `OWNER_EMAIL` is never committed.)

### 4. Create the Bounce & Complaint Queue

Create the `email-events` queue bound in `wrangler.local.jsonc`:

```bash
npx wrangler queues create email-events
```

After enabling Email Sending in Step 5, you will subscribe `email-events` to bounce and complaint lifecycle events in Step 8.

### 5. Enable Email Routing, Email Sending & Verify `OWNER_EMAIL`

Enable Cloudflare Email Routing and Email Sending on your zone apex domain, and register `OWNER_EMAIL` as a verified destination address:

```bash
# 1. Enable Email Routing on your Cloudflare zone
npx wrangler email routing enable example.com

# 2. Enable Email Sending on your alias apex domain
npx wrangler email sending enable example.com

# 3. Add and verify your destination address (check your inbox for the verification email)
npx wrangler email routing addresses create owner@gmail.com
```

### 6. Deploy the Worker

Deploy `freelay` first so the Worker exists on Cloudflare before attaching secrets or binding the Email Routing Catch-All rule:

```bash
npm run deploy:local
# Equivalent to: npx wrangler deploy -c wrangler.local.jsonc
```

### 7. Set Worker Secrets

Generate independent high-entropy keys (minimum **32 characters** enforced at runtime; 32 bytes / 64 hex chars recommended):

```bash
# Run twice for ADMIN_API_KEY and BITWARDEN_API_KEY (and optionally a third time for HMAC_SECRET)
openssl rand -hex 32
```

`ADMIN_API_KEY` and `BITWARDEN_API_KEY` **must be distinct** and at least 32 characters each. If you also configure `HMAC_SECRET`, it must also be at least 32 characters (if omitted, HKDF-SHA256 subkeys are derived from `ADMIN_API_KEY`).

Store your secrets in Cloudflare Workers (`wrangler.jsonc`, `wrangler.local.jsonc`, and git must never contain real emails, names, or secrets):

```bash
npx wrangler secret put OWNER_EMAIL -c wrangler.local.jsonc
# Enter: owner@gmail.com

npx wrangler secret put OWNER_DISPLAY_NAME -c wrangler.local.jsonc
# Enter: "" (leave empty to send outbound mail as bare alias@example.com with zero personal name)

npx wrangler secret put OWNER_REDACT_NAMES -c wrangler.local.jsonc
# Enter comma-separated names to scrub from quoted Gmail replies, e.g.: Jane Doe,Jane

npx wrangler secret put ADMIN_API_KEY -c wrangler.local.jsonc
# Enter first 64-hex secret (>= 32 chars, used for Web UI login and /api/manage/*)

npx wrangler secret put BITWARDEN_API_KEY -c wrangler.local.jsonc
# Enter second distinct 64-hex secret (>= 32 chars, create-only scope for Bitwarden clients)

# Optional: dedicated HKDF-SHA256 signing secret (defaults to ADMIN_API_KEY if omitted; >= 32 chars if set)
npx wrangler secret put HMAC_SECRET -c wrangler.local.jsonc
```

*(Tip: You can also upload all secrets atomically from a temporary `chmod 600` JSON file via `npx wrangler secret bulk <file> -c wrangler.local.jsonc` and delete the file immediately afterward.)*

### 8. Bind Catch-All Email Routing Rule to `freelay` & Subscribe Bounce Events

Point your zone apex Catch-All rule to the deployed `freelay` Worker in the Cloudflare Dashboard (**Email** → **Email Routing** → **Routing rules** → **Catch-all address** → **Edit**):
- Set **Action** to **Send to a Worker**
- Select **`freelay`**
- Set status to **Active**

*(Note: `wrangler email routing rules update` in `wrangler 4.x` currently restricts `catch-all` to `forward`/`drop`; advanced users automating via API can alternatively use `cf email-routing rules catch-all update` or Cloudflare's Email Routing Catch-All API.)*

> **Why Send to Worker for Catch-All?**
> Forwarding every address on `example.com` directly to the `freelay` Worker lets `freelay` enforce your active policy (`Off`, `Wildcard Rules`, or `Open Catch-All`), check `blocked_local_parts` tombstones, and route `ra_<token>` outbound replies dynamically from the Web UI in real time—without ever editing Cloudflare DNS or routing rules again. (Cloudflare Email Routing supports Catch-All rules on **zone apex domains** only, not subdomains.)

Finally, subscribe `email-events` to Email Sending bounce and complaint events (`message.bounced`, `message.complained`) using Wrangler:

```bash
# Find your Zone ID first with: npx wrangler email routing list
npx wrangler queues subscription create email-events \
  --source email.sending \
  --events message.bounced,message.complained \
  --zone-id <your-zone-id> \
  --domain example.com
```

Or in the Cloudflare Dashboard under **Queues** → **`email-events`** → **Event Subscriptions** → **Add subscription** (Source: **Email Sending (`email.sending`)**, Domain: `example.com`, Events: `message.bounced`, `message.complained`).

---

## Required DNS & DMARC Records

When you run `wrangler email routing enable` and `wrangler email sending enable`, Cloudflare automatically configures the required **MX**, **SPF (`TXT`)**, **DKIM (`TXT`)** (`cf2024-1._domainkey` and `cf-bounce._domainkey`), and a default **`_dmarc` (`TXT`)** record (`v=DMARC1; p=reject;`) for `example.com` (check **DNS** → **Records** in the Cloudflare Dashboard to confirm all Email Routing and Email Sending records show **Verified**).

If you want to enforce strict DKIM alignment alongside relaxed SPF alignment, **edit the existing `_dmarc` TXT record in place** (do **not** create a second `_dmarc` TXT record, as multiple DMARC records cause a `permerror`):

| Type | Name | Content |
| :--- | :--- | :--- |
| `TXT` | `_dmarc` *(apex domain, e.g., `example.com`)* | `v=DMARC1; p=reject; adkim=s; aspf=r;` |

- `p=reject` instructs receivers to reject unauthenticated mail claiming `@example.com`.
- `adkim=s` enforces strict DKIM alignment with Cloudflare Email Sending's DKIM signature.
- `aspf=r` allows relaxed SPF alignment.

---

## Bitwarden Client Configuration

`freelay` implements Bitwarden's native self-hosted **SimpleLogin** and **addy.io** username-generator protocols with scoped CORS (`Access-Control-Allow-Origin: *` on Bitwarden endpoints only).

### Least-Privilege `BITWARDEN_API_KEY` Scope

Always configure Bitwarden clients with `BITWARDEN_API_KEY`—**never** `ADMIN_API_KEY`:
- `BITWARDEN_API_KEY` is **create-only**: it is accepted exclusively by `POST /api/alias/random/new` and `POST /api/v1/aliases` (protected by `ALIAS_LIMITER` at 30 req/60s).
- Requests presenting `BITWARDEN_API_KEY` to `POST /login` or any `/api/manage/*` endpoint are immediately rejected with **`403 Forbidden`** (`{ "error": "Insufficient key scope" }`).
- **Tombstone Containment:** `BITWARDEN_API_KEY` **cannot unblock deleted aliases**. If an alias local-part is recorded in `blocked_local_parts`, Bitwarden creation requests for that local-part remain blocked until explicitly unblocked or re-created by the admin.
- Even if a Bitwarden browser extension or mobile device is compromised, an attacker cannot log into the Web UI, list your aliases, read contacts, toggle/delete aliases, unblock tombstones, or change catch-all settings.

### Option A: SimpleLogin (Self-Hosted Mode)

Recommended for both **Bitwarden Android** (supports `androidapp://` native app brand extraction, e.g., `androidapp://com.chase.sig.android` → `chase.<rand>@mail.example.com`) and the **Bitwarden Firefox extension** (`https://auth.netflix.com/login` → `netflix.<rand>@mail.example.com`):

1. Open Bitwarden **Generator** → **Username** → **Forwarded email alias**.
2. Select **Service**: **SimpleLogin**.
3. **Self-host server URL**: `https://freelay.example.com` (`PUBLIC_BASE_URL`, no trailing slash).
4. **API Key**: paste your `BITWARDEN_API_KEY`.

### Option B: addy.io (Self-Hosted Mode)

1. Open Bitwarden **Generator** → **Username** → **Forwarded email alias**.
2. Select **Service**: **addy.io** (or AnonAddy).
3. **Self-host server URL**: `https://freelay.example.com` (`PUBLIC_BASE_URL`, no trailing slash).
4. **API Access Token**: paste your `BITWARDEN_API_KEY`.
5. **Domain**: `mail.example.com` (`ALIAS_DOMAIN`).

*(Tip: On Android, enable Bitwarden Autofill + Inline Autofill so generating a forwarded email inside native apps sends the `androidapp://` identifier automatically.)*

---

## Web Dashboard & Daily Usage

For a complete step-by-step walkthrough of daily workflows—including Bitwarden setup, catch-all policies, Gmail search/reply/cold-email tips, `[freelay-notice]` banners, muting vs. deleting, and troubleshooting—read the **[User Guide (`user-guide.md`)](./user-guide.md)**.

Open `https://freelay.example.com` (`GET /`) on your phone or desktop and sign in with `ADMIN_API_KEY` (sets an `HttpOnly; Secure; SameSite=Strict` `__Host-freelay_session` cookie valid for 30 days, protected by `AUTH_LIMITER`, same-origin CSRF checks, and server-side `session_epoch` revocation on `POST /logout`).

- **Quick Create (Custom or Random Alias):** Enter an optional local-part (e.g., `dentist` → `dentist@mail.example.com`) or leave blank for a random 8-character alias, add an optional note, and tap **Create & Copy**.
- **Live Catch-All & Tombstones:** Expand the **Catch-All Control** panel to switch live without redeploying:
  - **Off (`disabled`):** Rejects unknown recipients (`Address does not exist`).
  - **Wildcard Rules (`rules`):** Auto-creates aliases matching enabled glob patterns (`go-*`, `*.vip`, `shop.*`) and rejects all others.
  - **Open Catch-All (`all`):** Auto-creates any valid RFC 5321 address on first inbound email (`ra_*` and reserved infrastructure names like `postmaster`, `abuse`, `dmarc`, `bounce-alert`, `cf-bounce` are always blocked).
  - **Deleted-Alias Tombstones:** Deleting an alias permanently rejects future inbound mail to that address and records it in `blocked_local_parts`, preventing active catch-all modes or `BITWARDEN_API_KEY` requests from resurrecting it. Re-creating the alias manually as admin or tapping **Unblock** in the **Blocked (Deleted) Addresses** drawer clears the tombstone.
- **Cold Compose ("Send Cold Email"):** Pick an alias, enter an external recipient email and optional subject, and generate a `ra_<token>@mail.example.com` reverse-alias with 1-tap **Copy Reverse-Alias** and **Open in Mail App** (`mailto:`) buttons.
- **Alias Management & Known Contacts:** Search aliases, edit notes inline, toggle **Mute** / **Enable** (muted aliases silently drop inbound mail without notifying spammers; re-enabling rotates `unsub_version` so prior unsubscribe links cannot be replayed), delete aliases, or expand **Known Contacts** to copy/mail any `ra_<token>` contact.
- **1-Click Gmail Unsubscribe:** Clicking **Unsubscribe** in Gmail sends a `POST` to `/api/unsubscribe/:token` (verified via HKDF-derived HMAC and current `unsub_version`) to mute the alias (`enabled = 0`) without contacting the external sender. Opening the URL via `GET` renders a confirmation page without mutating state so link prefetchers cannot disable aliases.

---

## Local Development & Testing

Create a gitignored `.dev.vars` file from the template:

```bash
cp .dev.vars.example .dev.vars
```

Edit `.dev.vars` with local placeholder or test values (`OWNER_EMAIL`, `OWNER_DISPLAY_NAME`, `OWNER_REDACT_NAMES`, `ADMIN_API_KEY`, `BITWARDEN_API_KEY`, and optionally `HMAC_SECRET` — ensuring keys are `>= 32` characters and `ADMIN_API_KEY !== BITWARDEN_API_KEY`).

Run type generation, strict TypeScript checking, and the full `workerd`/Miniflare Vitest suite:

```bash
# Generate Cloudflare Worker binding types (worker-configuration.d.ts)
npm run typegen

# Strict TypeScript type check
npm run typecheck

# Run the full test suite inside @cloudflare/vitest-plugin (workerd + D1)
npm test

# Or run all checks together
npm run check
```

Start a local dev server when needed:

```bash
# Uses placeholder wrangler.jsonc
npm run dev

# Uses your gitignored wrangler.local.jsonc
npm run dev:local
```

---

## Security & License

- See [SECURITY.md](./SECURITY.md) for private vulnerability reporting, security controls, and self-hosting hygiene.
- Licensed under the [MIT License](./LICENSE).
