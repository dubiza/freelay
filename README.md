# freelay

Self-hosted, single-tenant, zero-trust serverless email aliasing and bidirectional reverse-alias relay running **100% natively on Cloudflare** (**Workers Paid**, **Email Routing**, **Email Sending**, **D1**, **Queues**, and **Workers Rate Limiting**) with **zero third-party email providers** and **zero email content stored at rest**.

Designed as a drop-in Apple Hide My Email replacement for a **Firefox + Android (Bitwarden + Gmail)** workflow.

---

## Architecture Overview

- **Stateless Pass-Through Relay:** Email bodies, subjects, and attachments are never written to disk or database storage. D1 (`freelay-db`) stores only alias metadata (`aliases`), opaque reverse-alias contact mappings (`reverse_aliases`), catch-all mode/rules (`settings`, `catch_all_rules`), and deleted-alias tombstones (`blocked_local_parts`).
- **Inbound Flow (`external -> alias@mail.example.com -> OWNER_EMAIL`):**
  - Verifies the topmost `mx.cloudflare.net` `Authentication-Results` header (with RFC 5322 comment stripping) and prepends an `[UNVERIFIED]` warning if SPF/DKIM/DMARC checks fail.
  - Upserts an opaque `ra_<token>@mail.example.com` reverse-alias per external sender (and pre-creates tokens for external `Cc` recipients) and re-originates via `env.EMAIL.send()` to `OWNER_EMAIL`.
  - Injects an HMAC-signed RFC 8058 `List-Unsubscribe` + `List-Unsubscribe-Post` header (stripping external `mailto:` unsubscribes) so Gmail's native **Unsubscribe** button mutes the alias in one tap without leaking `OWNER_EMAIL`.
  - Enforces a pre-stream 15 MB size guard (`MAX_PARSE_BYTES`) and zero-loss fallback via `message.forward(OWNER_EMAIL)`.
- **Outbound Flow (`OWNER_EMAIL -> ra_<token>@mail.example.com -> external`):**
  - Requires envelope sender match plus cryptographic verification on the topmost `mx.cloudflare.net` `Authentication-Results` header (`dmarc=pass` and domain-aligned `dkim=pass`).
  - Scrubs `OWNER_EMAIL` (including Gmail dot/`+tag`/`googlemail.com` variants), `OWNER_REDACT_NAMES`, internal `data-freelay-banner` notices, internal `ra_<token>` strings, and `@mail.gmail.com` / `@ALIAS_DOMAIN` Message-IDs before sending via `env.EMAIL.send()`.
  - Rejects failed deliveries directly (`message.setReject("Outbound relay delivery failed")`) so Gmail posts an immediate bounce in-thread.
- **Asynchronous Bounce & Complaint Alerts (`queue`):**
  - Consumes `cf.email.sending.message.bounced` and `cf.email.sending.message.complained` events from the `email-events` queue and sends Delivery Status Notifications from `bounce-alert@mail.example.com` to `OWNER_EMAIL` (with strict loop guards).

---

## Prerequisites

1. **Cloudflare Workers Paid plan** (`$5/mo`) — required for extended Worker CPU limits, unmetered `env.EMAIL.send()` delivery to verified `OWNER_EMAIL`, 3,000 included external outbound emails/month, and 1,000,000 included Queue operations/month.
2. **Custom domain on Cloudflare DNS** — onboarded for your alias domain (e.g., `mail.example.com`) and Worker HTTPS origin (e.g., `https://freelay.example.com`).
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

Apply the initial schema migration (`migrations/0001_init.sql`) to the remote database:

```bash
npx wrangler d1 migrations apply freelay-db --remote -c wrangler.local.jsonc
```

### 3. Configure `wrangler.local.jsonc` Variables & Custom Domain Route

Update `"vars"` in **`wrangler.local.jsonc`** for your domain:

```jsonc
  "vars": {
    "ALIAS_DOMAIN": "mail.example.com",
    "PUBLIC_BASE_URL": "https://freelay.example.com",
    "DEFAULT_CATCH_ALL_MODE": "disabled",
    "ALIAS_PREFIX_MODE": "hostname",
    "MAX_PARSE_BYTES": "15728640"
  }
```

| Variable | Description |
| :--- | :--- |
| `ALIAS_DOMAIN` | Domain used for aliases and reverse-aliases (e.g., `mail.example.com`). |
| `PUBLIC_BASE_URL` | HTTPS origin of the Worker (e.g., `https://freelay.example.com`). Required for RFC 8058 `List-Unsubscribe` URLs. Must start with `https://`. |
| `DEFAULT_CATCH_ALL_MODE` | Initial fallback policy before overridden in the Web UI (`"disabled"`, `"rules"`, or `"all"`). |
| `ALIAS_PREFIX_MODE` | `"hostname"` prepends extracted site/app brand (e.g., `netflix.a8f3k2@...`); `"random"` generates 8 random characters. |
| `MAX_PARSE_BYTES` | Maximum raw MIME bytes parsed in-memory (`"15728640"` = 15 MB). Larger inbound messages fall back to `message.forward(OWNER_EMAIL)`. |

Attach your custom domain (e.g., `freelay.example.com`) to the `freelay` Worker in the Cloudflare Dashboard or by adding `"routes"` in `wrangler.local.jsonc`:

```jsonc
  "routes": [
    {
      "pattern": "freelay.example.com",
      "custom_domain": true
    }
  ],
```

### 4. Create the Bounce & Complaint Queue

Create the `email-events` queue bound in `wrangler.local.jsonc`:

```bash
npx wrangler queues create email-events
```

After enabling Email Sending below, subscribe `email-events` to Cloudflare Email Sending delivery lifecycle events (`cf.email.sending.message.bounced` and `cf.email.sending.message.complained`) for `mail.example.com` in the Cloudflare Dashboard (**Email** → **Email Service / Sending** → **Event Notifications** → select queue `email-events`).

### 5. Enable Email Routing, Email Sending & Verify `OWNER_EMAIL`

Enable Cloudflare Email Routing and Email Sending for your zone/subdomain, and register `OWNER_EMAIL` as a verified destination address:

```bash
# 1. Enable Email Routing on your Cloudflare zone
npx wrangler email routing enable example.com

# 2. Enable Email Sending on your alias domain or subdomain
npx wrangler email sending enable mail.example.com

# 3. Add and verify your destination address (check your inbox for the verification email)
npx wrangler email routing addresses create owner@gmail.com
```

**Set the Catch-All Routing Rule to Send to Worker (`freelay`):**

In the Cloudflare Dashboard (**Email** → **Email Routing** → **Routing rules** → **Catch-all address**):
- Set **Action** to **Send to a Worker**
- Select **`freelay`**
- Set status to **Active**

> **Why Send to Worker for Catch-All?**
> Forwarding every address on `mail.example.com` directly to the `freelay` Worker lets `freelay` enforce your active policy (`Off`, `Wildcard Rules`, or `Open Catch-All`), check `blocked_local_parts` tombstones, and route `ra_<token>` outbound replies dynamically from the Web UI in real time—without ever editing Cloudflare DNS or routing rules again.

### 6. Set Worker Secrets

Generate two independent high-entropy keys (at least 32 bytes / 64 hex chars):

```bash
# Run twice to generate separate ADMIN_API_KEY and BITWARDEN_API_KEY values
openssl rand -hex 32
```

Store all 5 secrets in Cloudflare Workers (`wrangler.jsonc`, `wrangler.local.jsonc`, and git must never contain real emails, names, or secrets):

```bash
npx wrangler secret put OWNER_EMAIL -c wrangler.local.jsonc
# Enter: owner@gmail.com

npx wrangler secret put OWNER_DISPLAY_NAME -c wrangler.local.jsonc
# Enter: "" (leave empty to send outbound mail as bare alias@mail.example.com with zero personal name)

npx wrangler secret put OWNER_REDACT_NAMES -c wrangler.local.jsonc
# Enter comma-separated names to scrub from quoted Gmail replies, e.g.: Jane Doe,Jane

npx wrangler secret put ADMIN_API_KEY -c wrangler.local.jsonc
# Enter first 64-hex secret (used for Web UI login, /api/manage/*, and HMAC signing)

npx wrangler secret put BITWARDEN_API_KEY -c wrangler.local.jsonc
# Enter second 64-hex secret (create-only scope for Bitwarden clients)
```

### 7. Deploy

```bash
npm run deploy:local
# Equivalent to: npx wrangler deploy -c wrangler.local.jsonc
```

---

## Required DNS & DMARC Records

When you run `wrangler email routing enable` and `wrangler email sending enable`, Cloudflare configures the required **MX**, **SPF (`TXT`)**, and **DKIM (`CNAME` / `TXT`)** records for `mail.example.com` (check **DNS** → **Records** in the Cloudflare Dashboard to confirm all Email Routing and Email Sending records show **Verified**).

Add a strict **DMARC** `TXT` record at `_dmarc.mail.example.com` (or `_dmarc` if configuring your apex domain):

| Type | Name | Content |
| :--- | :--- | :--- |
| `TXT` | `_dmarc.mail` *(for `mail.example.com`)* | `v=DMARC1; p=reject; adkim=s; aspf=r;` |

- `p=reject` instructs receivers to reject unauthenticated mail claiming `@mail.example.com`.
- `adkim=s` enforces strict DKIM alignment with Cloudflare Email Sending's DKIM signature.
- `aspf=r` allows relaxed SPF alignment.

---

## Bitwarden Client Configuration

`freelay` implements Bitwarden's native self-hosted **SimpleLogin** and **addy.io** username-generator protocols with scoped CORS (`Access-Control-Allow-Origin: *` on Bitwarden endpoints only).

### Least-Privilege `BITWARDEN_API_KEY` Scope

Always configure Bitwarden clients with `BITWARDEN_API_KEY`—**never** `ADMIN_API_KEY`:
- `BITWARDEN_API_KEY` is **create-only**: it is accepted exclusively by `POST /api/alias/random/new` and `POST /api/v1/aliases`.
- Requests presenting `BITWARDEN_API_KEY` to `POST /login` or any `/api/manage/*` endpoint are immediately rejected with **`403 Forbidden`** (`{ "error": "Insufficient key scope" }`).
- Even if a Bitwarden browser extension or mobile device is compromised, an attacker cannot log into the Web UI, list your aliases, read contacts, toggle/delete aliases, or change catch-all settings.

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

Open `https://freelay.example.com` (`GET /`) on your phone or desktop and sign in with `ADMIN_API_KEY` (sets an `HttpOnly; Secure; SameSite=Strict` `__Host-freelay_session` cookie valid for 30 days, protected by `AUTH_LIMITER` brute-force rate limiting and same-origin CSRF checks).

- **Quick Create (Custom or Random Alias):** Enter an optional local-part (e.g., `dentist` → `dentist@mail.example.com`) or leave blank for a random 8-character alias, add an optional note, and tap **Create & Copy**.
- **Live Catch-All & Tombstones:** Expand the **Catch-All Control** panel to switch live without redeploying:
  - **Off (`disabled`):** Rejects unknown recipients (`Address does not exist`).
  - **Wildcard Rules (`rules`):** Auto-creates aliases matching enabled glob patterns (`go-*`, `*.vip`, `shop.*`) and rejects all others.
  - **Open Catch-All (`all`):** Auto-creates any valid RFC 5321 address on first inbound email (`ra_*` and reserved infrastructure names like `postmaster`, `abuse`, `dmarc`, `bounce-alert`, `cf-bounce` are always blocked).
  - **Deleted-Alias Tombstones:** Deleting an alias permanently rejects future inbound mail to that address and records it in `blocked_local_parts`, preventing active catch-all modes from resurrecting it. Re-creating the alias manually or tapping **Unblock** in the **Blocked (Deleted) Addresses** drawer clears the tombstone.
- **Cold Compose ("Send Cold Email"):** Pick an alias, enter an external recipient email and optional subject, and generate a `ra_<token>@mail.example.com` reverse-alias with 1-tap **Copy Reverse-Alias** and **Open in Mail App** (`mailto:`) buttons.
- **Alias Management & Known Contacts:** Search aliases, edit notes inline, toggle **Mute** / **Enable** (muted aliases silently drop inbound mail without notifying spammers), delete aliases, or expand **Known Contacts** to copy/mail any `ra_<token>` contact.
- **1-Click Gmail Unsubscribe:** Clicking **Unsubscribe** in Gmail sends a `POST` to `/api/unsubscribe/:token` (verified via domain-separated HMAC) to mute the alias (`enabled = 0`) without contacting the external sender. Opening the URL via `GET` renders a confirmation page without mutating state so link prefetchers cannot disable aliases.

---

## Local Development & Testing

Create a gitignored `.dev.vars` file from the template:

```bash
cp .dev.vars.example .dev.vars
```

Edit `.dev.vars` with local placeholder or test values (`OWNER_EMAIL`, `OWNER_DISPLAY_NAME`, `OWNER_REDACT_NAMES`, `ADMIN_API_KEY`, `BITWARDEN_API_KEY`).

Run type generation, strict TypeScript checking, and the full `workerd`/Miniflare Vitest suite:

```bash
# Generate Cloudflare Worker binding types (worker-configuration.d.ts)
npm run typegen

# Strict TypeScript type check
npm run typecheck

# Run all 6 test suites (50 tests) inside @cloudflare/vitest-plugin (workerd + D1)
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

- See [SECURITY.md](./SECURITY.md) for private vulnerability reporting and self-hosting security hygiene.
- Licensed under the [MIT License](./LICENSE).
