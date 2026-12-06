# Project Specification: Serverless Email Alias & Reverse-Alias Relay (`freelay`)

## 1. Goal & Scope
Build a self-hosted, single-tenant, zero-trust serverless email aliasing and bidirectional reverse-alias relay running **100% natively on Cloudflare** (**Cloudflare Workers Paid**, **Email Routing**, **Email Sending**, **D1**, **Queues**, and **Workers Rate Limiting**) with **zero third-party email providers or external API keys**.

The system replaces Apple Hide My Email for a **Firefox + Android (Pixel/Gboard) + Bitwarden + Gmail** stack:
1. **Flexible alias creation (Bitwarden, Web UI & Custom Aliases):**
   - **On-the-fly in Bitwarden** (Android mobile app including `androidapp://` native app autofill, Firefox extension, desktop, and web) via self-hosted **SimpleLogin** and **addy.io** compatible REST endpoints (`BITWARDEN_API_KEY`).
   - **Custom & random aliases in the Web UI / API** (e.g., `dentist@<ALIAS_DOMAIN>`, `chase.2026@<ALIAS_DOMAIN>`, or 1-tap random) with instant clipboard copy.
   - **Live, Runtime-Configurable Catch-All (`disabled` | `rules` | `all`):** Switch catch-all behavior anytime directly from the mobile Web UI without redeploying—choose **Off** (strict pre-created allowlist), **Wildcard Pattern Rules** (e.g., `go-*`, `*.vip`, `shop.*` so you can invent aliases verbally on the spot while blocking random dictionary spam), or **Open Catch-All** (`*@<ALIAS_DOMAIN>` auto-creates a trackable, replyable alias on first email), backed by deleted-alias tombstones so deleted aliases are never resurrected by spam.
2. **Seamless, spoof-aware replies from Gmail:** Inbound emails to `alias@<ALIAS_DOMAIN>` are inspected for original SPF/DKIM/DMARC authenticity, formatted with transparent sender/`Reply-To` metadata, and re-originated via Cloudflare's native `send_email` binding (`env.EMAIL.send()`) to `<OWNER_EMAIL>` with `From` and `Reply-To` mapped to an opaque reverse-alias (`ra_<token>@<ALIAS_DOMAIN>`). Hitting **Reply** in Gmail routes back through the Worker, verifies cryptographic sender authenticity, scrubs all personal Gmail identifiers/names/internal banners, and delivers externally via `env.EMAIL.send()` as `alias@<ALIAS_DOMAIN>`.
3. **Cold outbound emails ("Compose as Alias"):** A fast, mobile-first Web UI (`GET /`) and management API (`ADMIN_API_KEY`) generate a reverse-alias for any `(alias, external_recipient)` pair with 1-tap **Copy** and a `mailto:` launcher for Gmail on Android and Desktop.
4. **Alias lifecycle, 1-Click Gmail Mute & Bounce Alerts:**
   - Enable, disable (silent drop), delete (triggers permanent SMTP reject and records a tombstone in `blocked_local_parts` so catch-all never resurrects deleted aliases), and inspect aliases plus known contacts (`reverse_aliases`) from the mobile Web UI.
   - **1-Click Gmail Unsubscribe -> Mute Alias:** Inbound emails include an HMAC-signed RFC 8058 `List-Unsubscribe` + `List-Unsubscribe-Post` header so clicking Gmail's native **Unsubscribe** button mutes the `freelay` alias in one tap without ever contacting or leaking `<OWNER_EMAIL>` to the external sender.
   - **Asynchronous Bounce & Complaint Alerts:** A Cloudflare Queue consumer (`queue()`) processes `cf.email.sending.message.bounced` and `cf.email.sending.message.complained` events published natively by Cloudflare Email Sending and delivers concise Delivery Status Notifications to `<OWNER_EMAIL>` with zero public webhook endpoints.

### Non-Goals
- Multi-tenant user registration or billing.
- Storing email bodies, subjects, or attachments at rest (strictly stateless pass-through for message content; D1 stores only alias metadata, reverse-alias routing maps, and lightweight delivery counters/timestamps).
- Custom POP3/IMAP mailbox hosting or third-party email relays (e.g., Resend, SES, Mailgun).

---

## 2. Tech Stack, Versions & Platform Constraints
- **Target Plan:** **Cloudflare Workers Paid (\$5/mo)** — unlocks 30s+ Worker CPU time, unmetered `env.EMAIL.send()` delivery to verified `<OWNER_EMAIL>`, 3,000 included outbound emails/month to arbitrary unverified external recipients (no daily cliff), and 1,000,000 included Queue operations/month.
- **Runtime & Compiler:** Cloudflare Workers ES Modules, `typescript` (`^7.0.2`, `"strict": true`), `wrangler` (`^4.171.0`), `compatibility_date: "2026-12-05"`. Do **not** rely on Node.js built-ins at runtime unless `"compatibility_flags": ["nodejs_compat"]` is explicitly added to `wrangler.jsonc`; prefer standard Web Crypto, Streams, `Uint8Array`, and Fetch APIs.
- **Web Framework:** `hono` (`^4.13.23`) — zero-dependency routing, scoped CORS, auth/CSRF/CSP middleware, and escaped HTML rendering for the mobile dashboard.
- **Database:** Cloudflare D1 (`env.DB`) with raw parameterized SQL migrations in `migrations/0001_init.sql`.
- **MIME Parsing:** `postal-mime` (`^4.2.0` — exact latest 4.x release; note `4.2.1` does not exist on npm). `message.raw` is a single-use `ReadableStream`; read into an `ArrayBuffer` **once** only after cheap pre-stream checks pass.
- **Email Delivery:** Native Cloudflare Email Sending binding (`env.EMAIL.send()`), encapsulated behind a mockable `EmailSender` TypeScript interface (`src/services/cloudflare-sender.ts`) so unit/integration suites can assert exact payloads and simulate transport failures cleanly.
- **Payload & Header Limits:**
  - `MAX_PARSE_BYTES`: Default `15728640` (**15 MB** raw MIME ceiling — safely beneath Cloudflare Email Service's 18 MB raw / 25 MiB encoded wire limit and the 128 MB V8 isolate heap limit).
  - Custom `headers` in `env.EMAIL.send()`: Max **16 KB** combined; `References` must be trimmed to at most **25 Message-IDs** (preserving the root thread ID + latest 24 IDs) to stay well beneath Cloudflare's 100-reference limit.
- **Testing:** `vitest` (`^5.1.2`) + `@cloudflare/vitest-plugin` (`^1.10.3`) running inside `workerd`/Miniflare (do **not** use the deprecated `@cloudflare/vitest-pool-workers` package).
- **Observability:** `observability.enabled: true` and `observability.traces.enabled: true` in `wrangler.jsonc`, with structured JSON logging (`console.log` / `console.warn` / `console.error` with `JSON.stringify(...)` — never log secrets, raw email bodies, or full API keys).

---

## 3. Repository Layout & Parallel `/teamwork` Ownership
Modules have strict single-responsibility boundaries so parallel implementation agents can work without merge conflicts:

```text
freelay/
├── migrations/
│   └── 0001_init.sql                  # D1 SQLite schema, CHECK constraints & indexes
├── src/
│   ├── index.ts                       # Worker entrypoint exporting { fetch, email, queue }
│   ├── types.ts                       # Shared domain models, EmailSender, Queue event contracts
│   ├── config.ts                      # Runtime env parsing, defaults & validation helpers
│   ├── db/
│   │   └── repository.ts              # Parameterized D1 queries (aliases, reverse_aliases, stats)
│   ├── services/
│   │   ├── crypto.ts                  # Constant-time compare, HKDF/HMAC domain tokens, CSPRNG IDs
│   │   ├── alias-generator.ts         # URL / note / androidapp:// brand extraction & RFC 5321 checks
│   │   ├── auth-headers.ts            # Comment-stripped mx.cloudflare.net Authentication-Results parser
│   │   ├── cloudflare-sender.ts       # Production EmailSender adapter over env.EMAIL.send()
│   │   ├── email-router.ts            # Flow A (inbound) & Flow B (outbound) email() pipeline
│   │   └── bounce-handler.ts          # Flow C (queue()) bounce & complaint DSN alert processor
│   ├── api/
│   │   ├── middleware.ts              # Least-privilege key/cookie auth, rate limiting, CSRF, CSP, CORS
│   │   ├── bitwarden.ts               # SimpleLogin & addy.io alias creation endpoints
│   │   ├── management.ts              # Admin alias CRUD & cold-compose reverse-alias API
│   │   └── unsubscribe.ts             # RFC 8058 1-click POST & confirmation GET alias muting
│   └── ui/
│       └── dashboard.ts               # Mobile-first Hono HTML/CSS/vanilla-JS dashboard (CSP-nonced)
├── test/
│   ├── setup.ts                       # Applies D1 migrations inside workerd before each test
│   ├── fixtures/                      # Sample RFC 5322 raw MIME messages (multipart, cid, spoofed)
│   ├── bitwarden-api.test.ts          # SimpleLogin, addy.io, androidapp://, CORS & key-scope tests
│   ├── email-inbound.test.ts          # External -> alias -> Gmail, DMARC banner, CC, 15MB & fallbacks
│   ├── email-outbound.test.ts         # Gmail -> ra_<token>, spoof blocks, deep scrubbing & bounces
│   ├── management-ui.test.ts          # __Host- cookie, CSRF, rate limit, CRUD, cold-compose, CSP
│   └── unsubscribe-and-bounces.test.ts# RFC 8058 POST/GET muting & queue() bounce/loop handling
├── .dev.vars.example                  # Template for local Wrangler secrets (zero real PII)
├── .gitignore
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── worker-configuration.d.ts          # Generated via `npx wrangler types`
└── wrangler.jsonc
```

### Recommended Multi-Agent Execution Order
1. **Wave 1 (Foundation — Serial):** Author `package.json`, `tsconfig.json`, `wrangler.jsonc`, `migrations/0001_init.sql`, run `npx wrangler types`, and finalize `src/types.ts` + `src/config.ts` + `test/setup.ts` + `vitest.config.ts`.
2. **Wave 2 (Core Modules — Parallel):**
   - *Track DB & Crypto:* `src/db/repository.ts`, `src/services/crypto.ts`, `src/services/alias-generator.ts`.
   - *Track Email & Queue:* `src/services/auth-headers.ts`, `src/services/cloudflare-sender.ts`, `src/services/email-router.ts`, `src/services/bounce-handler.ts`.
   - *Track HTTP & UI:* `src/api/middleware.ts`, `src/api/bitwarden.ts`, `src/api/management.ts`, `src/api/unsubscribe.ts`, `src/ui/dashboard.ts`, `src/index.ts`.
3. **Wave 3 (Verification & Docs — Parallel/Final):** Implement all 5 test suites in `test/*.test.ts` + `test/fixtures/*`, verify `npx tsc --noEmit` and `npm test`, and write `README.md`.

---

## 4. Wrangler Configuration, Bindings & Secrets (`wrangler.jsonc`)

**Security Rule:** Never hardcode personal email addresses (`OWNER_EMAIL`), personal names, or API keys inside `wrangler.jsonc` or source files. Committed configuration uses neutral placeholders; real values live in Wrangler Secrets (and gitignored `.dev.vars` locally).

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "freelay",
  "main": "src/index.ts",
  "compatibility_date": "2026-12-05",
  "observability": {
    "enabled": true,
    "traces": {
      "enabled": true
    }
  },
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "freelay-db",
      "database_id": "00000000-0000-0000-0000-000000000000",
      "migrations_dir": "migrations"
    }
  ],
  "send_email": [
    {
      "name": "EMAIL"
    }
  ],
  "queues": {
    "consumers": [
      {
        "queue": "email-events",
        "max_batch_size": 10,
        "max_batch_timeout": 5,
        "max_retries": 3
      }
    ]
  },
  "ratelimits": [
    {
      "name": "AUTH_LIMITER",
      "namespace_id": "1001",
      "simple": {
        "limit": 10,
        "period": 60
      }
    }
  ],
  "vars": {
    "ALIAS_DOMAIN": "mail.example.com",
    "PUBLIC_BASE_URL": "https://freelay.example.com",
    "DEFAULT_CATCH_ALL_MODE": "disabled",
    "ALIAS_PREFIX_MODE": "hostname",
    "MAX_PARSE_BYTES": "15728640"
  }
}
```

### Environment Bindings & Variables Reference
| Name | Kind | Required | Description |
| :--- | :--- | :--- | :--- |
| `DB` | `D1Database` | Yes | D1 SQLite database binding. |
| `EMAIL` | `SendEmail` | Yes | Cloudflare Email Sending binding (`env.EMAIL.send(...)`). |
| `AUTH_LIMITER` | `RateLimit` | Yes | Native Workers Rate Limiting binding (`10` attempts / `60s` per IP). |
| `ALIAS_DOMAIN` | Var (`string`) | Yes | Domain onboarded to both Cloudflare Email Routing and Email Sending (e.g., `"mail.example.com"`). Normalized to lowercase. |
| `PUBLIC_BASE_URL` | Var (`string`) | Optional | Public HTTPS origin of the Worker (e.g., `"https://freelay.example.com"`, trailing slash stripped). Used in `email()` (where no HTTP `Request` URL exists) to build RFC 8058 `List-Unsubscribe` URLs. Must start with `https://`; if empty, `List-Unsubscribe` injection is skipped. |
| `DEFAULT_CATCH_ALL_MODE` | Var (`"disabled" \| "rules" \| "all"`) | Optional | Default `"disabled"`. Initial fallback catch-all policy used until overridden dynamically via the Web UI / `PUT /api/manage/catch-all` (stored in D1 `settings`). |
| `ALIAS_PREFIX_MODE` | Var (`"hostname" \| "random"`) | Optional | Default `"hostname"`. Prepends extracted brand label (`netflix.a8f3k2@...`) when available. |
| `MAX_PARSE_BYTES` | Var (`string`) | Optional | Default `"15728640"` (15 MB). Parsed as positive integer bytes. |
| `OWNER_EMAIL` | **Secret** | Yes | Personal Gmail address (e.g., `"user@gmail.com"`). Must be a verified destination address in Cloudflare Email Routing so both unmetered `env.EMAIL.send()` delivery and `message.forward()` fallback work. |
| `OWNER_DISPLAY_NAME` | **Secret** | Optional | Default `""`. When empty, outbound `from` is bare `alias@<ALIAS_DOMAIN>` so zero personal name leaks. When non-empty, outbound `from` uses `{ email: alias.email, name: OWNER_DISPLAY_NAME }`. |
| `OWNER_REDACT_NAMES` | **Secret** | Optional | Default `""`. Comma-separated case-insensitive strings (e.g., `"Jane Doe,Jane"`) scrubbed from outbound quoted reply bodies alongside `OWNER_EMAIL` variants (replacing `"On ..., Jane Doe <alias@...> wrote:"` with `"On ..., <alias@...> wrote:"`). |
| `ADMIN_API_KEY` | **Secret** | Yes | High-entropy secret ($\ge 32$ bytes recommended) granting full Web UI login, `/api/manage/*` access, HMAC key derivation, and Bitwarden endpoint access. |
| `BITWARDEN_API_KEY` | **Secret** | Yes | High-entropy create-only secret stored in Bitwarden clients. Valid **exclusively** on `POST /api/alias/random/new` and `POST /api/v1/aliases`; rejected with `403 Forbidden` on `/login` and `/api/manage/*`. |

---

## 5. Database Schema (`migrations/0001_init.sql`)

Note that SQLite automatically builds unique B-tree indexes for `UNIQUE` columns (`aliases.email`, `reverse_aliases.token`, and `UNIQUE(alias_id, recipient_email)`). Do **not** create duplicate indexes on those columns; instead, index the exact `ORDER BY` access paths used by the dashboard:

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS aliases (
  id TEXT PRIMARY KEY,                       -- UUIDv4 (crypto.randomUUID())
  local_part TEXT NOT NULL COLLATE NOCASE,   -- e.g., "github.x9k2m9"
  domain TEXT NOT NULL COLLATE NOCASE,       -- e.g., "mail.example.com"
  email TEXT NOT NULL UNIQUE COLLATE NOCASE, -- local_part || '@' || domain
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  note TEXT NOT NULL DEFAULT '',             -- Bitwarden note / user description
  source_hostname TEXT NOT NULL DEFAULT '',  -- Extracted brand/hostname if provided
  inbound_count INTEGER NOT NULL DEFAULT 0,
  outbound_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (lower(local_part) NOT LIKE 'ra\_%' ESCAPE '\')
);

CREATE INDEX IF NOT EXISTS idx_aliases_created_at
  ON aliases(created_at DESC);

CREATE TABLE IF NOT EXISTS reverse_aliases (
  id TEXT PRIMARY KEY,                       -- UUIDv4
  token TEXT NOT NULL UNIQUE COLLATE NOCASE, -- 32-char lowercase hex (128-bit CSPRNG) -> "ra_" || token
  alias_id TEXT NOT NULL REFERENCES aliases(id) ON DELETE CASCADE,
  recipient_email TEXT NOT NULL COLLATE NOCASE, -- External party email, e.g., "support@vendor.com"
  recipient_name TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_used_at TEXT,
  UNIQUE(alias_id, recipient_email)
);

CREATE INDEX IF NOT EXISTS idx_reverse_aliases_alias_activity
  ON reverse_aliases(alias_id, last_used_at DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,                      -- e.g., "catch_all_mode" -> "disabled" | "rules" | "all"
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS catch_all_rules (
  id TEXT PRIMARY KEY,                       -- UUIDv4
  pattern TEXT NOT NULL UNIQUE COLLATE NOCASE, -- Safe glob on local_part, e.g., "go-*", "*.vip", "shop.*"
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (lower(pattern) NOT LIKE 'ra\_%' ESCAPE '\')
);

CREATE TABLE IF NOT EXISTS blocked_local_parts (
  local_part TEXT PRIMARY KEY COLLATE NOCASE, -- Tombstone recorded on DELETE alias so catch-all never resurrects it
  blocked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
```

### Reserved Local-Part Invariants
1. **Reverse-Alias Prefix (`ra_`):** User, Bitwarden, and catch-all aliases MUST NEVER begin with `ra_` (case-insensitive), enforced both in application validation and by SQLite's `CHECK` constraint.
2. **Infrastructure Local-Parts:** Block random generation and catch-all auto-creation for reserved operational addresses: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `mailer-daemon`, `dmarc`, `noreply`, `no-reply`, `bounce-alert`, and `cf-bounce`.
3. **RFC 5321 Local-Part Validation:** Allowed characters `[a-z0-9._+-]`, length `1..64` chars (`email` total $\le 254$ chars), must not start or end with `.`, and must not contain consecutive dots `..`.

---

## 6. Shared TypeScript Contracts (`src/types.ts`)

Run `npx wrangler types` to generate `worker-configuration.d.ts` and augment/export domain contracts in `src/types.ts` so all modules share identical types:

```typescript
export type AuthScope = "admin" | "bitwarden";
export type CatchAllMode = "disabled" | "rules" | "all";

export interface CatchAllRuleRecord {
  id: string;
  pattern: string;
  enabled: boolean;
  note: string;
  created_at: string;
}

export interface CatchAllConfig {
  mode: CatchAllMode;
  rules: CatchAllRuleRecord[];
  blocked_local_parts: string[];
}

export interface AliasRecord {
  id: string;
  local_part: string;
  domain: string;
  email: string;
  enabled: boolean; // Mapped cleanly from SQLite 0 | 1 in repository.ts
  note: string;
  source_hostname: string;
  inbound_count: number;
  outbound_count: number;
  last_used_at: string | null;
  created_at: string;
}

export interface ReverseAliasRecord {
  id: string;
  token: string;
  alias_id: string;
  recipient_email: string;
  recipient_name: string;
  created_at: string;
  last_used_at: string | null;
}

/**
 * Matches Cloudflare Email Sending Workers API (`env.EMAIL.send()`).
 * IMPORTANT: Cloudflare's attachment MIME property is `type` (not `contentType`),
 * `disposition` is required, and `contentId` MUST NOT contain surrounding `<` `>`.
 */
export interface OutboundAttachment {
  filename: string;
  content: string | ArrayBuffer | ArrayBufferView;
  type: string;
  disposition: "attachment" | "inline";
  contentId?: string;
}

export interface SendEmailPayload {
  from: string | { email: string; name: string };
  to: string | string[];
  replyTo?: string | { email: string; name: string };
  subject: string;
  text?: string;
  html?: string;
  attachments?: OutboundAttachment[];
  headers?: Record<string, string>;
}

export interface EmailSender {
  send(payload: SendEmailPayload): Promise<{ messageId: string }>;
}

/**
 * Core handler signatures (allowing optional EmailSender injection in tests
 * while defaulting to `new CloudflareEmailSender(env.EMAIL)` in `src/index.ts`).
 */
export type EmailRouteHandler = (
  message: ForwardableEmailMessage,
  env: Env,
  ctx: ExecutionContext,
  sender?: EmailSender,
) => Promise<void>;

export type BounceQueueHandler = (
  batch: MessageBatch<CloudflareEmailEvent>,
  env: Env,
  ctx: ExecutionContext,
  sender?: EmailSender,
) => Promise<void>;

/**
 * Cloudflare Email Sending Queue event schema (`email-events` subscription).
 */
export interface CloudflareEmailEvent {
  type: string; // e.g., "cf.email.sending.message.bounced" | "cf.email.sending.message.complained"
  source?: {
    type?: string;
    zoneId?: string;
    domain?: string;
  };
  payload?: {
    eventId?: string;
    messageId?: string;
    sender?: string;
    recipient?: string;
    subject?: string;
    terminal?: boolean;
    delivery?: {
      status?: string;
      smtpStatusCode?: string;
      smtpEnhancedStatusCode?: string;
      smtpResponse?: string;
    };
    bounce?: {
      type?: "hard" | "soft" | string;
      classification?: string;
      reason?: string;
    };
  };
  metadata?: {
    eventTimestamp?: string;
  };
}
```

---

## 7. Detailed Email Routing, Security & Queue Flows

### 7.1 Spoof-Resistant `Authentication-Results` Parser (`src/services/auth-headers.ts`)
Never use `message.headers.get("Authentication-Results")` (which concatenates multiple headers and can be bypassed or return `null` on Email Workers). Always inspect `parsed.headers` (from `PostalMime.parse(rawBuffer)`), which preserves top-to-bottom raw header order:
1. Find the **first** header entry where `header.key.toLowerCase() === "authentication-results"`. Do **not** inspect subsequent `Authentication-Results` headers (which an external sender could have pre-injected before reaching Cloudflare MX).
2. **Iterative RFC 5322 Comment Stripping:** Strip parenthesized comments `( ... )` iteratively (handling nested parentheses and `\` escapes) before tokenizing, preventing attacks like `dkim=fail (dkim=pass header.d=gmail.com)`.
3. Split on `;`. Trim the `0`-th segment (`authserv-id`, stripping any optional `authserv-id` version token) and require exact case-insensitive match with **`mx.cloudflare.net`**. If missing or different, return `{ trusted: false, spf: "none", dkim: [], dmarc: "none" }`.
4. Parse method clauses (`spf=<result>`, `dkim=<result>` with `header.d=<domain>` / `header.i=<identity>`, `dmarc=<result>`) as structured tokens.
5. Domain alignment helper `isDomainAligned(candidateDomain, expectedDomain)`: normalize both to lowercase (stripping leading `@` or trailing `.`); treat `googlemail.com` and `gmail.com` as equivalent **only** when `expectedDomain` is `gmail.com` or `googlemail.com`; require exact match `candidate === expected` or strict subdomain `candidate.endsWith("." + expected)` (never unanchored `.endsWith()` which matches `evilgmail.com`).

---

### 7.2 Flow A: Inbound Email (`External Sender -> alias@<ALIAS_DOMAIN>`)
Triggered in `email(message, env, ctx)` when normalized `message.to` local-part does **not** start with `ra_`:

1. **Pre-Stream Loop Guard (Zero-Allocation):**
   - If `message.headers.get("X-Relay-Processed")` is present, return immediately (drop silently to prevent loops).
   - Normalize `recipientEmail = message.to.trim().toLowerCase()`. Verify domain matches `env.ALIAS_DOMAIN`; otherwise reject with `message.setReject("Invalid recipient domain")`.
2. **Pre-Stream Alias & Dynamic Catch-All Resolution:**
   - Query `aliases` by `email = recipientEmail`:
     - If found and `alias.enabled === false` (`0`), return silently without forwarding or rejecting (prevents spammer enumeration while muting unwanted mail).
     - If found and `alias.enabled === true` (`1`), proceed to Step 3.
   - **If not found in `aliases`:**
     1. Check `blocked_local_parts` for `localPart`: if present (meaning the owner previously deleted this alias), call `message.setReject("Address does not exist")` and return immediately—**never** allow catch-all to resurrect a deleted alias! *(Note: Never prefix `550 5.1.1` in `setReject()` strings—Cloudflare Email Routing automatically prepends the SMTP 5xx code.)*
     2. Validate `localPart` against Section 5 invariants (not `ra_*`, not a reserved infrastructure name, valid RFC 5321 local-part); if invalid, call `message.setReject("Address does not exist")` and return.
     3. Read active `CatchAllMode` from D1 `settings` (`key = 'catch_all_mode'`), falling back to `env.DEFAULT_CATCH_ALL_MODE` (default `"disabled"`):
        - **`"disabled"`:** Call `message.setReject("Address does not exist")` and return.
        - **`"all"`:** Auto-create the alias race-safely (`INSERT INTO aliases ... VALUES (...) ON CONFLICT(email) DO NOTHING` with `enabled = 1`, `source_hostname = "catch-all"`, `note = "Auto-created (catch-all)"`, followed by `SELECT * FROM aliases WHERE email = ?`).
        - **`"rules"`:** Load enabled rows from `catch_all_rules` and test `localPart` against a **ReDoS-safe glob matcher** (escape regex metacharacters except `*` and `?`, mapping `*` -> `[a-z0-9._+-]*` and `?` -> `[a-z0-9._+-]`, anchored `^(?:...)$` case-insensitive). If matched, race-safely auto-create the alias (`source_hostname = "rule:" + matchedRule.pattern`, `note = matchedRule.note || "Auto-created (" + matchedRule.pattern + ")"`); otherwise call `message.setReject("Address does not exist")` and return.
3. **Pre-Stream 15 MB Size Guard (Memory Protection):**
   - Check `message.rawSize > config.maxParseBytes` (default 15 MB) **before** reading `message.raw`.
   - When `ALLOW_RAW_FORWARD_FALLBACK="false"` (default), reject with `message.setReject("Message exceeds 15 MB relay limit")`; when explicitly enabled (`"true"`), forward via `message.forward(env.OWNER_EMAIL, ...)` and dispatch a threaded `[freelay Security Warning]` email:
     ```ts
     await message.forward(env.OWNER_EMAIL, new Headers({
       "X-Relay-Fallback": "size-limit",
       "X-Relay-Alias": alias.email,
     }));
     ```
4. **Single-Pass MIME Parsing & Inbound Authenticity Check:**
   - Buffer `const rawBuffer = await new Response(message.raw).arrayBuffer()` once and parse via `PostalMime.parse(rawBuffer)`.
   - Evaluate Cloudflare's topmost `Authentication-Results` via `auth-headers.ts`: mark `isUnverifiedSender = !auth.trusted || auth.dmarc === "fail" || (auth.spf !== "pass" && !auth.dkim.some(d => d.result === "pass"))`.
5. **Safe Reverse-Alias Resolution & Internal-Target Block:**
   - Extract `fromAddress = (parsed.from?.address || message.from || "").trim().toLowerCase()`.
   - Extract `replyTarget = (parsed.replyTo?.[0]?.address || fromAddress).trim().toLowerCase()`.
   - Helper `isRoutableExternalAddress(addr)`: returns `false` if `addr` is empty (`<>` bounce null-sender), lacks `@`, equals `env.OWNER_EMAIL` (including Gmail canonical match), ends with `@${env.ALIAS_DOMAIN}`, or starts with `mailer-daemon@` or `postmaster@`.
   - If `isRoutableExternalAddress(replyTarget)` is `true`, upsert `(alias.id, replyTarget, cleanDisplayName)` in `reverse_aliases` to obtain `ra_${token}@${env.ALIAS_DOMAIN}`.
   - Keep `replyTo` strictly 1-to-1 for the primary sender. Collect external `parsed.cc` and extra `parsed.to` addresses (filtering with `isRoutableExternalAddress` and excluding `replyTarget`), pre-create `reverse_aliases` in D1 for each (capped at first 20 recipients to bound D1 writes), and record them for the CC banner and `X-Original-Cc` header.
6. **Transparent Formatting, 1-Click Mute Headers & Re-Origination:**
   - **Anti-Phishing Display Name:** Sanitize `parsed.from?.name` by stripping `[\r\n<>"]` and collapsing whitespace. Build transparent `from.name` (truncated to 200 chars):
     - Prefix `"[UNVERIFIED] "` if `isUnverifiedSender` is `true`.
     - Include actual `fromAddress` (e.g., `"Chase Support (support@chase.com via bank.k8m2)"`).
     - If `replyTarget` differs from `fromAddress`, append ` [Reply-To: ${replyTarget}]` so an opaque `ra_<token>` **never** hides a cross-domain reply redirect!
   - **Top-of-Message Metadata Banner (HTML & Text):** Only when `isUnverifiedSender`, `replyTarget !== fromAddress`, or external CC recipients exist, prepend a deterministic, clearly wrapped block (`<div data-freelay-banner="1">...</div>` in HTML using strict HTML entity escaping; `[freelay-notice] ... [/freelay-notice]` in plain text) surfacing spoof warnings, mismatched `Reply-To`, or pre-created `ra_<token>` CC addresses.
   - **1-Click Gmail Mute (`List-Unsubscribe`):** Never copy inbound `List-Unsubscribe` headers containing `mailto:` (clicking them in Gmail would send from `OWNER_EMAIL` and deanonymize the owner). When `config.publicBaseUrl` is a valid `https://` URL, compute `unsubToken = signUnsubscribeToken(ADMIN_API_KEY, alias.id)` and set:
     - `"List-Unsubscribe": "<" + config.publicBaseUrl + "/api/unsubscribe/" + unsubToken + ">"`
     - `"List-Unsubscribe-Post": "List-Unsubscribe=One-Click"`
   - **Stateless Threading Headers:** Because Cloudflare Email Sending auto-generates `Message-ID` (and rejects `Message-ID` in `headers`), preserve conversation threading by appending the incoming `Message-ID` to `References` (trimmed to root + latest 24 IDs, max 25 total) and setting `In-Reply-To` to incoming `In-Reply-To || Message-ID`. Add `"X-Relay-Processed": "inbound"` and `"X-Original-Cc"` (if present).
   - **Attachments:** Map `parsed.attachments` directly as binary `Uint8Array` (`disposition: att.disposition === "inline" || Boolean(att.contentId) ? "inline" : "attachment"`, `type: att.mimeType || "application/octet-stream"`, `filename: att.filename || "attachment"`, and `contentId: att.contentId ? att.contentId.replace(/^<|>$/g, "") : undefined`).
   - **Fail-Closed Fallback & Attachment-Stripped Retry:** Call `await sender.send(...)` (`from`: `{ email: reverseAliasEmail ?? "noreply@" + env.ALIAS_DOMAIN, name: formattedFromName }`, `to`: `env.OWNER_EMAIL`, `replyTo`: `reverseAliasEmail`, `subject`: `parsed.subject || "(No Subject)"`, ensuring at least `text` or `html` is non-empty—defaulting `text: " "` if both empty). If `sender.send()` throws and attachments were present, retry once without attachments (adding a `[freelay-notice]` omission banner). If delivery still fails, reject when `ALLOW_RAW_FORWARD_FALLBACK="false"` (default), or fall back to `message.forward(env.OWNER_EMAIL, ...)` + threaded `[freelay Security Warning]` when `ALLOW_RAW_FORWARD_FALLBACK="true"`.
7. **Isolated Telemetry:** Outside the send/fallback `try/catch`, call `ctx.waitUntil(repo.incrementInbound(alias.id).catch(logError))` so a D1 hiccup after delivery **never** triggers a duplicate `message.forward()`.

---

### 7.3 Flow B: Outbound Reply or Cold Send (`OWNER_EMAIL -> ra_<token>@<ALIAS_DOMAIN>`)
Triggered in `email(message, env, ctx)` when normalized `message.to` local-part starts with `ra_`:

1. **Pre-Stream Loop & Envelope Sender Check:**
   - If `message.headers.get("X-Relay-Processed")` is present, drop immediately.
   - Verify `message.from` matches `env.OWNER_EMAIL` (using canonical Gmail comparison when `OWNER_EMAIL` is on `gmail.com` / `googlemail.com`: lowercase, strip `+tag` suffix on local-part, ignore `.` in local-part, equate `gmail.com` and `googlemail.com`; for custom domains, require exact lowercase match or `+tag` match on the same domain). Do **not** accept arbitrary SRS forwarder domains. If mismatched, log structured warning and call `message.setReject("Unauthorized sender")`.
2. **Pre-Stream Reverse-Alias Lookup:**
   - Extract `<token>` from `ra_<token>@<ALIAS_DOMAIN>`.
   - Join `reverse_aliases` + `aliases` in D1. If missing, call `message.setReject("Invalid reverse alias")` and return. *(Allow outbound sending even if `alias.enabled === false` so the owner can close accounts or reply on muted aliases.)*
3. **Pre-Stream 15 MB Size Guard:**
   - If `message.rawSize > config.maxParseBytes`, call `message.setReject("Message exceeds 15 MB relay limit")` and return. **NEVER** call `message.forward()` on Flow B.
4. **MIME Parse & Cryptographic `mx.cloudflare.net` Verification (CRITICAL):**
   - Buffer `message.raw` once and parse via `PostalMime.parse(rawBuffer)`.
   - Verify `parsed.from?.address` matches `env.OWNER_EMAIL` (same canonical rules as Step 1).
   - Parse topmost `Authentication-Results` via `auth-headers.ts`. Require:
     1. `auth.trusted === true` (`authserv-id === "mx.cloudflare.net"`),
     2. `auth.dmarc === "pass"`, **AND**
     3. At least one `auth.dkim` entry has `result === "pass"` AND `isDomainAligned(dkim.domain, ownerDomain)`.
   - If any check fails, log a structured security warning and call `message.setReject("Unauthorized sender")` immediately.
5. **Deep Privacy Scrubbing & Outbound Delivery:**
   - **`from`:** Bare string `alias.email` when `OWNER_DISPLAY_NAME` is empty; `{ email: alias.email, name: sanitizedOwnerDisplayName }` when set.
   - **`to`:** `reverseAlias.recipient_email` (strictly 1-to-1; always omit `cc` and `bcc` because when the owner includes multiple `ra_<token>` addresses in Gmail, Cloudflare Email Routing invokes `email()` separately for each `ra_` envelope recipient—copying `cc` would cause N² duplicate deliveries).
   - **Body Scrubbing (`text` & `html`):**
     1. Strip any quoted `<div data-freelay-banner="1">...</div>` HTML blocks and `[freelay-notice]...[/freelay-notice]` plain-text blocks so internal security/CC banners from earlier turns are never echoed externally.
     2. Replace all occurrences of `OWNER_EMAIL` (including Gmail dot/`+tag`/`googlemail.com` variants and `mailto:` links) with `alias.email`.
     3. Replace any configured `OWNER_REDACT_NAMES` entries (case-insensitive word-boundary match, cleaning up `"On ..., <RedactedName> <alias@...>"` -> `"On ..., <alias@...>"` so zero personal name leaks in Gmail quote attributions).
     4. Scrub any `ra_[a-z0-9]+@<ALIAS_DOMAIN>` reverse-alias addresses appearing in quoted headers/bodies (mapping the active `ra_<token>` back to `reverseAlias.recipient_email` and any other `ra_` tokens on `<ALIAS_DOMAIN>` via D1 lookup or redacting to `alias.email`) plus `[via ${alias.local_part}]` / `via ${alias.email}` markers.
   - **Header Scrubbing:** Construct clean `headers` with `"X-Relay-Processed": "outbound"`. Preserve `In-Reply-To` and `References` after stripping `<...@mail.gmail.com>` and internal `<...@${env.ALIAS_DOMAIN}>` IDs whenever external Message-IDs remain in the chain (updating `In-Reply-To` to the latest remaining external ID and trimming `References` to $\le 25$ IDs). Never copy `Received`, `DKIM-Signature`, `ARC-*`, or `X-Google-*` headers.
   - **Visible Outbound Failure Bounce:** Call `await sender.send(...)`. If `sender.send()` throws (e.g., `E_RECIPIENT_SUPPRESSED`, `E_DAILY_LIMIT_EXCEEDED`, or platform error), **NEVER** call `message.forward()`; log the error and call `message.setReject("Outbound relay delivery failed")` so Gmail immediately posts a visible bounce notice in the owner's thread.
6. **Isolated Telemetry:** Outside the send `try/catch`, call `ctx.waitUntil(repo.incrementOutbound(alias.id, reverseAlias.id).catch(logError))`.

---

### 7.4 Flow C: Asynchronous Bounce & Complaint Handler (`queue(batch, env, ctx)`)
Cloudflare Email Sending publishes delivery lifecycle events to the `email-events` Queue. Export `queue(batch: MessageBatch<CloudflareEmailEvent>, env: Env, ctx: ExecutionContext)` from `src/index.ts`:
1. Iterate over `batch.messages`:
   - Inspect `msg.body.type`. Ignore events other than `"cf.email.sending.message.bounced"` and `"cf.email.sending.message.complained"` (`msg.ack()` immediately).
   - **Loop Guard (CRITICAL):** Extract `recipient = (msg.body.payload?.recipient || "").trim().toLowerCase()` and `sender = (msg.body.payload?.sender || "").trim().toLowerCase()`. If `!recipient`, or `recipient` matches `env.OWNER_EMAIL` (canonical match), or `sender === "bounce-alert@" + env.ALIAS_DOMAIN.toLowerCase()`, log a warning and call `msg.ack()` **without** sending an alert (prevents infinite bounce loops if `OWNER_EMAIL` ever bounces!).
   - Build a clean plain-text + HTML Delivery Status Notification summarizing:
     - Event type (`Hard Bounce`, `Soft Bounce`, or `Spam Complaint`)
     - Alias used (`payload.sender`)
     - Failed external recipient (`payload.recipient`)
     - Original subject (`payload.subject || "(Unknown)"`)
     - Diagnostic reason (`payload.bounce?.reason || payload.delivery?.smtpResponse || "Unspecified SMTP failure"`) and timestamp.
   - Send via `sender.send({ from: { email: "bounce-alert@" + env.ALIAS_DOMAIN, name: "freelay Delivery Alert" }, to: env.OWNER_EMAIL, subject: "[Delivery Failed] " + (payload.recipient || ""), text, html, headers: { "X-Relay-Processed": "bounce-alert" } })`, then call `msg.ack()`. On transient send failure, call `msg.retry()`.

---

## 8. HTTP API, Least-Privilege Auth & 1-Click Unsubscribe (`fetch` Handler)

### 8.1 Security Middleware, Rate Limiting & CORS Rules (`src/api/middleware.ts`)
- **Scoped CORS:** Enable `Access-Control-Allow-Origin: *` (`Methods: GET, POST, OPTIONS`, `Headers: Authorization, Authentication, Content-Type, X-Requested-With`, `Max-Age: 86400`, **never** `Access-Control-Allow-Credentials`) **strictly** on `/api/alias/random/new` and `/api/v1/aliases` (required for `moz-extension://` and `chrome-extension://` Bitwarden clients). Do **not** set wildcard CORS on `/api/manage/*` or `/login`.
- **Constant-Time Secret Verification:** Compare all API keys and HMAC digests by hashing both inputs with SHA-256 (`crypto.subtle.digest("SHA-256", ...)`) and calling `crypto.subtle.timingSafeEqual(a, b)` so key lengths never leak via timing.
- **Domain-Separated HMAC Subkeys (`src/services/crypto.ts`):**
  - Session Cookie Token: `<expires_unix>.<hex(HMAC_SHA256(ADMIN_API_KEY, "freelay-session-v1:" + expires_unix))>` (valid for 30 days; verify `expires_unix > now` before/after constant-time signature check).
  - Unsubscribe Token: `<alias_id>.<hex(HMAC_SHA256(ADMIN_API_KEY, "freelay-unsub-v1:" + alias_id))>`.
- **Least-Privilege Access Matrix:**
  1. **Bitwarden Create Endpoints (`POST /api/alias/random/new`, `POST /api/v1/aliases`):** Accept credentials from `Authentication: <key>` (tolerating `<email>:<key>` by taking the substring after the first `:`), `Authorization: Bearer <key>`, or `Authorization: <key>`. Valid if `<key>` matches **either** `BITWARDEN_API_KEY` **or** `ADMIN_API_KEY`.
  2. **Management API (`/api/manage/*`):** Require `ADMIN_API_KEY` (via header) **or** a valid `__Host-freelay_session` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000` — note: in local `http://localhost` test requests only, omit `__Host-` / `Secure` if protocol is `http:`, or test over `https://freelay.example.com` requests in Vitest so `__Host-freelay_session` semantics are exercised verbatim!).
     - If a caller presents `BITWARDEN_API_KEY` on `/api/manage/*` or `/login`, return **`403 Forbidden`** (`{ "error": "Insufficient key scope" }`).
     - On state-mutating cookie-authenticated requests (`POST`, `PUT`, `PATCH`, `DELETE`), enforce CSRF defense-in-depth: require `Origin` host === `new URL(request.url).host` (or `Sec-Fetch-Site === "same-origin"` when `Origin` is absent), else return `403 Forbidden`.
- **Brute-Force Rate Limiting (`env.AUTH_LIMITER`):**
  - On `POST /login` (before checking password) and whenever any `/api/*` request fails authentication (`401`/`403`), call `await env.AUTH_LIMITER.limit({ key: request.headers.get("CF-Connecting-IP") || "local" })`. When `!success`, return `429 Too Many Requests`.

---

### 8.2 Bitwarden Compatible Endpoints (`src/api/bitwarden.ts`)
1. **SimpleLogin Mode:** `POST /api/alias/random/new`
   - Query params: `hostname` (optional string).
   - Body (optional JSON — tolerate empty body or missing `Content-Type` gracefully): `{ "hostname"?: string, "note"?: string }`.
   - **Brand Prefix Extraction (`src/services/alias-generator.ts`):** Resolve candidate source from query `hostname` -> body `hostname` -> body `note` (matching `Website: <target>` or URL/domain token).
     - **Android Native App URIs:** If input starts with `androidapp://` (e.g., `androidapp://com.chase.sig.android` or `androidapp://org.mozilla.firefox`), strip `androidapp://`, split on `.`, and extract the **second segment** (`chase`, `mozilla`) if segment 0 is a common reverse-DNS root (`com`, `org`, `net`, `io`, `app`, `co`, `gov`, `edu`) and segment 1 has length $\ge 2$!
     - **Web URLs / Hostnames:** Parse hostname, strip `www.`, ignore raw IPv4/IPv6/`localhost`, and strip multi-part public suffixes (`.co.uk`, `.org.uk`, `.gov.uk`, `.ac.uk`, `.com.au`, `.net.au`, `.org.au`, `.co.jp`, `.ne.jp`, `.co.nz`, `.com.br`, `.co.in`, `.com.sg`, `.com.mx`, `.co.za`) before taking the registrable brand label (`https://auth.netflix.com/login` -> `netflix`, `https://id.bbc.co.uk` -> `bbc`), keeping `[a-z0-9]`, max 20 chars.
   - Generate unique alias: `<brand>.<6-char-random>@<ALIAS_DOMAIN>` when brand resolved and `ALIAS_PREFIX_MODE === "hostname"` (ensuring result never starts with `ra_`—e.g., `"ra"` brand works cleanly because `"ra.x8k2m9"` starts with `"ra."`, NOT `"ra_"`!), else `<8-char-random>@<ALIAS_DOMAIN>` (retrying on collision up to 5 times). Insert into D1 and return HTTP `201`:
     ```json
     {
       "alias": "github.k8m2p9@mail.example.com",
       "email": "github.k8m2p9@mail.example.com",
       "enabled": true,
       "note": ""
     }
     ```
2. **addy.io Mode:** `POST /api/v1/aliases`
   - Body (optional JSON): `{ "domain"?: string, "description"?: string, "format"?: string, "local_part"?: string }`.
   - If `domain` is non-empty and does not match `ALIAS_DOMAIN` (case-insensitive), return `422 Unprocessable Entity`.
   - If `format === "custom"` or `local_part` is provided, validate `local_part` against Section 5 rules (rejecting `ra_*` and invalid RFC 5321 characters with `422`; if `format !== "custom"` and collision occurs, append `.<6-char-random>`). Otherwise extract brand from `description` when `ALIAS_PREFIX_MODE === "hostname"`, falling back to `<8-char-random>`. Insert into D1 and return HTTP `201` with `email`, `alias`, and `aliased_email` for universal client compatibility:
     ```json
     {
       "data": {
         "id": "uuid",
         "email": "x9k2m4p1@mail.example.com",
         "alias": "x9k2m4p1@mail.example.com",
         "aliased_email": "x9k2m4p1@mail.example.com",
         "local_part": "x9k2m4p1",
         "domain": "mail.example.com",
         "active": true,
         "description": ""
       }
     }
     ```

---

### 8.3 Management, Cold-Compose & 1-Click Unsubscribe Endpoints
- `POST /login` — Accepts `{ "api_key": string }` (JSON or `application/x-www-form-urlencoded`), enforces `AUTH_LIMITER`, validates against `ADMIN_API_KEY` (`403` if `BITWARDEN_API_KEY`, `401` otherwise), sets `__Host-freelay_session` cookie, and returns `200` (or `303` redirect for form submit).
- `POST /logout` — Enforces CSRF check and clears `__Host-freelay_session` (`Max-Age=0`).
- `GET /api/manage/aliases?search=&limit=50&offset=0` — Lists aliases ordered by `created_at DESC` (`limit` clamped `1..100`).
- `GET /api/manage/aliases/:id/reverse-aliases` — Lists known external contacts for `:id` ordered by `COALESCE(last_used_at, created_at) DESC`.
- `POST /api/manage/aliases` — Creates custom (`local_part` validated per Section 5) or random alias (`{ "local_part"?: string, "note"?: string }`), clearing any matching tombstone in `blocked_local_parts` inside `env.DB.batch([...])` so intentionally re-created aliases work seamlessly, returning `201`. *(Also clear matching `blocked_local_parts` if SimpleLogin/addy.io endpoints explicitly create that `local_part`.)*
- `PATCH /api/manage/aliases/:id` — Updates `enabled` (`boolean`) and/or `note` (`string`, max 500 chars).
- `DELETE /api/manage/aliases/:id` — Permanently deletes alias (cascading `reverse_aliases`) **and** inserts `alias.local_part` into `blocked_local_parts` via `env.DB.batch([...])` so active catch-all modes never resurrect deleted aliases.
- **Catch-All Policy & Wildcard Rules Endpoints:**
  - `GET /api/manage/catch-all` — Returns `{ mode: CatchAllMode, rules: CatchAllRuleRecord[], blocked_local_parts: string[] }`.
  - `PUT /api/manage/catch-all` — Input `{ "mode": "disabled" | "rules" | "all" }`. Persists `catch_all_mode` in D1 `settings` and returns updated `CatchAllConfig`.
  - `POST /api/manage/catch-all/rules` — Input `{ "pattern": string, "note"?: string }`. Validates `pattern` (`[a-z0-9._+-*?]`, length `1..64`, does not start with `ra_`, not a reserved system local-part, no leading/trailing/consecutive dots outside wildcards), inserts into `catch_all_rules`, and returns `201`.
  - `PATCH /api/manage/catch-all/rules/:id` — Toggles `enabled` (`boolean`) and/or updates `note`.
  - `DELETE /api/manage/catch-all/rules/:id` — Deletes the catch-all rule.
  - `DELETE /api/manage/catch-all/blocked/:localPart` — Removes a deleted-alias tombstone from `blocked_local_parts` without creating an alias (allowing future catch-all auto-creation for that local-part again).
- `POST /api/manage/reverse-alias` — Input `{ "alias_id": string, "recipient_email": string, "subject"?: string }`. Validates `alias_id` exists and `isRoutableExternalAddress(recipient_email)` is `true` (blocking `OWNER_EMAIL` and `*@<ALIAS_DOMAIN>` with `422`), upserts into `reverse_aliases`, and returns `200`:
  ```json
  {
    "reverse_alias": "ra_9f8k2m4p7q1x3z5w8y2b1c4d6e8f0a2b@mail.example.com",
    "alias_email": "vendor.x8k2m9@mail.example.com",
    "recipient_email": "support@vendor.com",
    "mailto_url": "mailto:ra_9f8k2m4p7q1x3z5w8y2b1c4d6e8f0a2b@mail.example.com?subject=Order%20Help"
  }
  ```
- **RFC 8058 1-Click Unsubscribe (`src/api/unsubscribe.ts`):**
  - `POST /api/unsubscribe/:token`: Verifies HMAC token (`freelay-unsub-v1`), sets `enabled = 0` on the target alias (idempotent if already disabled), and returns `200 OK` (`{ "ok": true, "muted": true }`). No session cookie required (invoked directly by Gmail's backend per RFC 8058).
  - `GET /api/unsubscribe/:token`: Verifies HMAC token and renders a minimal CSP-protected confirmation HTML page with a `<form method="POST">` **"Mute Alias"** button. **Never** mutate state on `GET` so email security link-scanners/prefetchers cannot accidentally disable aliases.

---

## 9. Hardened Mobile-First Web UI (`GET /`)
Serve a fast, dark-mode-friendly responsive HTML interface branded as `freelay` (`src/ui/dashboard.ts`, zero external CDN requests):
- **HTTP Security Headers on All UI Responses:**
  - Generate a per-request 16-byte Base64 nonce and set:
    `Content-Security-Policy: default-src 'none'; script-src 'nonce-<NONCE>'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`
  - Set `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **XSS Prevention:** Server-side HTML uses Hono's escaped templates; client-side vanilla JS builds DOM nodes with `document.createElement` + `textContent` (never interpolating `note`, `recipient_name`, `recipient_email`, or `alias` into `innerHTML`).
- **Thumb-Friendly Pixel/Android Features:**
  1. **Login Gate:** Clean `ADMIN_API_KEY` password prompt when unauthenticated.
  2. **Quick Create Card (Custom or Random Alias):** Optional custom `local_part` (e.g., `dentist` -> `dentist@<ALIAS_DOMAIN>`, or leave blank for random) + optional note -> **Create & Copy** to clipboard with toast feedback.
  3. **Compose as Alias ("Send Cold Email"):** Searchable/selectable alias picker + external recipient email + optional subject -> generates `ra_<token>` showing **Copy Reverse-Alias** and **Open in Gmail / Mail App** (`mailto:`).
  4. **Catch-All Control Panel (Collapsible Card):** 3-way segmented selector (**Off** / **Wildcard Rules** / **Open Catch-All**) that updates live without redeploying, an inline rule builder for wildcard patterns (e.g., `go-*`, `*.vip`, `shop.*` with toggle/delete per rule), and a collapsible **Blocked (Deleted) Addresses** list with 1-tap **Unblock**.
  5. **Searchable Alias List:** Filterable cards displaying alias email (1-tap copy), source badge (`bitwarden`, `custom`, `catch-all`, `rule:...`), inline editable note, inbound/outbound badges, instant **Enable/Disable** switch, **Delete** confirmation, and an expandable **Known Contacts** drawer with 1-tap **Copy** and **Mail** (`mailto:`) actions.

---

## 10. Verification Harness & Definition of Done

### 10.1 Exact `@cloudflare/vitest-plugin` D1 Setup
Because tests execute inside `workerd` while SQL files live on the host filesystem, bridge migrations via `TEST_MIGRATIONS` in `vitest.config.ts` and `test/setup.ts`:

```typescript
// vitest.config.ts
import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    test: {
      setupFiles: ["./test/setup.ts"],
    },
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            OWNER_EMAIL: "owner@gmail.com",
            OWNER_DISPLAY_NAME: "",
            OWNER_REDACT_NAMES: "Alex Rivera,Alex",
            ADMIN_API_KEY: "test-admin-secret-key-0123456789abcdef",
            BITWARDEN_API_KEY: "test-bitwarden-create-only-key-012345",
          },
        },
      }),
    ],
  };
});
```

```typescript
// test/setup.ts
import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach } from "vitest";

beforeEach(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});
```

*(Note: In `@cloudflare/vitest-plugin` `^1.10.3`, import `env` and `exports` — e.g. `exports.default.fetch(...)` — from `"cloudflare:workers"`, and import `applyD1Migrations` / `createExecutionContext` / `createMessageBatch` from `"cloudflare:test"`. Legacy `env`/`SELF` imports from `"cloudflare:test"` are deprecated.)*

### 10.2 Acceptance Criteria
1. `npx wrangler types` and `npx tsc --noEmit` succeed with zero errors under `"strict": true`.
2. `npm test` (`vitest run`) passes 100% of offline test suites:
   - **`test/bitwarden-api.test.ts`:** Verifies SimpleLogin (`?hostname=https://auth.netflix.com/login`, `https://id.bbc.co.uk`, JSON body `hostname`, `note` fallback, `androidapp://com.chase.sig.android` -> `chase.*`, `Authentication: <email>:<key>`), addy.io (`Authorization: Bearer`, `data.email` + `data.alias` + `data.aliased_email`, custom & random formats), CORS `OPTIONS` on Bitwarden endpoints (and absence of `Origin: *` on `/api/manage/*`), `401` on bad keys, and **`403` when `BITWARDEN_API_KEY` attempts to access `/api/manage/*` or `/login`**.
   - **`test/email-inbound.test.ts`:** Feeds raw multipart RFC 5322 emails (HTML, plain text, `<cid:...>` inline image verifying angle-bracket stripping on `contentId`, PDF attachment) into `email-router` / `worker.email()`; verifies D1 `aliases` + `reverse_aliases` state; verifies all 3 catch-all modes (`"disabled"` rejects unknown, `"rules"` auto-creates matching `go-*` / `*.vip` while rejecting non-matching `info@`, `"all"` auto-creates valid unknown addresses while **still rejecting** tombstoned deleted local-parts in `blocked_local_parts` and reserved/`ra_*` names); verifies `EmailSender` payload (`from`, `replyTo`, attachments `type`/`disposition`/`contentId`, trimmed `References`, HMAC `List-Unsubscribe` + `List-Unsubscribe-Post` with external `mailto:` unsubscribes stripped); verifies `[UNVERIFIED]` banner when `mx.cloudflare.net` reports `dmarc=fail`; verifies `[Reply-To: ...]` disclosure when `Reply-To` != `From`; verifies internal `Reply-To` (`OWNER_EMAIL` / `@ALIAS_DOMAIN`) is never stored in `reverse_aliases`; verifies CC pre-creation; verifies >15 MB `rawSize` guard and `EmailSender` failure fallback to `message.forward(OWNER_EMAIL)`; verifies disabled alias silent drop and `X-Relay-Processed` loop drop.
   - **`test/email-outbound.test.ts`:** Feeds raw Gmail replies addressed to `ra_<token>@...`:
     - Rejects when topmost `Authentication-Results` lacks `authserv-id === "mx.cloudflare.net"`, lacks `dmarc=pass`, lacks domain-aligned `dkim=pass`, contains forged downstream `Authentication-Results`, or attempts RFC 5322 comment injection `dkim=fail (dkim=pass header.d=gmail.com)`.
     - Succeeds when valid (`o.w.n.e.r+tag@googlemail.com` accepted for `owner@gmail.com`), scrubbing `OWNER_EMAIL` variants, `OWNER_REDACT_NAMES` (`"Alex Rivera"`), `data-freelay-banner` blocks, `ra_<token>@...` strings, and `@mail.gmail.com` Message-IDs.
     - Calls `message.setReject("Outbound relay delivery failed")` (never `message.forward()`) when `EmailSender` throws (e.g., `E_RECIPIENT_SUPPRESSED`).
   - **`test/management-ui.test.ts`:** Verifies `__Host-freelay_session` cookie issuance over `https://` requests, CSRF `Origin` checks on `POST`/`PUT`/`PATCH`/`DELETE`, CSP nonce + XSS escaping when `recipient_name` contains `<script>`/`<img onerror>`, `ra_` SQL/API creation blocks, custom & random alias creation, live Catch-All mode switching (`disabled` / `rules` / `all`), wildcard rule CRUD, deleted-alias `blocked_local_parts` tombstoning + unblock/re-create flows, cold-compose `mailto_url`, and `AUTH_LIMITER` `429` behavior.
   - **`test/unsubscribe-and-bounces.test.ts`:** Verifies `GET /api/unsubscribe/:token` does **not** disable the alias (link-scanner safe) while `POST /api/unsubscribe/:token` disables it (`enabled = 0`) and rejects tampered HMACs (`400`/`403`); verifies `queue()` sends a bounce DSN alert to `OWNER_EMAIL` on `cf.email.sending.message.bounced` / `message.complained` for external recipients while safely ignoring bounces addressed to `OWNER_EMAIL` (loop guard).
3. Author a clear `README.md` covering pure-Cloudflare provisioning (`wrangler d1 create`, `wrangler d1 migrations apply --remote`, `wrangler queues create email-events`, subscribing `email-events` to Email Sending events, `wrangler email routing enable` with Catch-All Routing Rule set to **Send to Worker (`freelay`)** so dynamic catch-all modes work live without DNS/routing changes, `wrangler email sending enable`, `wrangler email routing addresses create`, `wrangler secret put` for all 5 secrets, DMARC record `v=DMARC1; p=reject; adkim=s; aspf=r;`, and Bitwarden Android + Firefox setup). Live cloud deployment is performed by the user.
