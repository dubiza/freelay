# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- https://github.com/dubiza/freelay/security/advisories/new

Include reproduction steps, affected endpoints or email flows, and any suggested mitigations.

## Security Architecture Highlights

### Cryptographic Key Derivation & Secret Validation
- **HKDF-SHA256 subkey derivation:** Session cookies (`__Host-freelay_session`) and RFC 8058 unsubscribe tokens use distinct domain-separated subkeys derived via **HKDF-SHA256** from `HMAC_SECRET` (or `ADMIN_API_KEY` when `HMAC_SECRET` is omitted).
- **Strict secret length & separation:** `ADMIN_API_KEY`, `BITWARDEN_API_KEY`, and (if set) `HMAC_SECRET` are enforced to be **at least 32 characters**, non-empty (across HTTP, email, and queue handlers), and non-placeholder (rejecting example template strings or low-diversity repetitions). `ADMIN_API_KEY` and `BITWARDEN_API_KEY` are additionally enforced to be **distinct** so a compromised create-only key can never double as an admin credential.
- **Server-side session & unsubscribe revocation:** Logging out (`POST /logout`) increments `session_epoch` in D1 (`settings`), immediately revoking all prior `__Host-freelay_session` cookies. Re-enabling a muted alias increments its per-alias `unsub_version` in D1 (`aliases`), invalidating previously issued RFC 8058 unsubscribe tokens for that alias.

### Least-Privilege API Scope & Tombstone Containment
- **`BITWARDEN_API_KEY` scope:** Accepted exclusively by alias creation endpoints (`POST /api/alias/random/new` and `POST /api/v1/aliases`) and rejected (`403 Forbidden`) on Web UI login and `/api/manage/*` routes.
- **Tombstone containment:** `BITWARDEN_API_KEY` cannot unblock deleted aliases recorded in `blocked_local_parts`. Catch-all auto-creation enforces `blocked_local_parts` atomically inside SQL (`WHERE NOT EXISTS`) and only explicit admin custom-alias actions can clear a deleted-alias tombstone.

### Email Authentication, Zero-Oracle Relay & PII Scrubbing
- **Zero email content at rest:** Email bodies, subjects, and attachments are streamed/relayed in memory without writing message contents to D1 or disk.
- **Aligned inbound verification (Flow A):** Inbound messages validate a single `From` header and inspect the topmost `mx.cloudflare.net` `Authentication-Results` header (after RFC 5322 comment stripping and failing closed on duplicate `spf=`/`dmarc=` clauses), requiring `dmarc=pass` or aligned `dmarc=none` with passing SPF/DKIM and DKIM `header.i` alignment; unauthenticated or unaligned mail is flagged with `[UNVERIFIED]`.
- **Zero-oracle outbound pre-auth (Flow B):** Outbound `ra_<token>` relays verify envelope sender match against `OWNER_EMAIL`, single-`From` validation, and cryptographic DMARC/DKIM alignment (`dmarc=pass`, domain-aligned `dkim=pass`, and DKIM `header.i` validation) on the topmost `mx.cloudflare.net` `Authentication-Results` header **before** revealing whether a reverse-alias token exists or enforcing size rejection.
- **Comprehensive outbound PII scrubbing:** Outbound replies strip Gmail-rewritten/wrapped `data-freelay-banner` notices and plain-text `[freelay-notice]` blocks, redact `/api/unsubscribe/<token>` URLs, and scrub `OWNER_EMAIL` (including Gmail dot/`+tag`/`googlemail.com` variants and URL-encoded `%2B`/`%40` forms), `OWNER_REDACT_NAMES` (including wrapped/folded and Unicode-NBSP names), `Subject` lines, attachment filenames, folded `.ics`/`.vcf` attachments, recursively parsed/rebuilt `.eml` (`message/rfc822`) attachments (stripping Base64/QP inner PII and internal headers), internal `ra_<token>` tokens, and `@mail.gmail.com` / `@ALIAS_DOMAIN` Message-IDs. External addresses also enforce unquoted RFC 5321 `dot-atom` local-parts and HTML-escaped substitutions.
- **Fail-closed raw-forward fallback:** `ALLOW_RAW_FORWARD_FALLBACK` defaults to `"false"`, rejecting oversized (>15 MB) or unsendable inbound messages (after attempting a body-only retry when attachment delivery fails) without calling `message.forward()`. Operators who opt into `"true"` receive a threaded companion `[freelay Security Warning]` email to `OWNER_EMAIL` on both `size-limit` and `send-error` fallbacks.
- **Optional platform-level recipient isolation:** Binding `OWNER_EMAIL_SENDER` (`send_email` with `destination_address` locked to `OWNER_EMAIL`) ensures Flow A (inbound relay) and Flow C (bounce/complaint DSN alerts) physically cannot transmit to any address other than `OWNER_EMAIL`.

### HTTP Transport, Origin & Rate-Limit Hardening
- **Shadow-origin lockdown:** `workers_dev: false` and `preview_urls: false` prevent access through default `*.workers.dev` or preview URLs.
- **Strict HTTPS & HSTS:** `PUBLIC_BASE_URL` requires `https://`, HTTP traffic is strictly enforced over HTTPS, and responses include `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `X-Frame-Options: DENY` / CSP `frame-ancestors 'none'`.
- **Bounded request bodies:** HTTP API endpoints enforce a **16 KB** body size limit, returning `413 Payload Too Large` on oversized payloads.
- **Normalized rate limiting & cross-site quota protection:** `AUTH_LIMITER` (`10` requests / `60s`) protects auth endpoints (including invalid cookies on `GET /`, while rejecting cross-origin browser `POST /login` requests with `403` before consuming quota) and `ALIAS_LIMITER` (`30` requests / `60s`) protects alias creation/management endpoints, normalizing native IPv6 to `/64` while extracting embedded IPv4 addresses for `::ffff:0:0/96` and NAT64 `64:ff9b::/96`.

## Self-Hosting Hygiene

When deploying or forking `freelay`:

1. **Never commit secrets or personal config:** Keep `.dev.vars`, `.env*`, and `wrangler.local.jsonc` untracked (ignored by `.gitignore`), and never commit real D1 `database_id` values, personal domains, `OWNER_EMAIL`, or API keys to a public fork.
2. **Generate high-entropy, distinct keys:** Generate independent 32-byte (`openssl rand -hex 32`) secrets (`>= 32` characters) for `ADMIN_API_KEY`, `BITWARDEN_API_KEY`, and optionally `HMAC_SECRET`, stored in Cloudflare via `wrangler secret put`.
3. **Keep `ADMIN_API_KEY` out of browser extensions/mobile clients:** Only provision `BITWARDEN_API_KEY` in Bitwarden clients.
4. **Apply all D1 migrations:** Run `npx wrangler d1 migrations apply freelay-db --remote -c wrangler.local.jsonc` so both `0001_init.sql` and `0002_security_hardening.sql` are applied before deploying.
5. **Lock down Flow A & Flow C recipients (recommended):** Configure the optional `OWNER_EMAIL_SENDER` `send_email` binding with `destination_address` set to your `OWNER_EMAIL` in `wrangler.local.jsonc`.
