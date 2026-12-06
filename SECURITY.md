# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- https://github.com/dubiza/freelay/security/advisories/new

Include reproduction steps, affected endpoints or email flows, and any suggested mitigations.

## Security Architecture Highlights

- **Zero email content at rest:** Email bodies, subjects, and attachments are streamed/relayed in memory without writing message contents to D1 or disk.
- **Least-privilege API keys:** `BITWARDEN_API_KEY` is scoped exclusively to alias creation (`POST /api/alias/random/new` and `POST /api/v1/aliases`) and is rejected (`403 Forbidden`) on Web UI login and `/api/manage/*` routes.
- **Spoof-resistant outbound relay:** Outbound replies require both an envelope sender match against `OWNER_EMAIL` and cryptographic verification of the topmost `mx.cloudflare.net` `Authentication-Results` header (`dmarc=pass` and domain-aligned `dkim=pass`).
- **Domain-separated HMAC tokens:** Session cookies (`__Host-freelay_session`) and RFC 8058 unsubscribe links use separate domain-prefixed HMAC-SHA256 subkeys derived from `ADMIN_API_KEY`.

## Self-Hosting Hygiene

When deploying or forking `freelay`:

1. **Never commit secrets or personal config:** Keep `.dev.vars`, `.env*`, and `wrangler.local.jsonc` untracked (ignored by `.gitignore`), and never commit real D1 `database_id` values, personal domains, `OWNER_EMAIL`, or API keys to a public fork.
2. **Generate high-entropy keys:** Always generate independent 32-byte (`openssl rand -hex 32`) secrets for `ADMIN_API_KEY` and `BITWARDEN_API_KEY`, stored in Cloudflare via `wrangler secret put`.
3. **Keep `ADMIN_API_KEY` out of browser extensions/mobile clients:** Only provision `BITWARDEN_API_KEY` in Bitwarden clients.
