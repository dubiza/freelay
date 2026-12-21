import type { MiddlewareHandler } from "hono";
import { logStructured } from "../config";

/** Optional environment variables used by the private Tailscale admin server. */
export interface TailscaleEnvExtension {
  /** Comma-separated list of authorized Tailscale logins (e.g. `alice@gmail.com`). */
  TAILSCALE_ALLOWED_LOGINS?: string;
  /** Set to `"true"` to fail closed if `TAILSCALE_ALLOWED_LOGINS` is empty. */
  REQUIRE_TAILSCALE_IDENTITY?: string;
  /** Explicit WebAuthn Relying Party ID (e.g. `freelay.tailnet.ts.net`). */
  WEBAUTHN_RP_ID?: string;
  /** Explicit WebAuthn expected origin (e.g. `https://freelay.tailnet.ts.net`). */
  WEBAUTHN_ORIGIN?: string;
}

export type AdminEnv = Env & TailscaleEnvExtension;

/**
 * Parses a comma-separated `TAILSCALE_ALLOWED_LOGINS` value into a normalized lowercase set.
 */
export function parseAllowedTailscaleLogins(raw?: string): Set<string> {
  if (!raw) {
    return new Set();
  }
  const logins = raw
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length > 0);
  return new Set(logins);
}

/**
 * Hono middleware enforcing the `Tailscale-User-Login` identity header injected by `tailscale serve`.
 *
 * Security model: the Node admin server binds strictly to `127.0.0.1`, so only the local
 * `tailscaled` daemon can reach it, and `tailscale serve` overwrites any client-supplied
 * `Tailscale-User-Login` header with the authenticated WireGuard peer identity.
 */
export function createTailscaleIdentityMiddleware(): MiddlewareHandler<{
  Bindings: AdminEnv;
}> {
  return async (c, next) => {
    const allowedLogins = parseAllowedTailscaleLogins(c.env.TAILSCALE_ALLOWED_LOGINS);
    const requireIdentity =
      (c.env.REQUIRE_TAILSCALE_IDENTITY ?? "").trim().toLowerCase() === "true";

    if (allowedLogins.size === 0) {
      if (requireIdentity) {
        logStructured("error", "tailscale_identity_misconfigured", {
          path: new URL(c.req.url).pathname,
          reason: "REQUIRE_TAILSCALE_IDENTITY is true but TAILSCALE_ALLOWED_LOGINS is empty",
        });
        return c.json(
          { error: "Server Tailscale identity allowlist is not configured" },
          500,
        );
      }
      await next();
      return;
    }

    const presentedLogin = (c.req.header("Tailscale-User-Login") ?? "")
      .trim()
      .toLowerCase();

    if (!presentedLogin || !allowedLogins.has(presentedLogin)) {
      logStructured("warn", "tailscale_identity_rejected", {
        path: new URL(c.req.url).pathname,
        presentedLogin: presentedLogin || "(missing)",
      });
      return c.json(
        { error: "Forbidden: Tailscale identity not authorized" },
        403,
      );
    }

    await next();
  };
}
