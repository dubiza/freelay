import { Hono } from "hono";
import { registerBitwardenRoutes } from "./api/bitwarden";
import { registerManagementRoutes } from "./api/management";
import {
  applyUiSecurityHeaders,
  buildClearSessionCookie,
  checkAuthRateLimit,
  isLoopbackHostname,
  jsonError,
  parseSessionCookie,
} from "./api/middleware";
import { registerPasskeyRoutes } from "./api/passkey";
import {
  createTailscaleIdentityMiddleware,
  type AdminEnv,
} from "./api/tailscale";
import { logStructured, parseConfig, validateSecretConfiguration } from "./config";
import { FreelayRepository } from "./db/repository";
import { generateCspNonce, verifySessionToken } from "./services/crypto";
import { renderDashboardHtml } from "./ui/dashboard";

/**
 * Builds the private Tailscale-only Hono application serving:
 * - The Passkey-authenticated admin dashboard (`GET /`)
 * - WebAuthn Passkey enrollment & authentication routes (`/api/auth/passkey/*`, `/api/manage/passkeys`)
 * - Alias, reverse-alias, and catch-all management routes (`/api/manage/*`, `/logout`)
 * - Bitwarden-compatible alias creation endpoints (`/api/alias/random/new`, `/api/v1/aliases`)
 */
export function createAdminApp(): Hono<{ Bindings: AdminEnv }> {
  const app = new Hono<{ Bindings: AdminEnv }>();

  // Enforce HTTPS for non-loopback origins and attach transport/anti-caching headers uniformly.
  app.use("*", async (c, next) => {
    const reqUrl = new URL(c.req.url);
    if (reqUrl.protocol === "http:" && !isLoopbackHostname(reqUrl.hostname)) {
      if (c.req.method === "GET" || c.req.method === "HEAD") {
        return new Response(null, {
          status: 308,
          headers: {
            Location: `https://${reqUrl.host}${reqUrl.pathname}${reqUrl.search}`,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
          },
        });
      }
      return jsonError(403, "HTTPS is required");
    }

    await next();

    if (reqUrl.protocol === "https:") {
      c.res.headers.set(
        "Strict-Transport-Security",
        "max-age=63072000; includeSubDomains",
      );
    }

    if (!c.res.headers.has("X-Content-Type-Options")) {
      c.res.headers.set("X-Content-Type-Options", "nosniff");
    }
    if (!c.res.headers.has("Cache-Control")) {
      c.res.headers.set("Cache-Control", "no-store");
    }
    if (!c.res.headers.has("Referrer-Policy")) {
      c.res.headers.set("Referrer-Policy", "no-referrer");
    }
    if (
      !c.res.headers.has("Content-Security-Policy") &&
      !c.res.headers.has("X-Frame-Options")
    ) {
      c.res.headers.set("X-Frame-Options", "DENY");
    }
  });

  app.onError((err, c) => {
    logStructured("error", "admin_http_unhandled_error", {
      path: new URL(c.req.url).pathname,
      method: c.req.method,
      message: err instanceof Error ? err.message : String(err),
    });
    return c.json({ error: "Internal server error" }, 500);
  });

  // Enforce Tailscale-User-Login allowlist when configured (defense-in-depth behind `tailscale serve`).
  app.use("*", createTailscaleIdentityMiddleware());

  app.get("/", async (c) => {
    const secretCheck = validateSecretConfiguration(c.env);
    if (!secretCheck.valid) {
      logStructured("error", "auth_misconfigured", {
        reason: secretCheck.reason,
        path: "/",
      });
      return jsonError(500, "Server authentication misconfigured");
    }

    const config = parseConfig(c.env);
    const sessionToken = parseSessionCookie(
      c.req.header("Cookie") ?? null,
      c.req.url,
    );
    const repo = new FreelayRepository(c.env.DB);
    const [expectedEpoch, passkeyCountRow] = await Promise.all([
      repo.getSessionEpoch(),
      c.env.DB.prepare("SELECT COUNT(*) AS total FROM passkeys").first<{ total: number }>(),
    ]);
    const hasPasskeys = Number(passkeyCountRow?.total ?? 0) > 0;

    let authenticated = false;
    let clearInvalidCookie = false;

    if (sessionToken) {
      authenticated = await verifySessionToken(config.hmacSecret, sessionToken, {
        expectedEpoch,
      });
      if (!authenticated) {
        const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
        if (rateLimited) {
          return rateLimited;
        }
        clearInvalidCookie = true;
      }
    }

    const isHttps = new URL(c.req.url).protocol === "https:";
    const nonce = generateCspNonce();
    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
    });
    applyUiSecurityHeaders(headers, nonce, isHttps);
    if (clearInvalidCookie) {
      headers.set("Set-Cookie", buildClearSessionCookie(c.req.url));
    }

    const htmlBody = renderDashboardHtml({
      authenticated,
      hasPasskeys,
      tailscaleUser: c.req.header("Tailscale-User-Login") ?? null,
      nonce,
      aliasDomain: config.aliasDomain,
      publicBaseUrl: config.publicBaseUrl,
    });

    return new Response(htmlBody, { status: 200, headers });
  });

  registerPasskeyRoutes(app);
  registerBitwardenRoutes(app as unknown as Hono<{ Bindings: Env }>);
  registerManagementRoutes(app as unknown as Hono<{ Bindings: Env }>);

  return app;
}
