import { logStructured } from "../config";
import { constantTimeEqual, verifySessionToken } from "../services/crypto";
import type { AuthScope } from "../types";

const SESSION_COOKIE_HTTPS = "__Host-freelay_session";
const SESSION_COOKIE_HTTP = "freelay_session";
const DEFAULT_SESSION_TTL_SECONDS = 2_592_000; // 30 days
const STATE_MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Authentication outcome returned by `authenticateRequest`. */
export type AuthenticateResult =
  | { ok: true; scope: AuthScope; authType: "api-key" | "cookie" }
  | { ok: false; response: Response };

/**
 * Extracts an API secret from `Authentication` or `Authorization` request headers.
 *
 * Supports SimpleLogin (`Authentication: <key>` or `Authentication: <email>:<key>`)
 * and addy.io / Bearer (`Authorization: Bearer <key>` or `Authorization: <key>`) formats.
 */
export function extractBearerOrAuthKey(request: Request): string | null {
  const authenticationHeader = request.headers.get("Authentication");
  if (authenticationHeader !== null) {
    const trimmed = authenticationHeader.trim();
    if (trimmed) {
      // Bitwarden SimpleLogin clients may send "<email>:<apiKey>" in Authentication.
      const colonIdx = trimmed.indexOf(":");
      const extracted = (colonIdx >= 0 ? trimmed.slice(colonIdx + 1) : trimmed).trim();
      if (extracted) {
        return extracted;
      }
    }
  }

  const authorizationHeader = request.headers.get("Authorization");
  if (authorizationHeader !== null) {
    const trimmed = authorizationHeader.trim();
    if (trimmed) {
      const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmed);
      const extracted = (bearerMatch ? bearerMatch[1] : trimmed).trim();
      if (extracted) {
        return extracted;
      }
    }
  }

  return null;
}

/**
 * Selects the session cookie name appropriate for the request's transport scheme.
 *
 * Uses `__Host-freelay_session` on HTTPS origins to bind path `/` without a `Domain`
 * attribute, and falls back to `freelay_session` only for plain `http://` local dev.
 */
export function getSessionCookieName(requestUrl: string): string {
  try {
    const url = new URL(requestUrl);
    return url.protocol === "https:" ? SESSION_COOKIE_HTTPS : SESSION_COOKIE_HTTP;
  } catch {
    return SESSION_COOKIE_HTTPS;
  }
}

/**
 * Parses the `Cookie` header and extracts the session token matching `requestUrl`'s scheme.
 */
export function parseSessionCookie(
  cookieHeader: string | null,
  requestUrl: string,
): string | null {
  if (!cookieHeader) {
    return null;
  }

  const targetName = getSessionCookieName(requestUrl);
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (name !== targetName) {
      continue;
    }
    const value = part.slice(eqIdx + 1).trim();
    return value ? value : null;
  }

  return null;
}

/**
 * Builds a hardened `Set-Cookie` header value for the admin session token.
 */
export function buildSessionCookie(
  token: string,
  requestUrl: string,
  maxAgeSeconds = DEFAULT_SESSION_TTL_SECONDS,
): string {
  const name = getSessionCookieName(requestUrl);
  const isHttps = name === SESSION_COOKIE_HTTPS;
  const clampedMaxAge = Math.max(0, Math.floor(maxAgeSeconds));

  const attributes = [
    `${name}=${token}`,
    "HttpOnly",
    ...(isHttps ? ["Secure"] : []),
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${clampedMaxAge}`,
  ];

  return attributes.join("; ");
}

/**
 * Builds an expired `Set-Cookie` header value that clears the active session cookie.
 */
export function buildClearSessionCookie(requestUrl: string): string {
  return buildSessionCookie("", requestUrl, 0);
}

/**
 * Verifies same-origin CSRF invariants for browser-initiated state-mutating requests.
 *
 * Requires `Origin` host+protocol to match the request URL when present, or
 * `Sec-Fetch-Site: same-origin` when `Origin` is omitted.
 */
export function verifyCsrf(request: Request): boolean {
  let reqUrl: URL;
  try {
    reqUrl = new URL(request.url);
  } catch {
    return false;
  }

  const originHeader = request.headers.get("Origin");
  if (originHeader !== null) {
    try {
      const originUrl = new URL(originHeader);
      return (
        originUrl.host === reqUrl.host && originUrl.protocol === reqUrl.protocol
      );
    } catch {
      return false;
    }
  }

  return request.headers.get("Sec-Fetch-Site") === "same-origin";
}

/**
 * Enforces Cloudflare Workers Rate Limiting (`env.AUTH_LIMITER`) keyed by client IP.
 *
 * Returns a `429 Too Many Requests` JSON response when the limit is exceeded, or `null`
 * when the caller remains within quota.
 */
export async function checkAuthRateLimit(
  request: Request,
  env: Env,
): Promise<Response | null> {
  if (!env.AUTH_LIMITER) {
    return null;
  }

  const key = request.headers.get("CF-Connecting-IP") || "local";
  try {
    const { success } = await env.AUTH_LIMITER.limit({ key });
    if (!success) {
      logStructured("warn", "auth_rate_limited", {
        path: new URL(request.url).pathname,
      });
      return jsonError(429, "Too many requests");
    }
  } catch (err) {
    // Fail open on rate-limiter binding hiccups only after logging so valid admin access isn't locked out.
    logStructured("error", "auth_rate_limiter_error", {
      message: err instanceof Error ? err.message : String(err),
    });
  }

  return null;
}

/**
 * Authenticates an HTTP request against the required authorization scope (`admin` or `bitwarden`).
 *
 * Enforces constant-time secret verification, least-privilege key scoping (`BITWARDEN_API_KEY`
 * rejected with `403` on admin endpoints), cookie-session CSRF protection, and rate-limiting on
 * failed authentication attempts.
 */
export async function authenticateRequest(
  request: Request,
  env: Env,
  requiredScope: AuthScope,
): Promise<AuthenticateResult> {
  const adminKey = (env.ADMIN_API_KEY || "").trim();
  const bitwardenKey = (env.BITWARDEN_API_KEY || "").trim();
  const headerKey = extractBearerOrAuthKey(request);

  if (headerKey !== null) {
    if (adminKey && (await constantTimeEqual(headerKey, adminKey))) {
      return { ok: true, scope: "admin", authType: "api-key" };
    }

    if (bitwardenKey && (await constantTimeEqual(headerKey, bitwardenKey))) {
      if (requiredScope === "bitwarden") {
        return { ok: true, scope: "bitwarden", authType: "api-key" };
      }

      const rateLimited = await checkAuthRateLimit(request, env);
      if (rateLimited) {
        return { ok: false, response: rateLimited };
      }
      return { ok: false, response: jsonError(403, "Insufficient key scope") };
    }

    const rateLimited = await checkAuthRateLimit(request, env);
    if (rateLimited) {
      return { ok: false, response: rateLimited };
    }
    return { ok: false, response: jsonError(401, "Unauthorized") };
  }

  if (requiredScope === "admin") {
    const sessionToken = parseSessionCookie(
      request.headers.get("Cookie"),
      request.url,
    );
    if (
      sessionToken &&
      adminKey &&
      (await verifySessionToken(adminKey, sessionToken))
    ) {
      if (
        STATE_MUTATING_METHODS.has(request.method.toUpperCase()) &&
        !verifyCsrf(request)
      ) {
        const rateLimited = await checkAuthRateLimit(request, env);
        if (rateLimited) {
          return { ok: false, response: rateLimited };
        }
        return { ok: false, response: jsonError(403, "CSRF validation failed") };
      }
      return { ok: true, scope: "admin", authType: "cookie" };
    }
  }

  const rateLimited = await checkAuthRateLimit(request, env);
  if (rateLimited) {
    return { ok: false, response: rateLimited };
  }
  return { ok: false, response: jsonError(401, "Unauthorized") };
}

/**
 * Applies scoped CORS headers exclusively for Bitwarden-compatible alias creation endpoints.
 *
 * Intentionally omits `Access-Control-Allow-Credentials` so browser cookies are never exposed
 * cross-origin.
 */
export function applyBitwardenCorsHeaders(headers: Headers): void {
  headers.set("Access-Control-Allow-Origin", "*");
  headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  headers.set(
    "Access-Control-Allow-Headers",
    "Authorization, Authentication, Content-Type, X-Requested-With",
  );
  headers.set("Access-Control-Max-Age", "86400");
}

/**
 * Applies strict Content Security Policy and browser hardening headers to HTML UI responses.
 */
export function applyUiSecurityHeaders(headers: Headers, nonce: string): void {
  headers.set(
    "Content-Security-Policy",
    `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
  );
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cache-Control", "no-store");
}

/**
 * Builds a JSON error `Response` with consistent `{ error }` payload structure.
 */
export function jsonError(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}
