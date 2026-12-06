import { logStructured, validateSecretConfiguration } from "../config";
import { FreelayRepository } from "../db/repository";
import { constantTimeEqual, verifySessionToken } from "../services/crypto";
import type { AuthScope } from "../types";

const SESSION_COOKIE_HTTPS = "__Host-freelay_session";
const SESSION_COOKIE_HTTP = "freelay_session";
const DEFAULT_SESSION_TTL_SECONDS = 2_592_000; // 30 days
const STATE_MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Maximum HTTP JSON/form request body size accepted by API and login endpoints (16 KiB). */
export const MAX_HTTP_BODY_BYTES = 16_384;

/**
 * Raised when an HTTP request body exceeds `MAX_HTTP_BODY_BYTES`.
 */
export class PayloadTooLargeError extends Error {
  constructor(message = "Request body too large") {
    super(message);
    this.name = "PayloadTooLargeError";
  }
}

/**
 * Reads an HTTP request body up to `maxBytes` so oversized payloads cannot exhaust Worker memory.
 *
 * Rejects early via `Content-Length` when declared, and also enforces the byte ceiling while
 * streaming chunks to defend against chunked or spoofed requests lacking `Content-Length`.
 */
export async function readBoundedBodyText(
  request: Request,
  maxBytes = MAX_HTTP_BODY_BYTES,
): Promise<string> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const trimmedLength = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmedLength)) {
      const declaredBytes = Number(trimmedLength);
      if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
        await request.body?.cancel().catch(() => {});
        throw new PayloadTooLargeError();
      }
    }
  }

  if (!request.body) {
    return "";
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder().decode(merged);
}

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
 * Determines whether a hostname refers to a local loopback interface for HTTP dev fallback.
 *
 * Restricts plain-HTTP cookie fallback and HTTPS redirect exemptions strictly to loopback hosts
 * so remote `http://` traffic never receives unencrypted session cookies.
 */
export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "[::1]" ||
    normalized === "::1" ||
    normalized.endsWith(".localhost")
  );
}

/**
 * Selects the session cookie name appropriate for the request's transport scheme.
 *
 * Uses `__Host-freelay_session` on HTTPS (and any non-loopback origin) to enforce `Secure`
 * and path `/` binding without a `Domain` attribute, falling back to `freelay_session` only
 * for plain `http://` loopback local development.
 */
export function getSessionCookieName(requestUrl: string): string {
  try {
    const url = new URL(requestUrl);
    return url.protocol === "http:" && isLoopbackHostname(url.hostname)
      ? SESSION_COOKIE_HTTP
      : SESSION_COOKIE_HTTPS;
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
 * `Sec-Fetch-Site: same-origin` when `Origin` is omitted or literally `"null"`
 * (which browsers emit on same-origin `<form method="POST">` under `Referrer-Policy: no-referrer`).
 */
export function verifyCsrf(request: Request): boolean {
  let reqUrl: URL;
  try {
    reqUrl = new URL(request.url);
  } catch {
    return false;
  }

  const secFetchSite =
    request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase() ?? null;
  const originHeader = request.headers.get("Origin");
  if (originHeader !== null) {
    // Browsers strip Origin to "null" for same-origin POST forms under Referrer-Policy: no-referrer;
    // rely on unforgeable Fetch Metadata rather than weakening Referrer-Policy.
    if (originHeader.trim().toLowerCase() === "null") {
      return secFetchSite === "same-origin";
    }
    try {
      const originUrl = new URL(originHeader);
      return (
        originUrl.host === reqUrl.host && originUrl.protocol === reqUrl.protocol
      );
    } catch {
      return false;
    }
  }

  return secFetchSite === "same-origin";
}

/**
 * Detects cross-origin browser requests (`Origin` mismatch, `Origin: null` without
 * `Sec-Fetch-Site: same-origin`, or non-same-origin `Sec-Fetch-Site`) so unauthenticated
 * endpoints like `POST /login` can reject cross-site attacks before consuming the victim
 * IP's `AUTH_LIMITER` quota.
 *
 * Non-browser API/CLI clients that omit both `Origin` and `Sec-Fetch-Site` are allowed through.
 */
export function isCrossOriginBrowserRequest(request: Request): boolean {
  let reqUrl: URL;
  try {
    reqUrl = new URL(request.url);
  } catch {
    return true;
  }

  const secFetchSite =
    request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase() ?? null;
  const originHeader = request.headers.get("Origin");
  if (originHeader !== null) {
    if (originHeader.trim().toLowerCase() === "null") {
      return secFetchSite !== "same-origin";
    }
    try {
      const originUrl = new URL(originHeader);
      return (
        originUrl.host !== reqUrl.host || originUrl.protocol !== reqUrl.protocol
      );
    } catch {
      return true;
    }
  }

  if (secFetchSite !== null) {
    return secFetchSite !== "same-origin" && secFetchSite !== "none";
  }

  return false;
}

/**
 * Parses an IPv6 address (with optional embedded trailing IPv4) into 8 16-bit hextets.
 */
function parseIpv6Hextets(address: string): number[] | null {
  if (!address) {
    return null;
  }

  const doubleColonParts = address.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentGroup = (
    raw: string,
    allowTrailingIpv4: boolean,
  ): number[] | null => {
    if (!raw) {
      return [];
    }
    const tokens = raw.split(":");
    const hextets: number[] = [];

    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (!token) {
        return null;
      }

      if (token.includes(".")) {
        if (!allowTrailingIpv4 || i !== tokens.length - 1) {
          return null;
        }
        const octets = token.split(".");
        if (octets.length !== 4) {
          return null;
        }
        const nums: number[] = [];
        for (const octet of octets) {
          if (!/^\d{1,3}$/.test(octet)) {
            return null;
          }
          const value = Number.parseInt(octet, 10);
          if (value < 0 || value > 255) {
            return null;
          }
          nums.push(value);
        }
        hextets.push((nums[0] << 8) | nums[1], (nums[2] << 8) | nums[3]);
        continue;
      }

      if (!/^[0-9a-f]{1,4}$/.test(token)) {
        return null;
      }
      hextets.push(Number.parseInt(token, 16));
    }

    return hextets;
  };

  if (doubleColonParts.length === 2) {
    const [leftRaw, rightRaw] = doubleColonParts;
    const left = parseSegmentGroup(leftRaw, false);
    const right = parseSegmentGroup(rightRaw, true);
    if (!left || !right) {
      return null;
    }
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    return [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  const full = parseSegmentGroup(address, true);
  if (!full || full.length !== 8) {
    return null;
  }
  return full;
}

/**
 * Normalizes a client IP into a rate-limiter bucket key.
 *
 * Aggregates IPv6 addresses to their `/64` prefix so callers rotating interface identifiers
 * within the same residential or server `/64` allocation cannot trivially bypass rate limits.
 */
export function normalizeRateLimitKey(rawIp: string | null | undefined): string {
  const trimmed = (rawIp ?? "").trim();
  if (!trimmed) {
    return "local";
  }

  if (!trimmed.includes(":")) {
    return trimmed;
  }

  let addr = trimmed.toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx >= 0) {
    addr = addr.slice(0, zoneIdx);
  }

  const hextets = parseIpv6Hextets(addr);
  if (!hextets) {
    return trimmed.toLowerCase();
  }

  // Extract the embedded IPv4 address for IPv4-mapped IPv6 (`::ffff:0:0/96`) so distinct
  // IPv4 clients are never collapsed into a single global `0000:0000:0000:0000::/64` bucket.
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    return formatEmbeddedIpv4(hextets[6], hextets[7]);
  }

  // Separate RFC 6052 NAT64 (`64:ff9b::/96`) clients by their embedded IPv4 address.
  if (
    hextets[0] === 0x0064 &&
    hextets[1] === 0xff9b &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0
  ) {
    return `nat64:${formatEmbeddedIpv4(hextets[6], hextets[7])}`;
  }

  // Keep IPv6 loopback distinct from general ::/64 traffic.
  if (hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1) {
    return "::1";
  }

  const prefix = hextets
    .slice(0, 4)
    .map((h) => h.toString(16).padStart(4, "0"))
    .join(":");
  return `${prefix}::/64`;
}

function formatEmbeddedIpv4(highHextet: number, lowHextet: number): string {
  return [
    (highHextet >> 8) & 0xff,
    highHextet & 0xff,
    (lowHextet >> 8) & 0xff,
    lowHextet & 0xff,
  ].join(".");
}

/**
 * Enforces Cloudflare Workers Rate Limiting (`env.AUTH_LIMITER`) keyed by normalized client IP.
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

  const key = normalizeRateLimitKey(request.headers.get("CF-Connecting-IP"));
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
 * Enforces Cloudflare Workers Rate Limiting (`env.ALIAS_LIMITER`) on alias creation endpoints.
 *
 * Prevents a compromised `BITWARDEN_API_KEY` or automated client from flooding D1 with
 * unbounded alias rows.
 */
export async function checkAliasCreateRateLimit(
  request: Request,
  env: Env,
): Promise<Response | null> {
  if (!env.ALIAS_LIMITER) {
    return null;
  }

  const key = normalizeRateLimitKey(request.headers.get("CF-Connecting-IP"));
  try {
    const { success } = await env.ALIAS_LIMITER.limit({ key });
    if (!success) {
      logStructured("warn", "alias_create_rate_limited", {
        path: new URL(request.url).pathname,
      });
      return jsonError(429, "Too many alias creation requests");
    }
  } catch (err) {
    // Fail open on rate-limiter binding hiccups only after logging so legitimate alias creation isn't blocked.
    logStructured("error", "alias_rate_limiter_error", {
      message: err instanceof Error ? err.message : String(err),
    });
  }

  return null;
}

/**
 * Authenticates an HTTP request against the required authorization scope (`admin` or `bitwarden`).
 *
 * Validates secret configuration invariants first (returning `500` if misconfigured), enforces
 * constant-time secret verification, least-privilege key scoping (`BITWARDEN_API_KEY` rejected
 * with `403` on admin endpoints), epoch-bound cookie verification, CSRF checks, and rate limiting
 * on failed authentication attempts.
 */
export async function authenticateRequest(
  request: Request,
  env: Env,
  requiredScope: AuthScope,
): Promise<AuthenticateResult> {
  const secretCheck = validateSecretConfiguration(env);
  if (!secretCheck.valid) {
    logStructured("error", "auth_misconfigured", {
      reason: secretCheck.reason,
      path: new URL(request.url).pathname,
    });
    return {
      ok: false,
      response: jsonError(500, "Server authentication misconfigured"),
    };
  }

  const { adminKey, bitwardenKey, hmacSecret } = secretCheck;
  const headerKey = extractBearerOrAuthKey(request);

  if (headerKey !== null) {
    if (await constantTimeEqual(headerKey, adminKey)) {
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
    if (sessionToken) {
      const expectedEpoch = await new FreelayRepository(env.DB).getSessionEpoch();
      if (await verifySessionToken(hmacSecret, sessionToken, { expectedEpoch })) {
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
 *
 * Sets HSTS on HTTPS responses so browsers refuse downgrade attempts on subsequent visits.
 */
export function applyUiSecurityHeaders(
  headers: Headers,
  nonce: string,
  isHttps = true,
): void {
  headers.set(
    "Content-Security-Policy",
    `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
  );
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cache-Control", "no-store");
  if (isHttps) {
    headers.set(
      "Strict-Transport-Security",
      "max-age=63072000; includeSubDomains",
    );
  }
}

/**
 * Builds a JSON error `Response` with consistent `{ error }` payload structure and anti-caching headers.
 */
export function jsonError(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
