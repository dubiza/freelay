import type { Hono } from "hono";
import { MIN_SECRET_LENGTH, isWeakOrPlaceholderSecret } from "../config";
import { FreelayRepository } from "../db/repository";
import {
  generateCspNonce,
  parseAndVerifyUnsubscribeToken,
} from "../services/crypto";
import { renderUnsubscribeHtml } from "../ui/dashboard";
import { applyUiSecurityHeaders, checkAuthRateLimit } from "./middleware";

/**
 * Resolves the dedicated HMAC secret (or fallback admin key) if it satisfies the minimum
 * length floor and non-placeholder validation.
 */
function resolveUnsubscribeSecret(env: Env): string | null {
  const dedicatedHmac = (env.HMAC_SECRET || "").trim();
  if (dedicatedHmac) {
    return dedicatedHmac.length >= MIN_SECRET_LENGTH &&
      !isWeakOrPlaceholderSecret(dedicatedHmac)
      ? dedicatedHmac
      : null;
  }

  const adminKey = (env.ADMIN_API_KEY || "").trim();
  return adminKey.length >= MIN_SECRET_LENGTH && !isWeakOrPlaceholderSecret(adminKey)
    ? adminKey
    : null;
}

/**
 * Registers RFC 8058 1-click unsubscribe (`POST`) and link-scanner-safe confirmation (`GET`) routes.
 */
export function registerUnsubscribeRoutes(app: Hono<{ Bindings: Env }>): void {
  // RFC 8058 one-click POST arrives server-to-server from mail providers without Origin/session cookies.
  app.post("/api/unsubscribe/:token", async (c) => {
    const token = c.req.param("token");
    const hmacSecret = resolveUnsubscribeSecret(c.env);
    const parsed = hmacSecret
      ? await parseAndVerifyUnsubscribeToken(hmacSecret, token)
      : null;

    if (!parsed) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return c.json({ error: "Invalid unsubscribe token" }, 403);
    }

    const repo = new FreelayRepository(c.env.DB);
    const alias = await repo.getAliasById(parsed.aliasId);
    if (!alias) {
      return c.json({ error: "Alias not found" }, 404);
    }

    if (alias.unsub_version !== parsed.version) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return c.json({ error: "Invalid unsubscribe token" }, 403);
    }

    if (alias.enabled) {
      await repo.updateAlias(alias.id, { enabled: false });
    }

    return c.json({ ok: true, muted: true }, 200);
  });

  // GET never mutates state so email link-prefetchers/scanners cannot accidentally mute an alias.
  app.get("/api/unsubscribe/:token", async (c) => {
    const token = c.req.param("token");
    const hmacSecret = resolveUnsubscribeSecret(c.env);
    const nonce = generateCspNonce();
    const isHttps = new URL(c.req.url).protocol === "https:";
    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
    });
    applyUiSecurityHeaders(headers, nonce, isHttps);

    const parsed = hmacSecret
      ? await parseAndVerifyUnsubscribeToken(hmacSecret, token)
      : null;
    if (!parsed) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      const htmlBody = renderUnsubscribeHtml({
        nonce,
        valid: false,
        errorMessage: "Invalid or expired unsubscribe link.",
      });
      return new Response(htmlBody, { status: 403, headers });
    }

    const repo = new FreelayRepository(c.env.DB);
    const alias = await repo.getAliasById(parsed.aliasId);
    if (!alias) {
      const htmlBody = renderUnsubscribeHtml({
        nonce,
        valid: false,
        errorMessage: "This alias no longer exists.",
      });
      return new Response(htmlBody, { status: 404, headers });
    }

    if (alias.unsub_version !== parsed.version) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      const htmlBody = renderUnsubscribeHtml({
        nonce,
        valid: false,
        errorMessage: "Invalid or expired unsubscribe link.",
      });
      return new Response(htmlBody, { status: 403, headers });
    }

    const htmlBody = renderUnsubscribeHtml({
      nonce,
      valid: true,
      aliasEmail: alias.email,
      token,
      muted: !alias.enabled,
    });
    return new Response(htmlBody, { status: 200, headers });
  });
}
