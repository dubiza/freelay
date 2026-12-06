import type { Hono } from "hono";
import { FreelayRepository } from "../db/repository";
import {
  generateCspNonce,
  verifyUnsubscribeToken,
} from "../services/crypto";
import { renderUnsubscribeHtml } from "../ui/dashboard";
import { applyUiSecurityHeaders } from "./middleware";

/**
 * Registers RFC 8058 1-click unsubscribe (`POST`) and link-scanner-safe confirmation (`GET`) routes.
 */
export function registerUnsubscribeRoutes(app: Hono<{ Bindings: Env }>): void {
  // RFC 8058 one-click POST arrives server-to-server from mail providers without Origin/session cookies.
  app.post("/api/unsubscribe/:token", async (c) => {
    const token = c.req.param("token");
    const adminKey = (c.env.ADMIN_API_KEY || "").trim();
    const aliasId = adminKey
      ? await verifyUnsubscribeToken(adminKey, token)
      : null;

    if (!aliasId) {
      return c.json({ error: "Invalid unsubscribe token" }, 403);
    }

    const repo = new FreelayRepository(c.env.DB);
    const alias = await repo.getAliasById(aliasId);
    if (!alias) {
      return c.json({ error: "Alias not found" }, 404);
    }

    if (alias.enabled) {
      await repo.updateAlias(alias.id, { enabled: false });
    }

    return c.json({ ok: true, muted: true }, 200);
  });

  // GET never mutates state so email link-prefetchers/scanners cannot accidentally mute an alias.
  app.get("/api/unsubscribe/:token", async (c) => {
    const token = c.req.param("token");
    const adminKey = (c.env.ADMIN_API_KEY || "").trim();
    const nonce = generateCspNonce();
    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
    });
    applyUiSecurityHeaders(headers, nonce);

    const aliasId = adminKey
      ? await verifyUnsubscribeToken(adminKey, token)
      : null;
    if (!aliasId) {
      const htmlBody = renderUnsubscribeHtml({
        nonce,
        valid: false,
        errorMessage: "Invalid or expired unsubscribe link.",
      });
      return new Response(htmlBody, { status: 403, headers });
    }

    const repo = new FreelayRepository(c.env.DB);
    const alias = await repo.getAliasById(aliasId);
    if (!alias) {
      const htmlBody = renderUnsubscribeHtml({
        nonce,
        valid: false,
        errorMessage: "This alias no longer exists.",
      });
      return new Response(htmlBody, { status: 404, headers });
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
