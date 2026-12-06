import { Hono } from "hono";
import { registerBitwardenRoutes } from "./api/bitwarden";
import { registerManagementRoutes } from "./api/management";
import { applyUiSecurityHeaders, parseSessionCookie } from "./api/middleware";
import { registerUnsubscribeRoutes } from "./api/unsubscribe";
import { logStructured, parseConfig } from "./config";
import { handleBounceQueue } from "./services/bounce-handler";
import { generateCspNonce, verifySessionToken } from "./services/crypto";
import { handleEmail } from "./services/email-router";
import type { CloudflareEmailEvent } from "./types";
import { renderDashboardHtml } from "./ui/dashboard";

const app = new Hono<{ Bindings: Env }>();

app.onError((err, c) => {
  logStructured("error", "http_unhandled_error", {
    path: new URL(c.req.url).pathname,
    method: c.req.method,
    message: err instanceof Error ? err.message : String(err),
  });
  return c.json({ error: "Internal server error" }, 500);
});

app.get("/", async (c) => {
  const config = parseConfig(c.env);
  const sessionToken = parseSessionCookie(
    c.req.header("Cookie") ?? null,
    c.req.url,
  );
  const authenticated = Boolean(
    sessionToken &&
      config.adminApiKey &&
      (await verifySessionToken(config.adminApiKey, sessionToken)),
  );

  const nonce = generateCspNonce();
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
  });
  applyUiSecurityHeaders(headers, nonce);

  const htmlBody = renderDashboardHtml({
    authenticated,
    nonce,
    aliasDomain: config.aliasDomain,
    publicBaseUrl: config.publicBaseUrl,
  });

  return new Response(htmlBody, { status: 200, headers });
});

registerBitwardenRoutes(app);
registerManagementRoutes(app);
registerUnsubscribeRoutes(app);

/**
 * Cloudflare Worker entrypoint wiring HTTP (`fetch`), Email Routing (`email`),
 * and Email Sending bounce/complaint Queue events (`queue`).
 */
export default {
  fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Response | Promise<Response> {
    return app.fetch(request, env, ctx);
  },

  async email(
    message: ForwardableEmailMessage,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    await handleEmail(message, env, ctx);
  },

  async queue(
    batch: MessageBatch<CloudflareEmailEvent>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    await handleBounceQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, CloudflareEmailEvent>;
