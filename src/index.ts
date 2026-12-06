import { Hono } from "hono";
import { registerBitwardenRoutes } from "./api/bitwarden";
import { registerManagementRoutes } from "./api/management";
import {
  applyUiSecurityHeaders,
  isLoopbackHostname,
  jsonError,
  parseSessionCookie,
} from "./api/middleware";
import { registerUnsubscribeRoutes } from "./api/unsubscribe";
import { logStructured, parseConfig } from "./config";
import { FreelayRepository } from "./db/repository";
import { handleBounceQueue } from "./services/bounce-handler";
import { generateCspNonce, verifySessionToken } from "./services/crypto";
import { handleEmail } from "./services/email-router";
import type { CloudflareEmailEvent } from "./types";
import { renderDashboardHtml } from "./ui/dashboard";

const app = new Hono<{ Bindings: Env }>();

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

  if (
    reqUrl.pathname.startsWith("/api/") ||
    reqUrl.pathname === "/login" ||
    reqUrl.pathname === "/logout"
  ) {
    c.res.headers.set("X-Content-Type-Options", "nosniff");
    c.res.headers.set("Cache-Control", "no-store");
  }
});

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
  const expectedEpoch = await new FreelayRepository(c.env.DB).getSessionEpoch();
  const authenticated = Boolean(
    sessionToken &&
      config.hmacSecret &&
      (await verifySessionToken(config.hmacSecret, sessionToken, {
        expectedEpoch,
      })),
  );

  const isHttps = new URL(c.req.url).protocol === "https:";
  const nonce = generateCspNonce();
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
  });
  applyUiSecurityHeaders(headers, nonce, isHttps);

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
