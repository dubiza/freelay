import { Hono } from "hono";
import { isLoopbackHostname, jsonError } from "./api/middleware";
import { registerUnsubscribeRoutes } from "./api/unsubscribe";
import { logStructured } from "./config";
import { handleBounceQueue } from "./services/bounce-handler";
import { handleEmail } from "./services/email-router";
import type { CloudflareEmailEvent } from "./types";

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
  if (!c.res.headers.has("Content-Security-Policy") && !c.res.headers.has("X-Frame-Options")) {
    c.res.headers.set("X-Frame-Options", "DENY");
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

// Public Worker intentionally exposes ONLY RFC 8058 1-click unsubscribe links over HTTP.
// Admin UI, management API, and Bitwarden endpoints run exclusively on the private Tailscale server.
registerUnsubscribeRoutes(app);

app.notFound((c) => c.json({ error: "Not found" }, 404));

/**
 * Public Cloudflare Worker entrypoint wiring minimal HTTP (`fetch`, unsubscribe only),
 * Email Routing (`email`), and Email Sending bounce/complaint Queue events (`queue`).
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
