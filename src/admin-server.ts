import { serve } from "@hono/node-server";
import { createAdminApp } from "./admin-app";
import type { AdminEnv } from "./api/tailscale";
import { logStructured, parseConfig, validateSecretConfiguration } from "./config";
import { createD1RestAdapter } from "./db/d1-rest-adapter";

/**
 * Simple in-memory fixed-window rate limiter matching the Cloudflare `RateLimit` binding interface
 * for the single-instance private Node admin server.
 */
function createMemoryRateLimiter(limit: number, windowSeconds: number): RateLimit {
  const buckets = new Map<string, { count: number; resetAt: number }>();

  return {
    async limit({ key }: { key: string }): Promise<{ success: boolean }> {
      const now = Date.now();
      const existing = buckets.get(key);
      if (!existing || existing.resetAt <= now) {
        if (buckets.size > 5_000) {
          for (const [k, v] of buckets) {
            if (v.resetAt <= now) {
              buckets.delete(k);
            }
          }
        }
        buckets.set(key, { count: 1, resetAt: now + windowSeconds * 1000 });
        return { success: true };
      }
      if (existing.count >= limit) {
        return { success: false };
      }
      existing.count += 1;
      return { success: true };
    },
  };
}

function requireEnvVar(name: string): string {
  const val = (process.env[name] ?? "").trim();
  if (!val) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val;
}

function buildAdminEnv(): AdminEnv {
  const db = createD1RestAdapter({
    accountId: requireEnvVar("CLOUDFLARE_ACCOUNT_ID"),
    databaseId: requireEnvVar("CLOUDFLARE_D1_DATABASE_ID"),
    apiToken: requireEnvVar("CLOUDFLARE_D1_API_TOKEN"),
  });

  const env = {
    DB: db,
    EMAIL: {
      async send() {
        throw new Error("EMAIL binding is only available on the Cloudflare Worker");
      },
    } as unknown as SendEmail,
    AUTH_LIMITER: createMemoryRateLimiter(10, 60),
    ALIAS_LIMITER: createMemoryRateLimiter(30, 60),
    ALIAS_DOMAIN: requireEnvVar("ALIAS_DOMAIN"),
    OWNER_EMAIL: requireEnvVar("OWNER_EMAIL"),
    OWNER_DISPLAY_NAME: process.env.OWNER_DISPLAY_NAME ?? "",
    OWNER_REDACT_NAMES: process.env.OWNER_REDACT_NAMES ?? "",
    PUBLIC_BASE_URL: process.env.PUBLIC_BASE_URL ?? "",
    DEFAULT_CATCH_ALL_MODE: process.env.DEFAULT_CATCH_ALL_MODE ?? "disabled",
    DEFAULT_TRACKER_STRIPPING_MODE: process.env.DEFAULT_TRACKER_STRIPPING_MODE ?? "full",
    ALIAS_PREFIX_MODE: process.env.ALIAS_PREFIX_MODE ?? "hostname",
    MAX_PARSE_BYTES: process.env.MAX_PARSE_BYTES ?? "15728640",
    ALLOW_RAW_FORWARD_FALLBACK: process.env.ALLOW_RAW_FORWARD_FALLBACK ?? "false",
    ADMIN_API_KEY: requireEnvVar("ADMIN_API_KEY"),
    BITWARDEN_API_KEY: process.env.BITWARDEN_API_KEY ?? "",
    HMAC_SECRET: process.env.HMAC_SECRET ?? "",
    TAILSCALE_ALLOWED_LOGINS: process.env.TAILSCALE_ALLOWED_LOGINS ?? "",
    REQUIRE_TAILSCALE_IDENTITY: process.env.REQUIRE_TAILSCALE_IDENTITY ?? "true",
    WEBAUTHN_RP_ID: process.env.WEBAUTHN_RP_ID ?? "",
    WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN ?? "",
  } as unknown as AdminEnv;

  // Fail fast at startup if configuration or secret invariants are invalid.
  parseConfig(env);
  const secretCheck = validateSecretConfiguration(env);
  if (!secretCheck.valid) {
    throw new Error(`Invalid secret configuration: ${secretCheck.reason}`);
  }

  return env;
}

function main(): void {
  const host = (process.env.ADMIN_HOST ?? "127.0.0.1").trim();
  const allowNonLoopback =
    (process.env.ALLOW_NON_LOOPBACK_BIND ?? "").trim().toLowerCase() === "true";

  if (host !== "127.0.0.1" && host !== "::1" && host !== "localhost" && !allowNonLoopback) {
    throw new Error(
      `Refusing to bind admin server to non-loopback address "${host}". ` +
        `Bind to 127.0.0.1 behind "tailscale serve", or set ALLOW_NON_LOOPBACK_BIND=true explicitly.`,
    );
  }

  const port = Number(process.env.ADMIN_PORT ?? "8787");
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid ADMIN_PORT: ${process.env.ADMIN_PORT}`);
  }

  const adminEnv = buildAdminEnv();
  const app = createAdminApp();

  const server = serve(
    {
      hostname: host,
      port,
      fetch: (request) => {
        // When fronted by `tailscale serve` over HTTPS, rewrite forwarded scheme/host so
        // Secure cookies, CSRF origin checks, and WebAuthn rpID/origin see the true Tailscale URL.
        const forwardedProto = request.headers.get("X-Forwarded-Proto")?.split(",")[0]?.trim();
        const forwardedHost =
          request.headers.get("X-Forwarded-Host")?.split(",")[0]?.trim() ||
          request.headers.get("Host")?.trim();
        let effectiveRequest = request;
        if (forwardedProto && forwardedHost) {
          const parsed = new URL(request.url);
          parsed.protocol = forwardedProto.endsWith(":") ? forwardedProto : `${forwardedProto}:`;
          parsed.host = forwardedHost;
          effectiveRequest = new Request(parsed.toString(), request);
        }
        return app.fetch(effectiveRequest, adminEnv);
      },
    },
    (info) => {
      logStructured("log", "admin_server_started", {
        host: info.address,
        port: info.port,
        tailscaleIdentityEnforced: Boolean(adminEnv.TAILSCALE_ALLOWED_LOGINS?.trim()),
      });
    },
  );

  const shutdown = (signal: string) => {
    logStructured("log", "admin_server_stopping", { signal });
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main();
