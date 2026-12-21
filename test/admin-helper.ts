import { env } from "cloudflare:workers";
import { createAdminApp } from "../src/admin-app";
import type { AdminEnv } from "../src/api/tailscale";

const adminApp = createAdminApp();

/**
 * Dispatches an HTTP request against the private Tailscale admin Hono app using the test Miniflare env.
 */
export function adminFetch(
  input: string | URL | Request,
  init?: RequestInit,
  envOverride?: Partial<AdminEnv>,
): Promise<Response> | Response {
  const request = input instanceof Request ? input : new Request(input, init);
  const effectiveEnv: AdminEnv = envOverride
    ? ({ ...env, ...envOverride } as AdminEnv)
    : (env as AdminEnv);
  return adminApp.fetch(request, effectiveEnv);
}
