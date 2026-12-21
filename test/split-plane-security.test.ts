import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createD1RestAdapter } from "../src/db/d1-rest-adapter";
import { adminFetch } from "./admin-helper";

const PUBLIC_URL = "https://freelay.example.com";
const TAILNET_URL = "https://freelay.demo-tailnet.ts.net";

describe("Split-Plane Architecture: Public Worker Isolation, D1 REST Adapter, Tailscale & Passkeys", () => {
  describe("1. Public Cloudflare Worker isolation", () => {
    it("returns 404 for admin UI, /login, management API, and Bitwarden routes on the public Worker", async () => {
      const blockedRequests: Array<[string, RequestInit?]> = [
        ["/", { method: "GET" }],
        [
          "/login",
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
          },
        ],
        [
          "/api/manage/aliases",
          {
            method: "GET",
            headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
          },
        ],
        [
          "/api/alias/random/new",
          {
            method: "POST",
            headers: { Authentication: env.BITWARDEN_API_KEY },
          },
        ],
        [
          "/api/v1/aliases",
          {
            method: "POST",
            headers: { Authorization: `Bearer ${env.BITWARDEN_API_KEY}` },
          },
        ],
        ["/api/auth/passkey/status", { method: "GET" }],
      ];

      for (const [path, init] of blockedRequests) {
        const res = await exports.default.fetch(`${PUBLIC_URL}${path}`, init);
        expect(res.status, `Public Worker should return 404 for ${path}`).toBe(404);
        expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
        expect(res.headers.get("X-Frame-Options")).toBe("DENY");
      }
    });
  });

  describe("2. Cloudflare D1 HTTP REST adapter", () => {
    it("executes single queries and atomic batch queries with proper Authorization and error propagation", async () => {
      const capturedBodies: unknown[] = [];
      let capturedUrl = "";
      let capturedAuth = "";

      const mockFetch: typeof fetch = async (input, init) => {
        capturedUrl = String(input);
        capturedAuth = new Headers(init?.headers).get("Authorization") ?? "";
        const parsed = JSON.parse(String(init?.body ?? "{}"));
        capturedBodies.push(parsed);

        if ("batch" in parsed) {
          return new Response(
            JSON.stringify({
              success: true,
              result: [
                { success: true, results: [{ total: 2 }], meta: { rows_read: 2 } },
                {
                  success: true,
                  results: [{ id: "a1", email: "shop@mail.example.com" }],
                  meta: { rows_read: 1 },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (String(parsed.sql).includes("FAIL_UNIQUE")) {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 7500, message: "UNIQUE constraint failed: aliases.email" }],
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          );
        }

        return new Response(
          JSON.stringify({
            success: true,
            result: [
              {
                success: true,
                results: [{ id: "row-1", total: 42 }],
                meta: { changes: 1, rows_read: 1 },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      };

      const db = createD1RestAdapter({
        accountId: "acct-123",
        databaseId: "db-456",
        apiToken: "cf-token-xyz",
        fetchImpl: mockFetch,
      });

      const firstRow = await db
        .prepare("SELECT id, total FROM test WHERE id = ?")
        .bind("row-1")
        .first<{ id: string; total: number }>();
      expect(firstRow).toEqual({ id: "row-1", total: 42 });
      expect(capturedUrl).toBe(
        "https://api.cloudflare.com/client/v4/accounts/acct-123/d1/database/db-456/query",
      );
      expect(capturedAuth).toBe("Bearer cf-token-xyz");

      const firstCol = await db
        .prepare("SELECT id, total FROM test WHERE id = ?")
        .bind("row-1")
        .first<number>("total");
      expect(firstCol).toBe(42);

      const batchRes = await db.batch([
        db.prepare("SELECT COUNT(*) AS total FROM aliases"),
        db.prepare("SELECT id, email FROM aliases LIMIT ?").bind(10),
      ]);
      expect(batchRes).toHaveLength(2);
      expect(batchRes[0].results).toEqual([{ total: 2 }]);
      expect(batchRes[1].results).toEqual([{ id: "a1", email: "shop@mail.example.com" }]);
      expect(capturedBodies.at(-1)).toEqual({
        batch: [
          { sql: "SELECT COUNT(*) AS total FROM aliases", params: [] },
          { sql: "SELECT id, email FROM aliases LIMIT ?", params: [10] },
        ],
      });

      await expect(db.prepare("INSERT FAIL_UNIQUE").run()).rejects.toThrow(
        "UNIQUE constraint failed: aliases.email",
      );
    });
  });

  describe("3. Tailscale identity allowlist enforcement", () => {
    it("blocks missing or unauthorized Tailscale-User-Login headers and fails closed when required", async () => {
      const missingRes = await adminFetch(
        `${TAILNET_URL}/api/auth/passkey/status`,
        { method: "GET" },
        { TAILSCALE_ALLOWED_LOGINS: "owner@gmail.com" },
      );
      expect(missingRes.status).toBe(403);

      const wrongUserRes = await adminFetch(
        `${TAILNET_URL}/api/auth/passkey/status`,
        {
          method: "GET",
          headers: { "Tailscale-User-Login": "intruder@evil.com" },
        },
        { TAILSCALE_ALLOWED_LOGINS: "owner@gmail.com" },
      );
      expect(wrongUserRes.status).toBe(403);

      const allowedRes = await adminFetch(
        `${TAILNET_URL}/api/auth/passkey/status`,
        {
          method: "GET",
          headers: { "Tailscale-User-Login": "OWNER@gmail.com" },
        },
        { TAILSCALE_ALLOWED_LOGINS: "owner@gmail.com" },
      );
      expect(allowedRes.status).toBe(200);
      const allowedBody = (await allowedRes.json()) as {
        passkeyCount: number;
        bootstrapMode: boolean;
        tailscaleUser: string;
      };
      expect(allowedBody.bootstrapMode).toBe(true);
      expect(allowedBody.tailscaleUser).toBe("OWNER@gmail.com");

      const misconfigRes = await adminFetch(
        `${TAILNET_URL}/api/auth/passkey/status`,
        { method: "GET" },
        { REQUIRE_TAILSCALE_IDENTITY: "true", TAILSCALE_ALLOWED_LOGINS: "" },
      );
      expect(misconfigRes.status).toBe(500);
    });
  });

  describe("4. WebAuthn Passkey lifecycle & UI", () => {
    it("supports bootstrap registration options, locks registration after first passkey, and prevents deleting last passkey", async () => {
      // Bootstrap mode: 0 passkeys registered
      const uiBootstrap = await adminFetch(`${TAILNET_URL}/`, {
        headers: { "Tailscale-User-Login": "owner@gmail.com" },
      });
      expect(uiBootstrap.status).toBe(200);
      const bootstrapHtml = await uiBootstrap.text();
      expect(bootstrapHtml).toContain("First-Time Passkey Setup");
      expect(bootstrapHtml).toContain("Tailscale: owner@gmail.com");
      expect(bootstrapHtml).not.toContain("ADMIN_API_KEY");

      const regOptsRes = await adminFetch(`${TAILNET_URL}/api/auth/passkey/register/options`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: TAILNET_URL,
        },
        body: JSON.stringify({}),
      });
      expect(regOptsRes.status).toBe(200);
      const regOpts = (await regOptsRes.json()) as {
        challengeId: string;
        options: { rp: { id: string; name: string }; challenge: string };
      };
      expect(regOpts.challengeId).toBeTruthy();
      expect(regOpts.options.rp.id).toBe("freelay.demo-tailnet.ts.net");
      expect(regOpts.options.challenge).toBeTruthy();

      // Seed a registered passkey into D1
      await env.DB.prepare(
        `INSERT INTO passkeys (id, public_key, counter, device_type, backed_up, transports, label)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind("cred-primary-1", "AQIDBA", 1, "multiDevice", 1, '["internal"]', "MacBook Touch ID")
        .run();

      // Now unauthenticated UI shows Passkey Sign In (not bootstrap, not API key)
      const uiSignIn = await adminFetch(`${TAILNET_URL}/`);
      const signInHtml = await uiSignIn.text();
      expect(signInHtml).toContain("Sign In with Passkey");
      expect(signInHtml).not.toContain("First-Time Passkey Setup");
      expect(signInHtml).not.toContain("ADMIN_API_KEY");

      // Unauthenticated registration options are now blocked (401)
      const blockedReg = await adminFetch(`${TAILNET_URL}/api/auth/passkey/register/options`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: TAILNET_URL,
        },
        body: JSON.stringify({}),
      });
      expect(blockedReg.status).toBe(401);

      // Login options return the registered credential in allowCredentials
      const loginOptsRes = await adminFetch(`${TAILNET_URL}/api/auth/passkey/login/options`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: TAILNET_URL,
        },
        body: JSON.stringify({}),
      });
      expect(loginOptsRes.status).toBe(200);
      const loginOpts = (await loginOptsRes.json()) as {
        challengeId: string;
        options: { allowCredentials: Array<{ id: string }> };
      };
      expect(loginOpts.options.allowCredentials.map((c) => c.id)).toContain("cred-primary-1");

      // Invalid/unknown challenge on login verify is rejected (401)
      const badVerify = await adminFetch(`${TAILNET_URL}/api/auth/passkey/login/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: TAILNET_URL,
          "CF-Connecting-IP": "198.51.100.77",
        },
        body: JSON.stringify({
          challengeId: "nonexistent-challenge",
          response: { id: "cred-primary-1" },
        }),
      });
      expect(badVerify.status).toBe(401);

      // Authenticated admin can list passkeys (without public_key) and cannot delete the last one
      const listRes = await adminFetch(`${TAILNET_URL}/api/manage/passkeys`, {
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });
      expect(listRes.status).toBe(200);
      const listBody = (await listRes.json()) as {
        passkeys: Array<Record<string, unknown>>;
      };
      expect(listBody.passkeys).toHaveLength(1);
      expect(listBody.passkeys[0].label).toBe("MacBook Touch ID");
      expect(listBody.passkeys[0].public_key).toBeUndefined();

      const deleteLastRes = await adminFetch(
        `${TAILNET_URL}/api/manage/passkeys/cred-primary-1`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
        },
      );
      expect(deleteLastRes.status).toBe(409);

      // Adding a second passkey allows deleting the first
      await env.DB.prepare(
        `INSERT INTO passkeys (id, public_key, counter, device_type, backed_up, transports, label)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind("cred-backup-2", "BQYHCA", 0, "singleDevice", 0, '["usb"]', "YubiKey 5")
        .run();

      const deleteOkRes = await adminFetch(
        `${TAILNET_URL}/api/manage/passkeys/cred-primary-1`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
        },
      );
      expect(deleteOkRes.status).toBe(200);
    });
  });
});
