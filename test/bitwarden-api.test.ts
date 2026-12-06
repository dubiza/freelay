import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

const BASE_URL = "https://freelay.example.com";

function getBitwardenKey(): string {
  return env.BITWARDEN_API_KEY;
}

function getAdminKey(): string {
  return env.ADMIN_API_KEY;
}

describe("Bitwarden-compatible alias creation API", () => {
  describe("SimpleLogin (POST /api/alias/random/new)", () => {
    it("extracts brand from query ?hostname=https://auth.netflix.com/login and accepts Authentication: <email>:<key>", async () => {
      const res = await exports.default.fetch(
        `${BASE_URL}/api/alias/random/new?hostname=${encodeURIComponent("https://auth.netflix.com/login")}`,
        {
          method: "POST",
          headers: {
            Authentication: `bitwarden@example.org:${getBitwardenKey()}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ note: "Streaming login" }),
        },
      );

      expect(res.status).toBe(201);
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");

      const body = (await res.json()) as {
        alias: string;
        email: string;
        enabled: boolean;
        note: string;
      };
      expect(body.email).toMatch(/^netflix\.[a-z0-9]{6}@mail\.example\.com$/);
      expect(body.alias).toBe(body.email);
      expect(body.enabled).toBe(true);
      expect(body.note).toBe("Streaming login");

      const row = await env.DB.prepare("SELECT email, source_hostname, note, enabled FROM aliases WHERE email = ?")
        .bind(body.email)
        .first<{ email: string; source_hostname: string; note: string; enabled: number }>();
      expect(row).not.toBeNull();
      expect(row?.source_hostname).toBe("netflix");
      expect(row?.note).toBe("Streaming login");
      expect(row?.enabled).toBe(1);
    });

    it("strips multi-part public suffixes such as https://id.bbc.co.uk -> bbc.*", async () => {
      const res = await exports.default.fetch(
        `${BASE_URL}/api/alias/random/new?hostname=${encodeURIComponent("https://id.bbc.co.uk")}`,
        {
          method: "POST",
          headers: {
            Authentication: getBitwardenKey(),
          },
        },
      );

      expect(res.status).toBe(201);
      const body = (await res.json()) as { alias: string; email: string };
      expect(body.email).toMatch(/^bbc\.[a-z0-9]{6}@mail\.example\.com$/);
    });

    it("extracts brand from JSON body hostname and androidapp:// URIs", async () => {
      const webRes = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.20",
        },
        body: JSON.stringify({
          hostname: "https://login.github.com/session",
          note: "Dev account",
        }),
      });
      expect(webRes.status).toBe(201);
      const webJson = (await webRes.json()) as { email: string };
      expect(webJson.email).toMatch(/^github\.[a-z0-9]{6}@mail\.example\.com$/);

      const androidRes = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authentication: `user@example.org:${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.21",
        },
        body: JSON.stringify({
          hostname: "androidapp://com.chase.sig.android",
          note: "Mobile banking",
        }),
      });
      expect(androidRes.status).toBe(201);
      const androidJson = (await androidRes.json()) as { email: string };
      expect(androidJson.email).toMatch(/^chase\.[a-z0-9]{6}@mail\.example\.com$/);
    });

    it("falls back to note Website: extraction while ignoring localhost, IPs, and arbitrary prose", async () => {
      const websiteNoteRes = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authentication: getBitwardenKey(),
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.22",
        },
        body: JSON.stringify({
          note: "Website: https://portal.stripe.com/login\nBilling account",
        }),
      });
      expect(websiteNoteRes.status).toBe(201);
      const websiteJson = (await websiteNoteRes.json()) as { email: string };
      expect(websiteJson.email).toMatch(/^stripe\.[a-z0-9]{6}@mail\.example\.com$/);

      for (const nonBrandNote of [
        "Website: http://localhost:3000/login",
        "Website: http://192.168.1.50:8080",
        "Website: http://[::1]:8000",
        "Just some prose words without any website url",
      ]) {
        const res = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
          method: "POST",
          headers: {
            Authentication: getBitwardenKey(),
            "Content-Type": "application/json",
            "CF-Connecting-IP": "198.51.100.23",
          },
          body: JSON.stringify({ note: nonBrandNote }),
        });
        expect(res.status).toBe(201);
        const body = (await res.json()) as { email: string };
        expect(body.email).toMatch(/^[a-z0-9]{8}@mail\.example\.com$/);
      }
    });

    it("tolerates empty body and missing Content-Type", async () => {
      const res = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authentication: getBitwardenKey(),
          "CF-Connecting-IP": "198.51.100.24",
        },
      });
      expect(res.status).toBe(201);
      const body = (await res.json()) as { alias: string; email: string; enabled: boolean };
      expect(body.email).toMatch(/^[a-z0-9]{8}@mail\.example\.com$/);
      expect(body.alias).toBe(body.email);
      expect(body.enabled).toBe(true);
    });
  });

  describe("addy.io (POST /api/v1/aliases)", () => {
    it("creates random aliases with Authorization: Bearer and returns email, alias, and aliased_email", async () => {
      const res = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          domain: "mail.example.com",
          description: "Website: https://app.fastmail.com",
          format: "random_characters",
        }),
      });

      expect(res.status).toBe(201);
      const json = (await res.json()) as {
        data: {
          id: string;
          email: string;
          alias: string;
          aliased_email: string;
          local_part: string;
          domain: string;
          active: boolean;
          description: string;
        };
      };

      expect(json.data.id).toBeTruthy();
      expect(json.data.email).toMatch(/^fastmail\.[a-z0-9]{6}@mail\.example\.com$/);
      expect(json.data.alias).toBe(json.data.email);
      expect(json.data.aliased_email).toBe(json.data.email);
      expect(json.data.domain).toBe("mail.example.com");
      expect(json.data.active).toBe(true);
      expect(json.data.description).toBe("Website: https://app.fastmail.com");
    });

    it("supports custom format, enforces 409 on custom collision, and suffixes non-custom local_part collisions", async () => {
      const customRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          domain: "mail.example.com",
          format: "custom",
          local_part: "acme.shop",
          description: "Acme Store",
        }),
      });
      expect(customRes.status).toBe(201);
      const customJson = (await customRes.json()) as {
        data: { email: string; alias: string; aliased_email: string; local_part: string };
      };
      expect(customJson.data.email).toBe("acme.shop@mail.example.com");
      expect(customJson.data.alias).toBe("acme.shop@mail.example.com");
      expect(customJson.data.aliased_email).toBe("acme.shop@mail.example.com");
      expect(customJson.data.local_part).toBe("acme.shop");

      // Collision with format: "custom" returns 409
      const collisionRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          format: "custom",
          local_part: "acme.shop",
        }),
      });
      expect(collisionRes.status).toBe(409);

      // Collision with format !== "custom" appends a 6-char random suffix
      const suffixedRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          format: "random_words",
          local_part: "acme.shop",
          description: "Second Acme",
        }),
      });
      expect(suffixedRes.status).toBe(201);
      const suffixedJson = (await suffixedRes.json()) as {
        data: { email: string; local_part: string };
      };
      expect(suffixedJson.data.local_part).toMatch(/^acme\.shop\.[a-z0-9]{6}$/);
      expect(suffixedJson.data.email).toBe(`${suffixedJson.data.local_part}@mail.example.com`);
    });

    it("rejects mismatched domain and invalid or reserved local_part with 422", async () => {
      const wrongDomain = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          domain: "wrong.example.org",
          format: "custom",
          local_part: "validname",
        }),
      });
      expect(wrongDomain.status).toBe(422);

      for (const badLocalPart of ["ra_forged", "postmaster", ".leadingdot", "bad..dots", ""]) {
        const badRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${getBitwardenKey()}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            format: "custom",
            local_part: badLocalPart,
          }),
        });
        expect(badRes.status).toBe(422);
      }
    });

    it("also accepts ADMIN_API_KEY on Bitwarden endpoints", async () => {
      const res = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getAdminKey()}`,
          "CF-Connecting-IP": "198.51.100.25",
        },
      });
      expect(res.status).toBe(201);
    });

    it("blocks BITWARDEN_API_KEY from clearing deleted-alias tombstones while allowing ADMIN_API_KEY", async () => {
      // Seed and delete an alias to create a tombstone in blocked_local_parts
      const seedRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getAdminKey()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ local_part: "tombstone.bw" }),
      });
      expect(seedRes.status).toBe(201);
      const { alias } = (await seedRes.json()) as { alias: { id: string } };

      const delRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${alias.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${getAdminKey()}` },
      });
      expect(delRes.status).toBe(200);

      // 1. BITWARDEN_API_KEY with format: "custom" returns 409 and preserves tombstone
      const customBlocked = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.26",
        },
        body: JSON.stringify({
          format: "custom",
          local_part: "tombstone.bw",
        }),
      });
      expect(customBlocked.status).toBe(409);

      const tombstoneStillPresent = await env.DB.prepare(
        "SELECT local_part FROM blocked_local_parts WHERE local_part = ?",
      )
        .bind("tombstone.bw")
        .first<{ local_part: string }>();
      expect(tombstoneStillPresent?.local_part).toBe("tombstone.bw");

      // 2. BITWARDEN_API_KEY with non-custom format + local_part suffixes instead of clearing tombstone
      const nonCustomBlocked = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.27",
        },
        body: JSON.stringify({
          format: "random_words",
          local_part: "tombstone.bw",
        }),
      });
      expect(nonCustomBlocked.status).toBe(201);
      const nonCustomJson = (await nonCustomBlocked.json()) as {
        data: { local_part: string };
      };
      expect(nonCustomJson.data.local_part).toMatch(/^tombstone\.bw\.[a-z0-9]{6}$/);

      const tombstoneAfterNonCustom = await env.DB.prepare(
        "SELECT local_part FROM blocked_local_parts WHERE local_part = ?",
      )
        .bind("tombstone.bw")
        .first<{ local_part: string }>();
      expect(tombstoneAfterNonCustom?.local_part).toBe("tombstone.bw");

      // 3. ADMIN_API_KEY on /api/v1/aliases clears the tombstone and restores the alias
      const adminRestore = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getAdminKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.28",
        },
        body: JSON.stringify({
          format: "custom",
          local_part: "tombstone.bw",
        }),
      });
      expect(adminRestore.status).toBe(201);

      const tombstoneAfterAdmin = await env.DB.prepare(
        "SELECT local_part FROM blocked_local_parts WHERE local_part = ?",
      )
        .bind("tombstone.bw")
        .first<{ local_part: string }>();
      expect(tombstoneAfterAdmin).toBeNull();
    });
  });

  describe("CORS, authentication failures & least-privilege key scoping", () => {
    it("serves CORS preflight OPTIONS on Bitwarden endpoints and omits wildcard CORS on /api/manage/*", async () => {
      for (const path of ["/api/alias/random/new", "/api/v1/aliases"]) {
        const optRes = await exports.default.fetch(`${BASE_URL}${path}`, {
          method: "OPTIONS",
          headers: {
            Origin: "moz-extension://12345678-1234-1234-1234-1234567890ab",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authentication, Authorization, Content-Type",
          },
        });
        expect(optRes.status).toBe(204);
        expect(optRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
        expect(optRes.headers.get("Access-Control-Allow-Methods")).toContain("POST");
        expect(optRes.headers.get("Access-Control-Allow-Headers")).toContain("Authorization");
        expect(optRes.headers.get("Access-Control-Allow-Headers")).toContain("Authentication");
        expect(optRes.headers.get("Access-Control-Allow-Credentials")).toBeNull();
      }

      const manageOptions = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "OPTIONS",
        headers: { Origin: "https://evil.example.org" },
      });
      expect(manageOptions.headers.get("Access-Control-Allow-Origin")).toBeNull();

      const manageGet = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${getAdminKey()}`,
          Origin: "https://evil.example.org",
        },
      });
      expect(manageGet.status).toBe(200);
      expect(manageGet.headers.get("Access-Control-Allow-Origin")).toBeNull();
    });

    it("returns 401 on missing or invalid API keys", async () => {
      const missingRes = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          "CF-Connecting-IP": "198.51.100.11",
        },
      });
      expect(missingRes.status).toBe(401);

      const badRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: "Bearer totally-wrong-key",
          "CF-Connecting-IP": "198.51.100.12",
        },
      });
      expect(badRes.status).toBe(401);
    });

    it("rejects BITWARDEN_API_KEY with 403 Forbidden on /api/manage/* and /login", async () => {
      const manageGet = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "CF-Connecting-IP": "198.51.100.13",
        },
      });
      expect(manageGet.status).toBe(403);

      const managePost = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.14",
        },
        body: JSON.stringify({ local_part: "forbidden" }),
      });
      expect(managePost.status).toBe(403);

      const loginRes = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.15",
        },
        body: JSON.stringify({ api_key: getBitwardenKey() }),
      });
      expect(loginRes.status).toBe(403);
    });

    it("enforces ALIAS_LIMITER 429 rate limiting and aggregates IPv6 /64 prefixes", async () => {
      const ipv6A = "2001:db8:abcd:0001::1";
      const ipv6B = "2001:0db8:abcd:0001:dead:beef::99";

      // 30 requests across different IIDs in the same /64 exhaust ALIAS_LIMITER quota
      for (let i = 0; i < 30; i += 1) {
        const res = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
          method: "POST",
          headers: {
            Authentication: getBitwardenKey(),
            "CF-Connecting-IP": i % 2 === 0 ? ipv6A : ipv6B,
          },
        });
        expect(res.status).toBe(201);
      }

      const limitedRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "CF-Connecting-IP": ipv6B,
        },
      });
      expect(limitedRes.status).toBe(429);
      expect(limitedRes.headers.get("Cache-Control")).toBe("no-store");
      expect(limitedRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    });

    it("rejects >16 KB request bodies with 413 on Bitwarden endpoints", async () => {
      const oversizedPayload = JSON.stringify({
        note: "a".repeat(16_500),
      });

      const resSimpleLogin = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authentication: getBitwardenKey(),
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.29",
        },
        body: oversizedPayload,
      });
      expect(resSimpleLogin.status).toBe(413);

      const resAddy = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${getBitwardenKey()}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.30",
        },
        body: oversizedPayload,
      });
      expect(resAddy.status).toBe(413);
    });
  });
});
