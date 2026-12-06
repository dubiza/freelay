import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { generateReverseAliasToken } from "../src/services/crypto";

const BASE_URL = "https://freelay.example.com";

async function loginAndGetCookie(ip = "203.0.113.10"): Promise<string> {
  const res = await exports.default.fetch(`${BASE_URL}/login`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": ip,
    },
    body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
  });
  expect(res.status).toBe(200);
  const setCookie = res.headers.get("Set-Cookie") ?? "";
  expect(setCookie).toContain("__Host-freelay_session=");
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("Secure");
  expect(setCookie).toContain("SameSite=Strict");
  expect(setCookie).toContain("Path=/");
  const cookiePair = setCookie.split(";")[0];
  expect(cookiePair.startsWith("__Host-freelay_session=")).toBe(true);
  return cookiePair;
}

describe("Management API, sessions, CSRF, CSP/XSS & Web UI", () => {
  it("issues __Host-freelay_session cookies over HTTPS login (JSON & form), serves CSP-nonced HTML, and supports logout", async () => {
    // Unauthenticated GET / shows login gate with strict CSP & security headers
    const unauthRes = await exports.default.fetch(`${BASE_URL}/`);
    expect(unauthRes.status).toBe(200);
    const csp1 = unauthRes.headers.get("Content-Security-Policy") ?? "";
    expect(csp1).toContain("default-src 'none'");
    expect(csp1).toContain("script-src 'nonce-");
    expect(csp1).toContain("frame-ancestors 'none'");
    expect(unauthRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(unauthRes.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(unauthRes.headers.get("Cache-Control")).toBe("no-store");
    const loginHtml = await unauthRes.text();
    expect(loginHtml).toContain("Admin Sign In");
    expect(loginHtml).not.toContain("Quick Create Alias");

    // Form login returns 303 redirect with __Host-freelay_session
    const formLogin = await exports.default.fetch(`${BASE_URL}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "CF-Connecting-IP": "203.0.113.11",
      },
      body: new URLSearchParams({ api_key: env.ADMIN_API_KEY }).toString(),
    });
    expect(formLogin.status).toBe(303);
    expect(formLogin.headers.get("Location")).toBe("/");
    const formCookie = (formLogin.headers.get("Set-Cookie") ?? "").split(";")[0];
    expect(formCookie.startsWith("__Host-freelay_session=")).toBe(true);

    // Authenticated GET / renders dashboard with unique per-request nonce
    const dashRes = await exports.default.fetch(`${BASE_URL}/`, {
      headers: { Cookie: formCookie },
    });
    expect(dashRes.status).toBe(200);
    const csp2 = dashRes.headers.get("Content-Security-Policy") ?? "";
    expect(csp2).not.toBe(csp1);
    const nonceMatch = /script-src 'nonce-([^']+)'/.exec(csp2);
    expect(nonceMatch).not.toBeNull();

    const dashHtml = await dashRes.text();
    expect(dashHtml).toContain("Quick Create Alias");
    expect(dashHtml).toContain(`nonce="${nonceMatch![1]}"`);
    expect(dashHtml).not.toMatch(/\sonclick=|\sonsubmit=/i);
    expect(dashHtml).not.toContain(".innerHTML");

    // Logout clears session cookie
    const logoutRes = await exports.default.fetch(`${BASE_URL}/logout`, {
      method: "POST",
      headers: {
        Cookie: formCookie,
        Origin: BASE_URL,
      },
    });
    expect(logoutRes.status).toBe(200);
    const cleared = logoutRes.headers.get("Set-Cookie") ?? "";
    expect(cleared).toContain("__Host-freelay_session=;");
    expect(cleared).toContain("Max-Age=0");
  });

  it("enforces CSRF Origin checks on cookie-authenticated POST, PUT, PATCH, and DELETE requests", async () => {
    const cookie = await loginAndGetCookie("203.0.113.12");

    // Create a seed alias via valid Origin
    const seedRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: BASE_URL,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "csrfcheck" }),
    });
    expect(seedRes.status).toBe(201);
    const { alias } = (await seedRes.json()) as { alias: { id: string } };

    // Cross-origin POST, PUT, PATCH, DELETE must all fail with 403
    const evilOrigin = "https://attacker.example";
    const postBlocked = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: evilOrigin,
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.13",
      },
      body: JSON.stringify({ local_part: "shouldfail" }),
    });
    expect(postBlocked.status).toBe(403);

    const putBlocked = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
      method: "PUT",
      headers: {
        Cookie: cookie,
        Origin: evilOrigin,
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.14",
      },
      body: JSON.stringify({ mode: "all" }),
    });
    expect(putBlocked.status).toBe(403);

    const patchBlocked = await exports.default.fetch(
      `${BASE_URL}/api/manage/aliases/${alias.id}`,
      {
        method: "PATCH",
        headers: {
          Cookie: cookie,
          Origin: evilOrigin,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.15",
        },
        body: JSON.stringify({ enabled: false }),
      },
    );
    expect(patchBlocked.status).toBe(403);

    const deleteBlocked = await exports.default.fetch(
      `${BASE_URL}/api/manage/aliases/${alias.id}`,
      {
        method: "DELETE",
        headers: {
          Cookie: cookie,
          Origin: evilOrigin,
          "CF-Connecting-IP": "203.0.113.16",
        },
      },
    );
    expect(deleteBlocked.status).toBe(403);

    // Same-origin via Sec-Fetch-Site: same-origin succeeds when Origin is absent
    const secFetchPatch = await exports.default.fetch(
      `${BASE_URL}/api/manage/aliases/${alias.id}`,
      {
        method: "PATCH",
        headers: {
          Cookie: cookie,
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ note: "Updated via same-origin" }),
      },
    );
    expect(secFetchPatch.status).toBe(200);
  });

  it("handles XSS payloads safely in note and recipient_name without HTML injection", async () => {
    const cookie = await loginAndGetCookie("203.0.113.17");
    const xssName = '<script>alert(1)</script><img src=x onerror="alert(2)">';
    const xssNote = '<img src=x onerror=alert("xss")>';

    const createRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: BASE_URL,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "xsstest", note: xssNote }),
    });
    expect(createRes.status).toBe(201);
    const { alias } = (await createRes.json()) as { alias: { id: string } };

    // Insert reverse_alias with XSS recipient_name directly in D1
    await env.DB.prepare(
      "INSERT INTO reverse_aliases (id, token, alias_id, recipient_email, recipient_name) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(
        crypto.randomUUID(),
        generateReverseAliasToken(),
        alias.id,
        "xss@vendor.example",
        xssName,
      )
      .run();

    // Dashboard HTML uses strict CSP + DOM textContent rendering and never embeds unescaped DB strings
    const pageRes = await exports.default.fetch(`${BASE_URL}/`, {
      headers: { Cookie: cookie },
    });
    expect(pageRes.status).toBe(200);
    const html = await pageRes.text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain('onerror="alert(2)"');
    expect(html).toContain(".textContent =");

    // Management JSON endpoints serve application/json cleanly for textContent consumption
    const raListRes = await exports.default.fetch(
      `${BASE_URL}/api/manage/aliases/${alias.id}/reverse-aliases`,
      { headers: { Cookie: cookie } },
    );
    expect(raListRes.status).toBe(200);
    expect(raListRes.headers.get("Content-Type")).toContain("application/json");
    const raJson = (await raListRes.json()) as {
      reverse_aliases: Array<{ recipient_name: string }>;
    };
    expect(raJson.reverse_aliases[0].recipient_name).toBe(xssName);
  });

  it("blocks ra_* creation at both API and SQLite CHECK levels, while allowing ra.* and custom/random CRUD", async () => {
    // 1. API rejects ra_* and reserved local-parts
    for (const badLocal of ["ra_forged", "RA_UPPER", "postmaster", "bounce-alert", "a..b"]) {
      const res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ local_part: badLocal }),
      });
      expect(res.status).toBe(422);
    }

    // 2. SQLite CHECK constraint independently blocks direct ra_* insert
    await expect(
      env.DB.prepare(
        "INSERT INTO aliases (id, local_part, domain, email) VALUES (?, ?, ?, ?)",
      )
        .bind(crypto.randomUUID(), "ra_sqlbypass", "mail.example.com", "ra_sqlbypass@mail.example.com")
        .run(),
    ).rejects.toThrow();

    // 3. "ra.allowed" is valid (starts with "ra.", not "ra_")
    const raDotRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "ra.allowed", note: "100% legit" }),
    });
    expect(raDotRes.status).toBe(201);

    // 4. Random alias creation when local_part omitted, and LIKE wildcard escaping on search
    const randomRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ note: "Dentist 50_percent" }),
    });
    expect(randomRes.status).toBe(201);
    const { alias: randAlias } = (await randomRes.json()) as {
      alias: { id: string; email: string; local_part: string };
    };
    expect(randAlias.local_part).toMatch(/^[a-z0-9]{8}$/);

    // Search for "100%" only matches "100% legit", not "Dentist 50_percent"
    const searchRes = await exports.default.fetch(
      `${BASE_URL}/api/manage/aliases?search=${encodeURIComponent("100%")}`,
      { headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` } },
    );
    expect(searchRes.status).toBe(200);
    const searchJson = (await searchRes.json()) as {
      aliases: Array<{ email: string }>;
      total: number;
    };
    expect(searchJson.total).toBe(1);
    expect(searchJson.aliases[0].email).toBe("ra.allowed@mail.example.com");
  });

  it("supports live catch-all mode switching, wildcard rule CRUD, tombstoning, unblock, and tombstone auto-clear on re-create", async () => {
    // Mode switching
    const initialCatchAll = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(initialCatchAll.status).toBe(200);
    expect(((await initialCatchAll.json()) as { mode: string }).mode).toBe("disabled");

    for (const mode of ["rules", "all", "disabled"] as const) {
      const putRes = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ mode }),
      });
      expect(putRes.status).toBe(200);
      expect(((await putRes.json()) as { mode: string }).mode).toBe(mode);
    }

    // Wildcard rule CRUD + ra_ rule block
    const badRule = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all/rules`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pattern: "ra_*" }),
    });
    expect(badRule.status).toBe(422);

    const createRule = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all/rules`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pattern: "shop.*", note: "Retail stores" }),
    });
    expect(createRule.status).toBe(201);
    const { rule } = (await createRule.json()) as {
      rule: { id: string; pattern: string; enabled: boolean; note: string };
    };
    expect(rule.pattern).toBe("shop.*");
    expect(rule.enabled).toBe(true);

    const dupRule = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all/rules`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pattern: "shop.*" }),
    });
    expect(dupRule.status).toBe(409);

    const patchRule = await exports.default.fetch(
      `${BASE_URL}/api/manage/catch-all/rules/${rule.id}`,
      {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ enabled: false, note: "Paused" }),
      },
    );
    expect(patchRule.status).toBe(200);
    const patched = (await patchRule.json()) as { rule: { enabled: boolean; note: string } };
    expect(patched.rule.enabled).toBe(false);
    expect(patched.rule.note).toBe("Paused");

    const delRule = await exports.default.fetch(
      `${BASE_URL}/api/manage/catch-all/rules/${rule.id}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      },
    );
    expect(delRule.status).toBe(200);

    // Deleted-alias tombstoning, explicit unblock, and re-create clearing tombstone
    const alias1Res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-a" }),
    });
    const { alias: alias1 } = (await alias1Res.json()) as { alias: { id: string } };

    const delAlias1 = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${alias1.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(delAlias1.status).toBe(200);

    const catchAllAfterDelete = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(
      ((await catchAllAfterDelete.json()) as { blocked_local_parts: string[] }).blocked_local_parts,
    ).toContain("tombstone-a");

    // Unblock explicitly
    const unblockRes = await exports.default.fetch(
      `${BASE_URL}/api/manage/catch-all/blocked/tombstone-a`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      },
    );
    expect(unblockRes.status).toBe(200);

    // Delete again and re-create via POST /api/manage/aliases -> tombstone cleared automatically
    const alias2Res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-b" }),
    });
    const { alias: alias2 } = (await alias2Res.json()) as { alias: { id: string } };
    await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${alias2.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });

    const recreateRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-b", note: "Restored" }),
    });
    expect(recreateRes.status).toBe(201);

    const catchAllAfterRecreate = await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(
      ((await catchAllAfterRecreate.json()) as { blocked_local_parts: string[] })
        .blocked_local_parts,
    ).not.toContain("tombstone-b");
  });

  it("generates cold-compose reverse-alias mailto_url and blocks internal recipients", async () => {
    const createRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "vendor" }),
    });
    const { alias } = (await createRes.json()) as { alias: { id: string; email: string } };

    const composeRes = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        alias_id: alias.id,
        recipient_email: "support@vendor.com",
        subject: "Order Help",
      }),
    });
    expect(composeRes.status).toBe(200);
    const body = (await composeRes.json()) as {
      reverse_alias: string;
      alias_email: string;
      recipient_email: string;
      mailto_url: string;
    };
    expect(body.reverse_alias).toMatch(/^ra_[a-f0-9]{32}@mail\.example\.com$/);
    expect(body.alias_email).toBe("vendor@mail.example.com");
    expect(body.recipient_email).toBe("support@vendor.com");
    expect(body.mailto_url).toBe(`mailto:${body.reverse_alias}?subject=Order%20Help`);

    // Rejects OWNER_EMAIL and @ALIAS_DOMAIN targets with 422
    for (const internalTarget of ["o.w.n.e.r+tag@googlemail.com", "self@mail.example.com"]) {
      const badCompose = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          alias_id: alias.id,
          recipient_email: internalTarget,
        }),
      });
      expect(badCompose.status).toBe(422);
    }
  });

  it("enforces AUTH_LIMITER 429 rate limiting on an isolated CF-Connecting-IP", async () => {
    const isolatedIp = "203.0.113.99";

    for (let attempt = 0; attempt < 10; attempt += 1) {
      const res = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": isolatedIp,
        },
        body: JSON.stringify({ api_key: "wrong-key" }),
      });
      expect(res.status).toBe(401);
    }

    const rateLimitedRes = await exports.default.fetch(`${BASE_URL}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": isolatedIp,
      },
      body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
    });
    expect(rateLimitedRes.status).toBe(429);
  });
});
