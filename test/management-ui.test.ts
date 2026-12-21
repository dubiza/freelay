import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { generateReverseAliasToken } from "../src/services/crypto";
import { adminFetch } from "./admin-helper";

const BASE_URL = "https://freelay.example.com";

async function loginAndGetCookie(ip = "203.0.113.10"): Promise<string> {
  const res = await adminFetch(`${BASE_URL}/login`, {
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
    const unauthRes = await adminFetch(`${BASE_URL}/`);
    expect(unauthRes.status).toBe(200);
    const csp1 = unauthRes.headers.get("Content-Security-Policy") ?? "";
    expect(csp1).toContain("default-src 'none'");
    expect(csp1).toContain("script-src 'nonce-");
    expect(csp1).toContain("frame-ancestors 'none'");
    expect(unauthRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(unauthRes.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(unauthRes.headers.get("Cache-Control")).toBe("no-store");
    const loginHtml = await unauthRes.text();
    expect(loginHtml).toContain("First-Time Passkey Setup");
    expect(loginHtml).not.toContain("ADMIN_API_KEY");
    expect(loginHtml).not.toContain("Quick Create Alias");

    // Form login returns 303 redirect with __Host-freelay_session
    const formLogin = await adminFetch(`${BASE_URL}/login`, {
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
    const dashRes = await adminFetch(`${BASE_URL}/`, {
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
    const logoutRes = await adminFetch(`${BASE_URL}/logout`, {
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
    const seedRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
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
    const postBlocked = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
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

    const putBlocked = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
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

    const patchBlocked = await adminFetch(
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

    const deleteBlocked = await adminFetch(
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
    const secFetchPatch = await adminFetch(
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

  it("handles Origin: null with Referrer-Policy: no-referrer via Sec-Fetch-Site: same-origin", async () => {
    // 1. Form POST /login with Origin: null + Sec-Fetch-Site: same-origin succeeds
    const loginRes = await adminFetch(`${BASE_URL}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        Origin: "null",
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/x-www-form-urlencoded",
        "CF-Connecting-IP": "203.0.113.80",
      },
      body: new URLSearchParams({ api_key: env.ADMIN_API_KEY }).toString(),
    });
    expect(loginRes.status).toBe(303);
    const cookie = (loginRes.headers.get("Set-Cookie") ?? "").split(";")[0];
    expect(cookie.startsWith("__Host-freelay_session=")).toBe(true);

    // 2. Cookie-authenticated POST /api/manage/aliases with Origin: null + Sec-Fetch-Site: same-origin succeeds
    const createRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: "null",
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.81",
      },
      body: JSON.stringify({ local_part: "nulloriginok" }),
    });
    expect(createRes.status).toBe(201);

    // 3. Reject Origin: null on cookie-authenticated mutations when Sec-Fetch-Site is cross-site, same-site, or missing
    for (const [idx, secFetchSite] of (
      ["cross-site", "same-site", null] as const
    ).entries()) {
      const headers: Record<string, string> = {
        Cookie: cookie,
        Origin: "null",
        "Content-Type": "application/json",
        "CF-Connecting-IP": `203.0.113.${82 + idx}`,
      };
      if (secFetchSite !== null) {
        headers["Sec-Fetch-Site"] = secFetchSite;
      }
      const blockedRes = await adminFetch(
        `${BASE_URL}/api/manage/aliases`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({ local_part: `nulloriginbad${idx}` }),
        },
      );
      expect(blockedRes.status).toBe(403);
      expect(await blockedRes.json()).toEqual({ error: "CSRF validation failed" });
    }

    // 4. Reject Origin: null on POST /login when Sec-Fetch-Site is cross-site, same-site, none, or missing
    for (const [idx, secFetchSite] of (
      ["cross-site", "same-site", "none", null] as const
    ).entries()) {
      const headers: Record<string, string> = {
        Origin: "null",
        "Content-Type": "application/x-www-form-urlencoded",
        "CF-Connecting-IP": `203.0.113.${85 + idx}`,
      };
      if (secFetchSite !== null) {
        headers["Sec-Fetch-Site"] = secFetchSite;
      }
      const blockedLogin = await adminFetch(`${BASE_URL}/login`, {
        method: "POST",
        headers,
        body: new URLSearchParams({ api_key: env.ADMIN_API_KEY }).toString(),
      });
      expect(blockedLogin.status).toBe(403);
      expect(await blockedLogin.json()).toEqual({ error: "CSRF validation failed" });
    }

    // 5. Form POST /logout with Origin: null + Sec-Fetch-Site: same-origin succeeds and clears cookie
    const logoutRes = await adminFetch(`${BASE_URL}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: {
        Cookie: cookie,
        Origin: "null",
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/x-www-form-urlencoded",
        "CF-Connecting-IP": "203.0.113.89",
      },
    });
    expect(logoutRes.status).toBe(303);
    const cleared = logoutRes.headers.get("Set-Cookie") ?? "";
    expect(cleared).toContain("__Host-freelay_session=;");
    expect(cleared).toContain("Max-Age=0");
  });

  it("handles XSS payloads safely in note and recipient_name without HTML injection", async () => {
    const cookie = await loginAndGetCookie("203.0.113.17");
    const xssName = '<script>alert(1)</script><img src=x onerror="alert(2)">';
    const xssNote = '<img src=x onerror=alert("xss")>';

    const createRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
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
    const pageRes = await adminFetch(`${BASE_URL}/`, {
      headers: { Cookie: cookie },
    });
    expect(pageRes.status).toBe(200);
    const html = await pageRes.text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain('onerror="alert(2)"');
    expect(html).toContain(".textContent =");

    // Management JSON endpoints serve application/json cleanly for textContent consumption
    const raListRes = await adminFetch(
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
      const res = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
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
    const raDotRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "ra.allowed", note: "100% legit" }),
    });
    expect(raDotRes.status).toBe(201);

    // 4. Random alias creation when local_part omitted, and LIKE wildcard escaping on search
    const randomRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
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
    const searchRes = await adminFetch(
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
    const initialCatchAll = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(initialCatchAll.status).toBe(200);
    expect(((await initialCatchAll.json()) as { mode: string }).mode).toBe("disabled");

    for (const mode of ["rules", "all", "disabled"] as const) {
      const putRes = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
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
    const badRule = await adminFetch(`${BASE_URL}/api/manage/catch-all/rules`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pattern: "ra_*" }),
    });
    expect(badRule.status).toBe(422);

    const createRule = await adminFetch(`${BASE_URL}/api/manage/catch-all/rules`, {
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

    const dupRule = await adminFetch(`${BASE_URL}/api/manage/catch-all/rules`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pattern: "shop.*" }),
    });
    expect(dupRule.status).toBe(409);

    const patchRule = await adminFetch(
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

    const delRule = await adminFetch(
      `${BASE_URL}/api/manage/catch-all/rules/${rule.id}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      },
    );
    expect(delRule.status).toBe(200);

    // Deleted-alias tombstoning, explicit unblock, and re-create clearing tombstone
    const alias1Res = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-a" }),
    });
    const { alias: alias1 } = (await alias1Res.json()) as { alias: { id: string } };

    const delAlias1 = await adminFetch(`${BASE_URL}/api/manage/aliases/${alias1.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(delAlias1.status).toBe(200);

    const catchAllAfterDelete = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(
      ((await catchAllAfterDelete.json()) as { blocked_local_parts: string[] }).blocked_local_parts,
    ).toContain("tombstone-a");

    // Unblock explicitly
    const unblockRes = await adminFetch(
      `${BASE_URL}/api/manage/catch-all/blocked/tombstone-a`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      },
    );
    expect(unblockRes.status).toBe(200);

    // Delete again and re-create via POST /api/manage/aliases -> tombstone cleared automatically
    const alias2Res = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-b" }),
    });
    const { alias: alias2 } = (await alias2Res.json()) as { alias: { id: string } };
    await adminFetch(`${BASE_URL}/api/manage/aliases/${alias2.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });

    const recreateRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "tombstone-b", note: "Restored" }),
    });
    expect(recreateRes.status).toBe(201);

    const catchAllAfterRecreate = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(
      ((await catchAllAfterRecreate.json()) as { blocked_local_parts: string[] })
        .blocked_local_parts,
    ).not.toContain("tombstone-b");
  });

  it("generates cold-compose reverse-alias mailto_url and blocks internal recipients", async () => {
    const createRes = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "vendor" }),
    });
    const { alias } = (await createRes.json()) as { alias: { id: string; email: string } };

    const composeRes = await adminFetch(`${BASE_URL}/api/manage/reverse-alias`, {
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
      const badCompose = await adminFetch(`${BASE_URL}/api/manage/reverse-alias`, {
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
      const res = await adminFetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": isolatedIp,
        },
        body: JSON.stringify({ api_key: "wrong-key" }),
      });
      expect(res.status).toBe(401);
    }

    const rateLimitedRes = await adminFetch(`${BASE_URL}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": isolatedIp,
      },
      body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
    });
    expect(rateLimitedRes.status).toBe(429);
  });

  it("redirects non-loopback HTTP GET/HEAD with 308, blocks non-loopback HTTP mutations with 403, and keeps loopback HTTP fallback", async () => {
    // Non-loopback HTTP GET -> 308 redirect to HTTPS
    const httpGet = await adminFetch("http://freelay.example.com/login?next=1", {
      method: "GET",
      redirect: "manual",
    });
    expect(httpGet.status).toBe(308);
    expect(httpGet.headers.get("Location")).toBe("https://freelay.example.com/login?next=1");
    expect(httpGet.headers.get("Cache-Control")).toBe("no-store");

    // Non-loopback HTTP POST -> 403 HTTPS is required
    const httpPost = await adminFetch("http://freelay.example.com/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
    });
    expect(httpPost.status).toBe(403);
    expect(httpPost.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(httpPost.headers.get("Cache-Control")).toBe("no-store");

    // Loopback http://localhost allows dev cookie fallback without Secure or HSTS
    const localhostLogin = await adminFetch("http://localhost:8787/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.20",
      },
      body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
    });
    expect(localhostLogin.status).toBe(200);
    const localCookie = localhostLogin.headers.get("Set-Cookie") ?? "";
    expect(localCookie).toContain("freelay_session=");
    expect(localCookie).not.toContain("__Host-freelay_session=");
    expect(localCookie).not.toContain("Secure");
    expect(localhostLogin.headers.get("Strict-Transport-Security")).toBeNull();
    expect(localhostLogin.headers.get("Cache-Control")).toBe("no-store");
    expect(localhostLogin.headers.get("X-Content-Type-Options")).toBe("nosniff");

    // HTTPS responses carry Strict-Transport-Security and anti-caching headers
    const httpsHome = await adminFetch(`${BASE_URL}/`);
    expect(httpsHome.status).toBe(200);
    expect(httpsHome.headers.get("Strict-Transport-Security")).toBe(
      "max-age=63072000; includeSubDomains",
    );
  });

  it("rejects >16 KB request bodies with 413 on /login and /api/manage/*", async () => {
    const oversizedJson = JSON.stringify({ api_key: "a".repeat(17_000) });
    const loginJson413 = await adminFetch(`${BASE_URL}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.21",
      },
      body: oversizedJson,
    });
    expect(loginJson413.status).toBe(413);

    // Chunked stream without Content-Length must still trip the 16 KB ceiling
    const chunkedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new TextEncoder().encode("x".repeat(6_000));
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      },
    });
    const loginStream413 = await adminFetch(`${BASE_URL}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "CF-Connecting-IP": "203.0.113.22",
      },
      body: chunkedStream,
    });
    expect(loginStream413.status).toBe(413);

    const manage413 = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ local_part: "ok", note: "b".repeat(17_000) }),
    });
    expect(manage413.status).toBe(413);
  });

  it("revokes prior session cookies server-side on POST /logout via session_epoch while allowing immediate re-login", async () => {
    const stolenCookie = await loginAndGetCookie("203.0.113.23");

    // Verify cookie works before logout
    const beforeLogout = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      headers: { Cookie: stolenCookie },
    });
    expect(beforeLogout.status).toBe(200);

    // Logout increments session_epoch
    const logoutRes = await adminFetch(`${BASE_URL}/logout`, {
      method: "POST",
      headers: {
        Cookie: stolenCookie,
        Origin: BASE_URL,
      },
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("Cache-Control")).toBe("no-store");
    expect(logoutRes.headers.get("X-Content-Type-Options")).toBe("nosniff");

    // Replaying the stolen cookie after logout is rejected on both API and UI
    const afterLogoutApi = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      headers: {
        Cookie: stolenCookie,
        "CF-Connecting-IP": "203.0.113.24",
      },
    });
    expect(afterLogoutApi.status).toBe(401);

    const afterLogoutUi = await adminFetch(`${BASE_URL}/`, {
      headers: { Cookie: stolenCookie },
    });
    expect(afterLogoutUi.status).toBe(200);
    expect(await afterLogoutUi.text()).toContain("First-Time Passkey Setup");

    // Immediate re-login succeeds with a fresh session cookie at the new epoch
    const freshCookie = await loginAndGetCookie("203.0.113.25");
    const freshApi = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
      headers: { Cookie: freshCookie },
    });
    expect(freshApi.status).toBe(200);
  });

  it("manages Tracker Protection modes with auth/CSRF enforcement and renders dashboard panel safely", async () => {
    // Unauthenticated GET rejected
    const unauth = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`);
    expect(unauth.status).toBe(401);

    // Bitwarden create-only key rejected with 403
    const bwForbidden = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      headers: { Authorization: `Bearer ${env.BITWARDEN_API_KEY}` },
    });
    expect(bwForbidden.status).toBe(403);

    const cookie = await loginAndGetCookie("203.0.113.26");

    // Default mode is "full" with zeroed lifetime metrics
    const initialRes = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      headers: { Cookie: cookie },
    });
    expect(initialRes.status).toBe(200);
    const initial = (await initialRes.json()) as {
      mode: string;
      stats: {
        emails_cleaned: number;
        pixels_stripped: number;
        params_stripped: number;
        redirects_unwrapped: number;
      };
    };
    expect(initial.mode).toBe("full");
    expect(initial.stats.emails_cleaned).toBe(0);
    expect(initial.stats.pixels_stripped).toBe(0);

    // Cross-origin cookie PUT blocked by CSRF guard
    const csrfBlocked = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      method: "PUT",
      headers: {
        Cookie: cookie,
        Origin: "https://attacker.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "disabled" }),
    });
    expect(csrfBlocked.status).toBe(403);

    // Invalid mode returns 422
    const invalidRes = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      method: "PUT",
      headers: {
        Cookie: cookie,
        Origin: BASE_URL,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "bogus" }),
    });
    expect(invalidRes.status).toBe(422);

    // Valid transitions persist
    for (const nextMode of ["pixels_only", "disabled", "full"] as const) {
      const putRes = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
        method: "PUT",
        headers: {
          Cookie: cookie,
          Origin: BASE_URL,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ mode: nextMode }),
      });
      expect(putRes.status).toBe(200);
      const updated = (await putRes.json()) as { mode: string };
      expect(updated.mode).toBe(nextMode);
    }

    // Authenticated dashboard renders Tracker Protection panel without inline handlers or innerHTML
    const dashRes = await adminFetch(`${BASE_URL}/`, {
      headers: { Cookie: cookie },
    });
    expect(dashRes.status).toBe(200);
    const dashHtml = await dashRes.text();
    expect(dashHtml).toContain("Tracker Protection");
    expect(dashHtml).toContain('data-tracker-mode="disabled"');
    expect(dashHtml).toContain('data-tracker-mode="pixels_only"');
    expect(dashHtml).toContain('data-tracker-mode="full"');
    expect(dashHtml).toContain("Spy Pixels Blocked");
    expect(dashHtml).not.toMatch(/\sonclick=|\sonsubmit=/i);
    expect(dashHtml).not.toContain(".innerHTML");
  });
});
