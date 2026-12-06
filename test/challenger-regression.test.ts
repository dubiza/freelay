import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { matchesCatchAllPattern, validateCatchAllPattern, validateLocalPart } from "../src/services/alias-generator";
import { isDomainAligned, parseTopAuthenticationResults, stripRfc5322Comments } from "../src/services/auth-headers";
import { enforceHeaderBudget, handleEmail } from "../src/services/email-router";
import {
  buildRawMimeMessage,
  createForwardableEmailMessage,
  createMockEmailSender,
} from "./fixtures/mime-messages";

const BASE_URL = "https://freelay.example.com";

async function createAlias(localPart: string, note = ""): Promise<{ id: string; email: string }> {
  const res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ local_part: localPart, note }),
  });
  expect(res.status).toBe(201);
  const json = (await res.json()) as { alias: { id: string; email: string } };
  return json.alias;
}

async function createReverseAlias(aliasId: string, recipientEmail: string): Promise<string> {
  const res = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ alias_id: aliasId, recipient_email: recipientEmail }),
  });
  expect(res.status).toBe(200);
  const json = (await res.json()) as { reverse_alias: string };
  return json.reverse_alias;
}

describe("Gate 2 Challenge: Empirical Security & Boundary Probes", () => {
  describe("1. Authentication-Results & Header Spoofing Probes", () => {
    it("strips deeply nested and backslash-escaped RFC 5322 comments without leaking inner tokens", () => {
      const stripped = stripRfc5322Comments(
        'mx.cloudflare.net; dkim=fail (dkim=pass \\(escaped\\) (nested dkim=pass header.d=gmail.com) header.d=gmail.com); dmarc=pass',
      );
      expect(stripped).toBe("mx.cloudflare.net; dkim=fail ; dmarc=pass");

      const parsed = parseTopAuthenticationResults([
        {
          key: "Authentication-Results",
          value:
            "mx.cloudflare.net; dkim=fail (dkim=pass \\(escaped\\) header.d=gmail.com); dmarc=pass",
        },
      ]);
      expect(parsed.trusted).toBe(true);
      expect(parsed.dkim).toEqual([{ result: "fail", domain: null, identity: null }]);
    });

    it("handles multi-header injection, evilgmail.com alignment, and versioned authserv-id", () => {
      // Multi-header injection: topmost non-cloudflare header must shadow any lower mx.cloudflare.net header
      const multiHeader = parseTopAuthenticationResults([
        {
          key: "Authentication-Results",
          value: "evil.mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        },
        {
          key: "Authentication-Results",
          value: "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        },
      ]);
      expect(multiHeader.trusted).toBe(false);

      // Evil suffix domain alignment
      expect(isDomainAligned("evilgmail.com", "gmail.com")).toBe(false);
      expect(isDomainAligned("gmail.com.evil.org", "gmail.com")).toBe(false);
      expect(isDomainAligned("mail.googlemail.com", "gmail.com")).toBe(true);

      // RFC 8601 space-separated authres-version (`mx.cloudflare.net 1`)
      const spaceVersioned = parseTopAuthenticationResults([
        {
          key: "Authentication-Results",
          value: "mx.cloudflare.net 1; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        },
      ]);
      expect(spaceVersioned.trusted).toBe(true);
      expect(spaceVersioned.dmarc).toBe("pass");

      // Slash-versioned `mx.cloudflare.net/1` (SPEC 7.1 requires stripping optional authserv-id version token)
      const slashVersioned = parseTopAuthenticationResults([
        {
          key: "Authentication-Results",
          value: "mx.cloudflare.net/1; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        },
      ]);
      expect(slashVersioned.trusted).toBe(false);
    });

    it("enforces <= 16 KB header budget and <= 25 References while never dropping protected headers", () => {
      const hugeRefs = Array.from(
        { length: 30 },
        (_, i) => `<ref-${i}-${"x".repeat(700)}@thread.example.org>`,
      ).join(" ");

      const headers = enforceHeaderBudget(
        {
          "X-Relay-Processed": "inbound",
          "List-Unsubscribe": "<https://freelay.example.com/api/unsubscribe/token-123>",
          "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          "In-Reply-To": "<root@thread.example.org>",
          References: hugeRefs,
          "X-Original-Cc": Array.from({ length: 40 }, (_, i) => `user${i}@example.org`).join(", "),
        },
        16_384,
      );

      let totalBytes = 0;
      for (const [k, v] of Object.entries(headers)) {
        totalBytes += new TextEncoder().encode(`${k}: ${v}\r\n`).byteLength;
      }
      expect(totalBytes).toBeLessThanOrEqual(16_384);
      expect(headers["X-Relay-Processed"]).toBe("inbound");
      expect(headers["List-Unsubscribe"]).toBeDefined();
      expect(headers["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");
      expect(headers["In-Reply-To"]).toBe("<root@thread.example.org>");
      expect(headers["References"]).toContain("<ref-0-");
      expect(headers["References"]).toContain("<ref-29-");
    });
  });

  describe("2. PII Scrubbing & Banner Stripping Probes", () => {
    it("scrubs OWNER_EMAIL variants inside mailto:, HTML &lt;...&gt; quotes, and adjacent to punctuation", async () => {
      const alias = await createAlias("pii-probe");
      const raEmail = await createReverseAlias(alias.id, "vendor@partner.example");

      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=googlemail.com; dmarc=pass",
        ],
        from: "O.W.N.E.R+Tag@googlemail.com",
        to: raEmail,
        subject: "PII scrubbing probe",
        textBody: [
          "Ping me at OWNER+alerts@gmail.com! Or o.w.n.e.r@googlemail.com?, (o.w.n.e.r+1@gmail.com), or owner@gmail.com.",
          "On Sat, Dec 5, 2026 Alex Rivera <O.W.N.E.R+reply@googlemail.com> wrote:",
          "Regards, Alex Rivera and Alex",
        ].join("\n"),
        htmlBody: [
          '<p>Email <a href="mailto:O.W.N.E.R+shop@googlemail.com?subject=Hi">OWNER+shop@Gmail.com</a>!</p>',
          '<p>Or (o.w.n.e.r@gmail.com), owner+x@googlemail.com?</p>',
          '<div class="gmail_quote">On Sat, Dec 5, 2026 Alex Rivera &lt;o.w.n.e.r+q@googlemail.com&gt; wrote:</div>',
        ].join("\n"),
      });

      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "o.w.n.e.r+tag@googlemail.com",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];

      expect(sent.text).not.toMatch(/owner|o\.w\.n\.e\.r|googlemail/i);
      expect(sent.text).not.toMatch(/\bAlex\b|\bAlex Rivera\b/i);
      expect(sent.text).toContain(`${alias.email}!`);
      expect(sent.text).toContain(`${alias.email}?`);
      expect(sent.text).toContain(`(${alias.email}),`);
      expect(sent.text).toContain(`${alias.email}.`);

      expect(sent.html).not.toMatch(/owner|o\.w\.n\.e\.r|googlemail/i);
      expect(sent.html).not.toMatch(/\bAlex\b|\bAlex Rivera\b/i);
      expect(sent.html).toContain(`href="mailto:${alias.email}?subject=Hi"`);
      expect(sent.html).toContain(`&lt;${alias.email}&gt;`);
    });

    it("PROBE: OWNER_REDACT_NAMES must not corrupt alias.email or recipient_email when alias/domain contains redacted first name", async () => {
      // OWNER_REDACT_NAMES in vitest.config.ts is "Alex Rivera,Alex"
      const alias = await createAlias("alex.shop");
      const raEmail = await createReverseAlias(alias.id, "alex@vendor.example");

      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
        from: "owner@gmail.com",
        to: raEmail,
        subject: "Name collision probe",
        textBody: `Hi, reply from owner@gmail.com regarding ${raEmail}. Signed, Alex Rivera.`,
        htmlBody: `<p>Reply from <a href="mailto:owner@gmail.com">owner@gmail.com</a> to ${raEmail}. Alex Rivera</p>`,
      });

      const { message } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];
      // BUG CHECK: standalone OWNER_REDACT_NAMES regex strips "alex" out of "alex.shop@mail.example.com" and "alex@vendor.example"
      expect(sent.text).toContain("alex.shop@mail.example.com");
      expect(sent.text).toContain("alex@vendor.example");
      expect(sent.html).toContain("mailto:alex.shop@mail.example.com");
      expect(sent.html).toContain("alex@vendor.example");
    });

    it("PROBE: nested/quoted [freelay-notice] blocks strip completely without leaving stray closing tag", async () => {
      const alias = await createAlias("banner-text-probe");
      const raEmail = await createReverseAlias(alias.id, "vendor@partner.example");

      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
        from: "owner@gmail.com",
        to: raEmail,
        subject: "Nested text banner probe",
        textBody: [
          "My actual reply.",
          "> [freelay-notice]",
          "> Warning: Outer notice",
          "> > [freelay-notice]",
          "> > Warning: Inner notice",
          "> > [/freelay-notice]",
          "> [/freelay-notice]",
        ].join("\n"),
      });

      const { message } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];
      expect(sent.text).not.toContain("[freelay-notice]");
      expect(sent.text).not.toContain("[/freelay-notice]");
    });

    it("PROBE: data-freelay-banner with nested divs strips completely without leaking banner text", async () => {
      const alias = await createAlias("banner-html-probe");
      const raEmail = await createReverseAlias(alias.id, "vendor@partner.example");

      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
        from: "owner@gmail.com",
        to: raEmail,
        subject: "Nested HTML banner probe",
        textBody: "My actual reply.",
        htmlBody: [
          "<p>My actual reply.</p>",
          '<div data-freelay-banner="1"><div><strong>freelay notice:</strong></div><div>Warning: Nested div banner</div></div>',
        ].join("\n"),
      });

      const { message } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];
      expect(sent.html).not.toContain("data-freelay-banner");
      expect(sent.html).not.toContain("Warning: Nested div banner");
    });

    it("PROBE: unclosed data-freelay-banner does not truncate reply, and mixed-case MAILTO: preserves alias while scrubbing quote name", async () => {
      const alias = await createAlias("alex.case");
      const raEmail = await createReverseAlias(alias.id, "alex@partner.example");

      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
        from: "owner@gmail.com",
        to: raEmail,
        subject: "Unclosed banner & mixed-case mailto probe",
        textBody: `On Sat, Dec 5, 2026 Alex Rivera <MAILTO:${alias.email.toUpperCase()}> wrote: My reply.`,
        htmlBody: [
          '<div data-freelay-banner="1">Unclosed banner start',
          `<p>Important reply body via <a href="MAILTO:${alias.email.toUpperCase()}">${alias.email.toUpperCase()}</a></p>`,
          `<div class="gmail_quote">On Sat, Dec 5, 2026 Alex Rivera &lt;<a href="MAILTO:${alias.email.toUpperCase()}">${alias.email.toUpperCase()}</a>&gt; wrote:</div>`,
        ].join("\n"),
      });

      const { message } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];
      expect(sent.text).toContain(`MAILTO:${alias.email.toUpperCase()}`);
      expect(sent.text).toContain("My reply.");
      expect(sent.text).not.toMatch(/\bAlex Rivera\b/i);

      expect(sent.html).toContain("Important reply body");
      expect(sent.html).toContain(`href="MAILTO:${alias.email.toUpperCase()}"`);
      expect(sent.html).not.toMatch(/\bAlex Rivera\b/i);
    });
  });

  describe("3. Catch-All, Tombstones & SQLite Constraints", () => {
    it("handles ReDoS glob patterns (***, a*b*c, repeated wildcards) in bounded linear time", () => {
      expect(matchesCatchAllPattern("anything.here", "***")).toBe(true);
      expect(matchesCatchAllPattern("a_1_b_2_c", "a*b*c")).toBe(true);
      expect(matchesCatchAllPattern("abc", "a*b*c")).toBe(true);
      expect(matchesCatchAllPattern("ac", "a*b*c")).toBe(false);

      const pathologicalPattern = "a*".repeat(30) + "b";
      const pathologicalInput = "a".repeat(64);
      const start = performance.now();
      const matched = matchesCatchAllPattern(pathologicalInput, pathologicalPattern);
      const elapsedMs = performance.now() - start;
      expect(matched).toBe(false);
      expect(elapsedMs).toBeLessThan(50);
    });

    it("blocks RA_/Ra_/ra_ case-insensitively while allowing ra. brand prefix in API and SQLite", async () => {
      for (const bad of ["RA_test", "Ra_test", "ra_test"]) {
        expect(validateLocalPart(bad, "mail.example.com").valid).toBe(false);
        expect(validateCatchAllPattern(bad).valid).toBe(false);

        const apiRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${env.ADMIN_API_KEY}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ local_part: bad }),
        });
        expect(apiRes.status).toBe(422);

        await expect(
          env.DB.prepare("INSERT INTO aliases (id, local_part, domain, email) VALUES (?, ?, ?, ?)")
            .bind(crypto.randomUUID(), bad, "mail.example.com", `${bad}@mail.example.com`)
            .run(),
        ).rejects.toThrow();

        await expect(
          env.DB.prepare("INSERT INTO catch_all_rules (id, pattern) VALUES (?, ?)")
            .bind(crypto.randomUUID(), `${bad}*`)
            .run(),
        ).rejects.toThrow();
      }

      const raDotRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ local_part: "ra.brand" }),
      });
      expect(raDotRes.status).toBe(201);
    });

    it("blocks deleted-alias tombstones under both rules and all modes, and escapes LIKE wildcards %, _, \\", async () => {
      const doomed = await createAlias("go-doomed", "50% off_sale\\test");
      const keep1 = await createAlias("percent_literal", "100% legit");
      const keep2 = await createAlias("backslash-note", "C:\\Users\\test");
      expect(keep1.email).toBe("percent_literal@mail.example.com");
      expect(keep2.email).toBe("backslash-note@mail.example.com");

      // Search with LIKE wildcards `%`, `_`, `\`
      for (const [query, expectedEmail] of [
        ["100%", "percent_literal@mail.example.com"],
        ["percent_literal", "percent_literal@mail.example.com"],
        ["C:\\Users", "backslash-note@mail.example.com"],
      ] as const) {
        const searchRes = await exports.default.fetch(
          `${BASE_URL}/api/manage/aliases?search=${encodeURIComponent(query)}`,
          { headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` } },
        );
        expect(searchRes.status).toBe(200);
        const searchJson = (await searchRes.json()) as {
          aliases: Array<{ email: string }>;
          total: number;
        };
        expect(searchJson.total).toBe(1);
        expect(searchJson.aliases[0].email).toBe(expectedEmail);
      }

      // Delete `go-doomed` -> creates tombstone
      const delRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${doomed.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });
      expect(delRes.status).toBe(200);

      // Add matching rule `go-*` and test both "rules" and "all" modes
      await exports.default.fetch(`${BASE_URL}/api/manage/catch-all/rules`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ pattern: "go-*" }),
      });

      const validRaw = buildRawMimeMessage({
        authResultsHeaders: ["mx.cloudflare.net; spf=pass; dkim=pass header.d=sender.example; dmarc=pass"],
        from: "sender@sender.example",
        to: "Go-Doomed@mail.example.com",
        subject: "Tombstone test",
        textBody: "Hi",
      });

      for (const mode of ["rules", "all"] as const) {
        await exports.default.fetch(`${BASE_URL}/api/manage/catch-all`, {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${env.ADMIN_API_KEY}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ mode }),
        });

        const { message, rejectReasons } = createForwardableEmailMessage({
          from: "sender@sender.example",
          to: "Go-Doomed@mail.example.com",
          rawMime: validRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);

        expect(rejectReasons, `mode=${mode}`).toEqual(["Address does not exist"]);
        expect(mock.sent).toHaveLength(0);
      }
    });
  });

  describe("4. HTTP Security & Unsubscribe Probes", () => {
    it("rejects BITWARDEN_API_KEY with 403 across every admin endpoint and rejects empty auth headers with 401", async () => {
      const adminEndpoints: Array<{ method: string; path: string; body?: string }> = [
        { method: "GET", path: "/api/manage/aliases" },
        { method: "GET", path: "/api/manage/aliases/some-id/reverse-aliases" },
        { method: "POST", path: "/api/manage/aliases", body: JSON.stringify({ local_part: "x" }) },
        { method: "PATCH", path: "/api/manage/aliases/some-id", body: JSON.stringify({ enabled: false }) },
        { method: "DELETE", path: "/api/manage/aliases/some-id" },
        { method: "GET", path: "/api/manage/catch-all" },
        { method: "PUT", path: "/api/manage/catch-all", body: JSON.stringify({ mode: "all" }) },
        { method: "POST", path: "/api/manage/catch-all/rules", body: JSON.stringify({ pattern: "a*" }) },
        { method: "PATCH", path: "/api/manage/catch-all/rules/some-id", body: JSON.stringify({ enabled: false }) },
        { method: "DELETE", path: "/api/manage/catch-all/rules/some-id" },
        { method: "DELETE", path: "/api/manage/catch-all/blocked/some-local" },
        {
          method: "POST",
          path: "/api/manage/reverse-alias",
          body: JSON.stringify({ alias_id: "some-id", recipient_email: "a@b.example" }),
        },
      ];

      for (let i = 0; i < adminEndpoints.length; i += 1) {
        const ep = adminEndpoints[i];
        const res = await exports.default.fetch(`${BASE_URL}${ep.path}`, {
          method: ep.method,
          headers: {
            Authorization: `Bearer ${env.BITWARDEN_API_KEY}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": `198.51.100.${100 + i}`,
          },
          body: ep.body,
        });
        expect(res.status, `${ep.method} ${ep.path}`).toBe(403);
      }

      // Empty Authorization: Bearer  and Authentication: email:
      const emptyBearer = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authorization: "Bearer ",
          "CF-Connecting-IP": "198.51.100.200",
        },
      });
      expect(emptyBearer.status).toBe(401);

      const emptyColonAuth = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
        method: "POST",
        headers: {
          Authentication: "email:",
          "CF-Connecting-IP": "198.51.100.201",
        },
      });
      expect(emptyColonAuth.status).toBe(401);
    });

    it("enforces CSRF with mismatched Origin, Sec-Fetch-Site: cross-site, and missing both on cookie POST", async () => {
      const loginRes = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.210",
        },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(loginRes.status).toBe(200);
      const cookie = (loginRes.headers.get("Set-Cookie") ?? "").split(";")[0];

      const csrfFailCases: Array<{ name: string; headers: Record<string, string> }> = [
        {
          name: "mismatched Origin even with Sec-Fetch-Site: same-origin",
          headers: { Origin: "https://evil.example", "Sec-Fetch-Site": "same-origin" },
        },
        {
          name: "Sec-Fetch-Site: cross-site without Origin",
          headers: { "Sec-Fetch-Site": "cross-site" },
        },
        {
          name: "missing both Origin and Sec-Fetch-Site",
          headers: {},
        },
      ];

      for (let i = 0; i < csrfFailCases.length; i += 1) {
        const tc = csrfFailCases[i];
        const res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
          method: "POST",
          headers: {
            Cookie: cookie,
            "Content-Type": "application/json",
            "CF-Connecting-IP": `198.51.100.${211 + i}`,
            ...tc.headers,
          },
          body: JSON.stringify({ local_part: "csrfprobe" }),
        });
        expect(res.status, tc.name).toBe(403);
      }
    });

    it("handles invalid/tampered unsubscribe tokens and malformed URI encoding on blocked delete", async () => {
      for (const badToken of ["not-a-token", "uuid.deadbeef", ".bad"]) {
        const getRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${badToken}`);
        expect(getRes.status).toBe(403);

        const postRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${badToken}`, {
          method: "POST",
        });
        expect(postRes.status).toBe(403);
      }

      // PROBE: Malformed percent-encoding in DELETE /api/manage/catch-all/blocked/:localPart
      const malformedRes = await exports.default.fetch(
        `${BASE_URL}/api/manage/catch-all/blocked/%ZZ`,
        {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          },
        },
      );
      expect(malformedRes.status).toBe(422);
    });
  });
});
