import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { normalizeRateLimitKey } from "../src/api/middleware";
import {
  isRoutableExternalAddress,
  isWeakOrPlaceholderSecret,
  parseConfig,
  validateSecretConfiguration,
} from "../src/config";
import { FreelayRepository } from "../src/db/repository";
import { matchesCatchAllPattern, validateCatchAllPattern, validateLocalPart } from "../src/services/alias-generator";
import { isDomainAligned, parseTopAuthenticationResults, stripRfc5322Comments } from "../src/services/auth-headers";
import {
  hmacHkdfHex,
  signSessionToken,
  signUnsubscribeToken,
  verifySessionToken,
  verifyUnsubscribeToken,
} from "../src/services/crypto";
import { enforceHeaderBudget, handleEmail, sanitizeSubject } from "../src/services/email-router";
import {
  buildRawMimeMessage,
  createForwardableEmailMessage,
  createMockEmailSender,
  toBase64,
} from "./fixtures/mime-messages";

const BASE_URL = "https://freelay.example.com";

async function createAlias(
  localPart: string,
  note = "",
): Promise<{ id: string; email: string; local_part: string; domain: string }> {
  const res = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ local_part: localPart, note }),
  });
  expect(res.status).toBe(201);
  const json = (await res.json()) as {
    alias: { id: string; email: string; local_part: string; domain: string };
  };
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

  describe("5. Wave 1-2 Security Hardening Regression Probes", () => {
    it("HIGH-1 & LOW-1: marks unaligned dmarc=none and multi-From as [UNVERIFIED] inbound, passes aligned dmarc=none, and rejects multi-From outbound", async () => {
      const alias = await createAlias("high1-probe");
      const raEmail = await createReverseAlias(alias.id, "vendor@partner.example");

      // 1. Unaligned dmarc=none (SPF/DKIM pass for evil.com, visible From is paypal.com) -> [UNVERIFIED]
      const unalignedDmarcNoneRaw = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=none header.from=paypal.com",
        ],
        from: "Security <security@paypal.com>",
        to: alias.email,
        subject: "Unaligned dmarc=none",
        textBody: "Verify account",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "bounce@evil.example",
          to: alias.email,
          rawMime: unalignedDmarcNoneRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect((mock.sent[0].from as { name: string }).name).toMatch(/^\[UNVERIFIED\] /);
        expect(mock.sent[0].text).toContain("Warning: Sender failed SPF/DKIM/DMARC verification.");
      }

      // 2. Aligned dmarc=none via aligned SPF or aligned DKIM -> verified (no [UNVERIFIED])
      const alignedSpfDmarcNoneRaw = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=none; dmarc=none header.from=vendor.example",
        ],
        from: "Billing <billing@vendor.example>",
        to: alias.email,
        subject: "Aligned SPF dmarc=none",
        textBody: "Receipt attached",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "bounce@vendor.example",
          to: alias.email,
          rawMime: alignedSpfDmarcNoneRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect((mock.sent[0].from as { name: string }).name).not.toContain("[UNVERIFIED]");
      }

      const alignedDkimDmarcNoneRaw = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=fail smtp.mailfrom=relay.example; dkim=pass header.d=mail.vendor.example; dmarc=none header.from=vendor.example",
        ],
        from: "Billing <billing@vendor.example>",
        to: alias.email,
        subject: "Aligned DKIM dmarc=none",
        textBody: "Receipt attached",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "bounce@relay.example",
          to: alias.email,
          rawMime: alignedDkimDmarcNoneRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect((mock.sent[0].from as { name: string }).name).not.toContain("[UNVERIFIED]");
      }

      // 3. Multi-From header and multi-mailbox From: [UNVERIFIED] inbound & rejected outbound
      const multiFromHeaderInbound = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example",
        ],
        from: "billing@vendor.example",
        extraHeaders: ["From: attacker@evil.example"],
        to: alias.email,
        subject: "Dual From header",
        textBody: "Test",
      });
      const multiMailboxInbound = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example",
        ],
        from: "billing@vendor.example, attacker@evil.example",
        to: alias.email,
        subject: "Multi mailbox From",
        textBody: "Test",
      });
      for (const rawMime of [multiFromHeaderInbound, multiMailboxInbound]) {
        const { message } = createForwardableEmailMessage({
          from: "billing@vendor.example",
          to: alias.email,
          rawMime,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect((mock.sent[0].from as { name: string }).name).toMatch(/^\[UNVERIFIED\] /);
      }

      const multiFromHeaderOutbound = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=owner@gmail.com; dmarc=pass header.from=gmail.com",
        ],
        from: "owner@gmail.com",
        extraHeaders: ["From: attacker@evil.example"],
        to: raEmail,
        subject: "Dual From outbound",
        textBody: "Hi",
      });
      const multiMailboxOutbound = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=owner@gmail.com; dmarc=pass header.from=gmail.com",
        ],
        from: "owner@gmail.com, attacker@evil.example",
        to: raEmail,
        subject: "Multi mailbox outbound",
        textBody: "Hi",
      });
      for (const rawMime of [multiFromHeaderOutbound, multiMailboxOutbound]) {
        const { message, rejectReasons } = createForwardableEmailMessage({
          from: "owner@gmail.com",
          to: raEmail,
          rawMime,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(rejectReasons).toEqual(["Unauthorized sender"]);
        expect(mock.sent).toHaveLength(0);
      }
    });

    it("HIGH-2: enforces zero-oracle outbound auth before token/size checks and rejects DKIM header.i mismatch", async () => {
      const alias = await createAlias("high2-oracle");
      const raEmail = await createReverseAlias(alias.id, "vendor@partner.example");
      const missingRaEmail = "ra_00000000000000000000000000000000@mail.example.com";

      const unauthHeaders = [
        "mx.cloudflare.net; spf=fail; dkim=none; dmarc=fail",
      ];
      const headerIMismatchHeaders = [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=attacker@gmail.com; dmarc=pass header.from=gmail.com",
      ];
      const validOwnerHeaders = [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=owner@gmail.com; dmarc=pass header.from=gmail.com",
      ];

      // 1. Unauthenticated MAIL FROM: owner@gmail.com -> ra_missing & >15 MB ra_* both return "Unauthorized sender"
      for (const probe of [
        { to: missingRaEmail, rawSize: undefined, auth: unauthHeaders },
        { to: raEmail, rawSize: 16 * 1024 * 1024, auth: unauthHeaders },
        { to: missingRaEmail, rawSize: 16 * 1024 * 1024, auth: unauthHeaders },
        { to: raEmail, rawSize: undefined, auth: headerIMismatchHeaders },
        { to: raEmail, rawSize: 16 * 1024 * 1024, auth: headerIMismatchHeaders },
      ]) {
        const rawMime = buildRawMimeMessage({
          authResultsHeaders: probe.auth,
          from: "owner@gmail.com",
          to: probe.to,
          subject: "Oracle probe",
          textBody: "Probe",
        });
        const { message, rejectReasons, forwards } = createForwardableEmailMessage({
          from: "owner@gmail.com",
          to: probe.to,
          rawMime,
          rawSize: probe.rawSize,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);

        expect(rejectReasons).toEqual(["Unauthorized sender"]);
        expect(forwards).toHaveLength(0);
        expect(mock.sent).toHaveLength(0);
      }

      // 2. Authenticated owner gets explicit "Invalid reverse alias" and "Message exceeds 15 MB relay limit"
      {
        const rawMime = buildRawMimeMessage({
          authResultsHeaders: validOwnerHeaders,
          from: "owner@gmail.com",
          to: missingRaEmail,
          subject: "Missing token",
          textBody: "Hello",
        });
        const { message, rejectReasons } = createForwardableEmailMessage({
          from: "owner@gmail.com",
          to: missingRaEmail,
          rawMime,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(rejectReasons).toEqual(["Invalid reverse alias"]);
      }

      {
        const rawMime = buildRawMimeMessage({
          authResultsHeaders: validOwnerHeaders,
          from: "owner@gmail.com",
          to: raEmail,
          subject: "Oversize owner reply",
          textBody: "Hello",
        });
        const { message, rejectReasons, forwards } = createForwardableEmailMessage({
          from: "owner@gmail.com",
          to: raEmail,
          rawMime,
          rawSize: 16 * 1024 * 1024,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(rejectReasons).toEqual(["Message exceeds 15 MB relay limit"]);
        expect(forwards).toHaveLength(0);
        expect(mock.sent).toHaveLength(0);
      }
    });

    it("HIGH-3: caps >32 attachments, bounds >16KB In-Reply-To, sanitizes Subject, and enforces ALLOW_RAW_FORWARD_FALLBACK", async () => {
      const alias = await createAlias("high3-bounds");

      // 1. Subject CR/LF/NUL & >998 truncation
      expect(sanitizeSubject("Hello\r\nBcc: evil@attacker.example\0World")).toBe(
        "Hello Bcc: evil@attacker.example World",
      );
      expect(sanitizeSubject("a".repeat(1200)).length).toBe(998);
      expect(sanitizeSubject("   \r\n\0  ")).toBe("(No Subject)");

      // 2. >16 KB In-Reply-To in enforceHeaderBudget
      const budgeted = enforceHeaderBudget(
        {
          "X-Relay-Processed": "inbound",
          "List-Unsubscribe": "<https://freelay.example.com/api/unsubscribe/tok>",
          "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          "In-Reply-To": `<${"x".repeat(20_000)}@huge.example>`,
        },
        16_384,
      );
      let totalBytes = 0;
      for (const [k, v] of Object.entries(budgeted)) {
        totalBytes += new TextEncoder().encode(`${k}: ${v}\r\n`).byteLength;
      }
      expect(totalBytes).toBeLessThanOrEqual(16_384);
      expect(budgeted["X-Relay-Processed"]).toBe("inbound");
      expect(budgeted["In-Reply-To"]).toBeUndefined();

      // 3. Inbound >32 attachments + >16 KB In-Reply-To + CR/LF/>998 Subject
      const boundary = "mixed-35-attachments";
      const attachmentParts: string[] = [];
      for (let i = 0; i < 35; i += 1) {
        attachmentParts.push(
          `--${boundary}\r\nContent-Type: text/plain; name="f${i}.txt"\r\nContent-Disposition: attachment; filename="f${i}.txt"\r\n\r\nfile-${i}`,
        );
      }
      const hugeMsgMime = [
        "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example",
        "From: vendor@vendor.example",
        `To: ${alias.email}`,
        `Subject: ${"S".repeat(1050)}`,
        `In-Reply-To: <${"z".repeat(18_000)}@vendor.example>`,
        "MIME-Version: 1.0",
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        "Content-Type: text/plain; charset=UTF-8",
        "",
        "Body with 35 attachments",
        ...attachmentParts,
        `--${boundary}--`,
        "",
      ].join("\r\n");

      {
        const { message, rejectReasons } = createForwardableEmailMessage({
          from: "vendor@vendor.example",
          to: alias.email,
          rawMime: hugeMsgMime,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(rejectReasons).toEqual([]);
        expect(mock.sent).toHaveLength(1);
        expect(mock.sent[0].attachments).toHaveLength(32);
        expect(mock.sent[0].text).toContain(
          "Note: 3 additional attachment(s) omitted (32-attachment relay limit).",
        );
        expect(mock.sent[0].subject.length).toBe(998);
        expect((mock.sent[0].headers?.["In-Reply-To"] ?? "").length).toBeLessThanOrEqual(998);
      }

      // 4. Default ALLOW_RAW_FORWARD_FALLBACK=false and canBeForwarded=false never call message.forward()
      const smallMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example",
        ],
        from: "vendor@vendor.example",
        to: alias.email,
        subject: "Fallback gate probe",
        textBody: "Hi",
      });

      {
        const { message, rejectReasons, forwards } = createForwardableEmailMessage({
          from: "vendor@vendor.example",
          to: alias.email,
          rawMime: smallMime,
          rawSize: 16 * 1024 * 1024,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(forwards).toHaveLength(0);
        expect(mock.sent).toHaveLength(0);
        expect(rejectReasons).toEqual(["Message exceeds 15 MB relay limit"]);
      }

      const optInFallbackEnv = { ...env, ALLOW_RAW_FORWARD_FALLBACK: "true" } as unknown as Env;

      {
        const { message, rejectReasons, forwards } = createForwardableEmailMessage({
          from: "vendor@vendor.example",
          to: alias.email,
          rawMime: smallMime,
          rawSize: 16 * 1024 * 1024,
          canBeForwarded: false,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, optInFallbackEnv, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(forwards).toHaveLength(0);
        expect(mock.sent).toHaveLength(0);
        expect(rejectReasons).toEqual(["Message exceeds 15 MB relay limit"]);
      }

      // 5. Opt-in ALLOW_RAW_FORWARD_FALLBACK=true sends companion [freelay Security Warning] on size-limit
      {
        const { message, rejectReasons, forwards } = createForwardableEmailMessage({
          from: "vendor@vendor.example",
          to: alias.email,
          rawMime: smallMime,
          rawSize: 16 * 1024 * 1024,
          canBeForwarded: true,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, optInFallbackEnv, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(rejectReasons).toEqual([]);
        expect(forwards).toHaveLength(1);
        expect(mock.sent).toHaveLength(1);
        expect(mock.sent[0].subject).toContain("[freelay Security Warning]");
        expect(mock.sent[0].to).toBe(env.OWNER_EMAIL);
      }
    });

    it("MED-1 & MED-2: strips Gmail-mangled banners, Subject/attachment/.ics/.eml/URL-encoded/wrapped names, and custom ownerDomain Message-IDs", async () => {
      const customEnv: Env = {
        ...env,
        OWNER_EMAIL: "me@custom-home.example",
        OWNER_REDACT_NAMES: "Alex Rivera,Alex,O'Connor",
      };

      const alias = await createAlias("alex.custom");
      const raEmail = await createReverseAlias(alias.id, "partner@vendor.example");
      const secRaEmail = await createReverseAlias(alias.id, "cc-person@vendor.example");

      const icsContent = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "BEGIN:VEVENT",
        `ORGANIZER;CN="Alex Rivera":mailto:me+cal@custom-home.example`,
        `ATTENDEE:mailto:${raEmail}`,
        `DESCRIPTION:Notes by O'Connor & secondary ${secRaEmail}`,
        "END:VEVENT",
        "END:VCALENDAR",
      ].join("\r\n");

      const emlContent = [
        "From: Alex Rivera <me@custom-home.example>",
        `To: ${raEmail}`,
        "Subject: Embedded thread",
        "",
        "[freelay-notice]",
        "Warning: Embedded notice",
        "[/freelay-notice]",
        `Reply to me%2Bemb%40custom-home.example or O\u2019Connor.`,
      ].join("\r\n");

      const boundary = "mixed-med12-probe";
      const rawMime = [
        "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass header.d=custom-home.example header.i=me@custom-home.example; dmarc=pass header.from=custom-home.example",
        "From: Alex Rivera <me@custom-home.example>",
        `To: ${raEmail}`,
        `Subject: Re: [UNVERIFIED] Contract for me@custom-home.example by Alex Rivera [Reply-To: partner@vendor.example]`,
        "Message-ID: <reply-local@custom-home.example>",
        "In-Reply-To: <internal-reply@mail.custom-home.example>",
        "References: <partner-root@vendor.example> <mid-1@custom-home.example> <mid-2@sub.custom-home.example>",
        "MIME-Version: 1.0",
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        'Content-Type: multipart/alternative; boundary="alt-med12"',
        "",
        "--alt-med12",
        "Content-Type: text/plain; charset=UTF-8",
        "",
        [
          "Actual reply text.",
          "Wrapped: Alex",
          "> Rivera and O'Connor.",
          "URL encoded: me%2Btag%40custom-home.example and " + raEmail.replace("@", "%40"),
          `Preserved alias URL: https://example.com/?a=alex.custom%40mail.example.com`,
        ].join("\r\n"),
        "--alt-med12",
        "Content-Type: text/html; charset=UTF-8",
        "",
        [
          "<p>Actual HTML reply.</p>",
          `<p>Entities: Alex&nbsp;Rivera, Alex&#160;Rivera, O&#39;Connor, O&apos;Connor, O&#x27;Connor.</p>`,
          `<p>Encoded: me%2Bhtml%40custom-home.example and ${raEmail.replace("@", "%40")}</p>`,
          `<div id="m_987654freelay-banner" style="padding:10px"><div><strong>Notice:</strong></div><div>Secret internal banner 1</div></div>`,
          `<div style="padding:10px;border:1px solid #d97706"><strong>[freelay-notice]</strong><br>Secret internal banner 2<span style="display:none">[/freelay-notice]</span></div>`,
        ].join("\r\n"),
        "--alt-med12--",
        `--${boundary}`,
        'Content-Type: text/calendar; charset=UTF-8; name="invite.ics"',
        'Content-Disposition: attachment; filename="invite.ics"',
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(icsContent),
        `--${boundary}`,
        'Content-Type: message/rfc822; name="forwarded.eml"',
        'Content-Disposition: attachment; filename="forwarded.eml"',
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(emlContent),
        `--${boundary}--`,
        "",
      ].join("\r\n");

      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "me@custom-home.example",
        to: raEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, customEnv, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];

      // Subject scrubbed
      expect(sent.subject).not.toContain("[UNVERIFIED]");
      expect(sent.subject).not.toContain("[Reply-To:");
      expect(sent.subject).not.toContain("me@custom-home.example");
      expect(sent.subject).not.toMatch(/\bAlex Rivera\b/i);
      expect(sent.subject).toContain(alias.email);

      // Text & HTML scrubbed
      expect(sent.text).not.toMatch(/custom-home\.example/i);
      expect(sent.text).not.toMatch(/\bRivera\b|O'Connor/i);
      expect(sent.text).toContain("Wrapped:  and .");
      expect(sent.text).toContain(`${alias.local_part}%40${alias.domain}`);
      expect(sent.text).toContain("partner%40vendor.example");
      expect(sent.text).toContain("alex.custom%40mail.example.com");

      expect(sent.html).not.toContain("m_987654freelay-banner");
      expect(sent.html).not.toContain("Secret internal banner 1");
      expect(sent.html).not.toContain("Secret internal banner 2");
      expect(sent.html).not.toContain("[freelay-notice]");
      expect(sent.html).not.toMatch(/custom-home\.example/i);
      expect(sent.html).not.toMatch(/Rivera|O&#39;Connor|O&apos;Connor|O&#x27;Connor/i);
      expect(sent.html).toContain("Entities: , , , , .");
      expect(sent.html).toContain(`${alias.local_part}%40${alias.domain}`);
      expect(sent.html).toContain("partner%40vendor.example");

      // Custom ownerDomain Message-IDs stripped, partner root preserved
      expect(sent.headers?.References).toBe("<partner-root@vendor.example>");
      expect(sent.headers?.["In-Reply-To"]).toBe("<partner-root@vendor.example>");

      // .ics and .eml attachments scrubbed
      expect(sent.attachments).toHaveLength(2);
      const decoder = new TextDecoder();
      const scrubbedIcs = decoder.decode(sent.attachments![0].content as Uint8Array);
      const scrubbedEml = decoder.decode(sent.attachments![1].content as Uint8Array);

      expect(scrubbedIcs).not.toMatch(/custom-home\.example|Rivera|O'Connor/i);
      expect(scrubbedIcs).not.toContain(raEmail);
      expect(scrubbedIcs).not.toContain(secRaEmail);
      expect(scrubbedIcs).toContain(`mailto:${alias.email}`);
      expect(scrubbedIcs).toContain("mailto:partner@vendor.example");
      expect(scrubbedIcs).toContain("cc-person@vendor.example");

      expect(scrubbedEml).not.toMatch(/custom-home\.example|Rivera|O\u2019Connor/i);
      expect(scrubbedEml).not.toContain("[freelay-notice]");
      expect(scrubbedEml).not.toContain("Secret internal banner");
      expect(scrubbedEml).toContain(`${alias.local_part}%40${alias.domain}`);
    });

    it("MED-3 & MED-4: enforces HTTPS/HSTS/no-store/nosniff, fails closed on <32-char or identical secrets, and isolates HKDF keys + HMAC_SECRET", async () => {
      // 1. Non-loopback http:// GET -> 308, POST -> 403
      const httpGet = await exports.default.fetch("http://freelay.example.com/api/manage/aliases?foo=1", {
        method: "GET",
        redirect: "manual",
      });
      expect(httpGet.status).toBe(308);
      expect(httpGet.headers.get("Location")).toBe("https://freelay.example.com/api/manage/aliases?foo=1");
      expect(httpGet.headers.get("Cache-Control")).toBe("no-store");

      const httpPost = await exports.default.fetch("http://freelay.example.com/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(httpPost.status).toBe(403);

      // 2. Loopback http://localhost works & issues non-Secure cookie
      const localGet = await exports.default.fetch("http://localhost/");
      expect(localGet.status).toBe(200);
      expect(localGet.headers.get("Strict-Transport-Security")).toBeNull();

      const localLogin = await exports.default.fetch("http://localhost/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.10",
        },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(localLogin.status).toBe(200);
      const localCookie = (localLogin.headers.get("Set-Cookie") ?? "").split(";")[0];
      expect(localCookie.startsWith("freelay_session=")).toBe(true);
      expect(localLogin.headers.get("Set-Cookie")).not.toContain("Secure");

      const localAuthed = await exports.default.fetch("http://localhost/api/manage/aliases", {
        headers: { Cookie: localCookie },
      });
      expect(localAuthed.status).toBe(200);

      // 3. HTTPS security headers
      const httpsUi = await exports.default.fetch(`${BASE_URL}/`);
      expect(httpsUi.status).toBe(200);
      expect(httpsUi.headers.get("Strict-Transport-Security")).toBe("max-age=63072000; includeSubDomains");
      expect(httpsUi.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(httpsUi.headers.get("Cache-Control")).toBe("no-store");

      const httpsApi = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });
      expect(httpsApi.status).toBe(200);
      expect(httpsApi.headers.get("Strict-Transport-Security")).toBe("max-age=63072000; includeSubDomains");
      expect(httpsApi.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(httpsApi.headers.get("Cache-Control")).toBe("no-store");

      // 4. Secret configuration validation (parseConfig, validateSecretConfiguration, HTTP 500 fail-closed)
      const shortSecret = "too-short-secret";
      expect(
        validateSecretConfiguration({
          ADMIN_API_KEY: shortSecret,
          BITWARDEN_API_KEY: env.BITWARDEN_API_KEY,
        }).valid,
      ).toBe(false);
      expect(
        validateSecretConfiguration({
          ADMIN_API_KEY: env.ADMIN_API_KEY,
          BITWARDEN_API_KEY: shortSecret,
        }).valid,
      ).toBe(false);
      expect(
        validateSecretConfiguration({
          ADMIN_API_KEY: env.ADMIN_API_KEY,
          BITWARDEN_API_KEY: env.ADMIN_API_KEY,
        }).valid,
      ).toBe(false);
      expect(
        validateSecretConfiguration({
          ADMIN_API_KEY: env.ADMIN_API_KEY,
          BITWARDEN_API_KEY: env.BITWARDEN_API_KEY,
          HMAC_SECRET: shortSecret,
        }).valid,
      ).toBe(false);

      expect(() => parseConfig({ ...env, ADMIN_API_KEY: shortSecret })).toThrow();
      expect(() => parseConfig({ ...env, BITWARDEN_API_KEY: shortSecret })).toThrow();
      expect(() => parseConfig({ ...env, BITWARDEN_API_KEY: env.ADMIN_API_KEY })).toThrow();
      expect(() => parseConfig({ ...env, HMAC_SECRET: shortSecret })).toThrow();

      // HTTP fail-closed (500 on auth/login, 403 on unsubscribe) when deployed with misconfigured secrets
      {
        const ctx = createExecutionContext();
        const apiMisconfig = await worker.fetch(
          new Request(`${BASE_URL}/api/manage/aliases`, {
            headers: { Authorization: `Bearer ${shortSecret}` },
          }),
          { ...env, ADMIN_API_KEY: shortSecret },
          ctx,
        );
        expect(apiMisconfig.status).toBe(500);

        const loginMisconfig = await worker.fetch(
          new Request(`${BASE_URL}/login`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "CF-Connecting-IP": "203.0.113.11",
            },
            body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
          }),
          { ...env, HMAC_SECRET: shortSecret },
          ctx,
        );
        expect(loginMisconfig.status).toBe(500);

        const identicalKeys = await worker.fetch(
          new Request(`${BASE_URL}/api/manage/aliases`, {
            headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
          }),
          { ...env, BITWARDEN_API_KEY: env.ADMIN_API_KEY },
          ctx,
        );
        expect(identicalKeys.status).toBe(500);

        const unsubMisconfig = await worker.fetch(
          new Request(`${BASE_URL}/api/unsubscribe/fake.1.${"0".repeat(64)}`, {
            method: "POST",
            headers: { "CF-Connecting-IP": "203.0.113.12" },
          }),
          { ...env, ADMIN_API_KEY: shortSecret, HMAC_SECRET: "" },
          ctx,
        );
        expect(unsubMisconfig.status).toBe(403);
        await waitOnExecutionContext(ctx);
      }

      // 5. HKDF domain separation & dedicated HMAC_SECRET
      const rootSecret = env.ADMIN_API_KEY;
      const dedicatedHmac = "dedicated-hmac-secret-0123456789abcdef";
      const sessionMac = await hmacHkdfHex(rootSecret, "freelay-session-key-v2", "same-msg");
      const unsubMac = await hmacHkdfHex(rootSecret, "freelay-unsub-key-v2", "same-msg");
      expect(sessionMac).not.toBe(unsubMac);

      const parsedWithHmac = parseConfig({ ...env, HMAC_SECRET: dedicatedHmac });
      expect(parsedWithHmac.hmacSecret).toBe(dedicatedHmac);

      const { token: adminSignedSession } = await signSessionToken(env.ADMIN_API_KEY, 3600, 1);
      const { token: hmacSignedSession } = await signSessionToken(dedicatedHmac, 3600, 1);
      expect(await verifySessionToken(dedicatedHmac, hmacSignedSession, { expectedEpoch: 1 })).toBe(true);
      expect(await verifySessionToken(dedicatedHmac, adminSignedSession, { expectedEpoch: 1 })).toBe(false);

      const unsubAdmin = await signUnsubscribeToken(env.ADMIN_API_KEY, "alias-1", 1);
      const unsubHmac = await signUnsubscribeToken(dedicatedHmac, "alias-1", 1);
      expect(await verifyUnsubscribeToken(dedicatedHmac, unsubHmac, 1)).toBe("alias-1");
      expect(await verifyUnsubscribeToken(dedicatedHmac, unsubAdmin, 1)).toBeNull();
    });

    it("MED-5 & MED-6: enforces Bitwarden tombstone containment, ALIAS_LIMITER 429, 413 body bounds, unverified CC skip, and bounded repo queries", async () => {
      // 1. Bitwarden cannot clear tombstones; Admin can
      const doomed = await createAlias("bw-tombstone-target");
      const delRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${doomed.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });
      expect(delRes.status).toBe(200);

      const bwCustomRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.BITWARDEN_API_KEY}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.20",
        },
        body: JSON.stringify({ format: "custom", local_part: "bw-tombstone-target" }),
      });
      expect(bwCustomRes.status).toBe(409);

      const bwNonCustomRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.BITWARDEN_API_KEY}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.21",
        },
        body: JSON.stringify({ local_part: "bw-tombstone-target" }),
      });
      expect(bwNonCustomRes.status).toBe(201);
      const bwNonCustomJson = (await bwNonCustomRes.json()) as { data: { local_part: string } };
      expect(bwNonCustomJson.data.local_part).toMatch(/^bw-tombstone-target\.[a-z0-9]{6}$/);

      const repo = new FreelayRepository(env.DB);
      expect(await repo.isLocalPartBlocked("bw-tombstone-target")).toBe(true);

      // 2. >16 KB JSON and form bodies return 413 (both Content-Length and chunked stream)
      const hugeJson = JSON.stringify({ local_part: "ok", note: "a".repeat(16_500) });
      const hugeManageRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.22",
        },
        body: hugeJson,
      });
      expect(hugeManageRes.status).toBe(413);

      const hugeForm = `api_key=${"k".repeat(16_500)}`;
      const hugeLoginRes = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "CF-Connecting-IP": "203.0.113.23",
        },
        body: hugeForm,
      });
      expect(hugeLoginRes.status).toBe(413);

      // Streamed chunked body without Content-Length
      const streamBody = new ReadableStream<Uint8Array>({
        start(controller) {
          const chunk = new TextEncoder().encode("x".repeat(6_000));
          controller.enqueue(chunk);
          controller.enqueue(chunk);
          controller.enqueue(chunk);
          controller.close();
        },
      });
      const hugeStreamBwRes = await exports.default.fetch(`${BASE_URL}/api/v1/aliases`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.BITWARDEN_API_KEY}`,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.24",
        },
        body: streamBody,
      });
      expect(hugeStreamBwRes.status).toBe(413);

      // 3. ALIAS_LIMITER enforces 429 on isolated IP after 30 alias creations
      let saw429 = false;
      for (let i = 0; i < 32; i += 1) {
        const res = await exports.default.fetch(`${BASE_URL}/api/alias/random/new`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${env.BITWARDEN_API_KEY}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": "203.0.113.25",
          },
          body: JSON.stringify({ hostname: `limitprobe${i}.example` }),
        });
        if (res.status === 429) {
          saw429 = true;
          break;
        }
        expect(res.status).toBe(201);
      }
      expect(saw429).toBe(true);

      // 4. Unverified inbound mail does NOT pre-create CC reverse_aliases
      const ccAlias = await createAlias("unverified-cc-probe");
      const unverifiedCcRaw = buildRawMimeMessage({
        authResultsHeaders: ["mx.cloudflare.net; spf=fail; dkim=none; dmarc=fail"],
        from: "spoof@evil.example",
        to: ccAlias.email,
        cc: "cc1@partner.example, cc2@partner.example",
        subject: "Unverified CC probe",
        textBody: "Hi",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "spoof@evil.example",
          to: ccAlias.email,
          rawMime: unverifiedCcRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect(mock.sent[0].text).not.toContain("CC reverse-aliases:");

        const ras = await repo.listReverseAliasesForAlias(ccAlias.id);
        expect(ras.map((r) => r.recipient_email)).toEqual(["spoof@evil.example"]);
      }

      // 5. Bounded repository list queries
      for (let i = 0; i < 5; i += 1) {
        await repo.upsertReverseAlias({
          aliasId: ccAlias.id,
          recipientEmail: `bound${i}@partner.example`,
          tokenGenerator: () => `tok${i.toString().padStart(29, "0")}`,
        });
      }
      expect(await repo.listReverseAliasesForAlias(ccAlias.id, 2)).toHaveLength(2);
      expect(await repo.listReverseAliasesForAlias(ccAlias.id, 0)).toHaveLength(1);
      expect(await repo.listBlockedLocalParts(1)).toHaveLength(1);
    });

    it("LOW-2 & LOW-3: revokes stolen cookies on logout via session_epoch, rotates unsub_version on re-enable, rate-limits bad unsub, and normalizes IPv6 /64", async () => {
      // 1. session_epoch logout revocation
      const loginRes = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.30",
        },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(loginRes.status).toBe(200);
      const stolenCookie = (loginRes.headers.get("Set-Cookie") ?? "").split(";")[0];

      const beforeLogout = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        headers: { Cookie: stolenCookie },
      });
      expect(beforeLogout.status).toBe(200);

      const logoutRes = await exports.default.fetch(`${BASE_URL}/logout`, {
        method: "POST",
        headers: {
          Cookie: stolenCookie,
          Origin: BASE_URL,
        },
      });
      expect(logoutRes.status).toBe(200);

      // Stolen cookie is immediately invalid on API & UI
      const afterLogoutApi = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        headers: {
          Cookie: stolenCookie,
          "CF-Connecting-IP": "203.0.113.31",
        },
      });
      expect(afterLogoutApi.status).toBe(401);

      const afterLogoutUi = await exports.default.fetch(`${BASE_URL}/`, {
        headers: { Cookie: stolenCookie },
      });
      expect(afterLogoutUi.status).toBe(200);
      const uiHtml = await afterLogoutUi.text();
      expect(uiHtml).toContain("Admin Sign In");

      // Re-login works with incremented epoch
      const reloginRes = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.32",
        },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(reloginRes.status).toBe(200);
      const newCookie = (reloginRes.headers.get("Set-Cookie") ?? "").split(";")[0];
      const reloginApi = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
        headers: { Cookie: newCookie },
      });
      expect(reloginApi.status).toBe(200);

      // 2. unsub_version rotation on re-enable + AUTH_LIMITER on failed unsubscribe
      const alias = await createAlias("unsub-rotate-probe");
      const v1Token = await signUnsubscribeToken(env.ADMIN_API_KEY, alias.id, 1);

      const muteRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${v1Token}`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.33" },
      });
      expect(muteRes.status).toBe(200);

      const reenableRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${alias.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ enabled: true }),
      });
      expect(reenableRes.status).toBe(200);
      const reenabledJson = (await reenableRes.json()) as { alias: { unsub_version: number } };
      expect(reenabledJson.alias.unsub_version).toBe(2);

      const oldGetRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${v1Token}`, {
        headers: { "CF-Connecting-IP": "203.0.113.34" },
      });
      expect(oldGetRes.status).toBe(403);

      // Exhaust AUTH_LIMITER via repeated stale/tampered unsubscribe attempts on same IPv6 /64
      expect(normalizeRateLimitKey("2001:db8:abcd:0012::1")).toBe("2001:0db8:abcd:0012::/64");
      expect(normalizeRateLimitKey("[2001:DB8:ABCD:12:ffff::99%eth0]")).toBe("2001:0db8:abcd:0012::/64");
      expect(normalizeRateLimitKey("2001:DB8:ABCD:12:ffff::99%eth0")).toBe("2001:0db8:abcd:0012::/64");
      expect(normalizeRateLimitKey("::ffff:192.0.2.1")).toBe("192.0.2.1");
      expect(normalizeRateLimitKey("::ffff:192.0.2.2")).toBe("192.0.2.2");
      expect(normalizeRateLimitKey("64:ff9b::192.0.2.1")).toBe("nat64:192.0.2.1");
      expect(normalizeRateLimitKey("::1")).toBe("::1");

      let sawUnsub429 = false;
      for (let i = 0; i < 12; i += 1) {
        const ipv6InSame64 = `2001:db8:abcd:12::${(i + 1).toString(16)}`;
        const failRes = await exports.default.fetch(`${BASE_URL}/api/unsubscribe/${v1Token}`, {
          method: "POST",
          headers: { "CF-Connecting-IP": ipv6InSame64 },
        });
        if (failRes.status === 429) {
          sawUnsub429 = true;
          break;
        }
        expect(failRes.status).toBe(403);
      }
      expect(sawUnsub429).toBe(true);
    });
  });

  describe("6. Security Audit Remediations (SEC-01 – SEC-09)", () => {
    it("SEC-02: scrubs Base64/QP .eml inner parts, strips List-Unsubscribe/internal headers, unfolds .ics, redacts unsubscribe links, and scrubs filenames", async () => {
      const alias = await createAlias("eml-sec02");
      const raEmail = await createReverseAlias(alias.id, "partner@vendor.example");
      const ccRaEmail = await createReverseAlias(alias.id, "cc@vendor.example");
      const unsubToken = await signUnsubscribeToken(env.ADMIN_API_KEY, alias.id, 1);
      const unsubUrl = `https://freelay.example.com/api/unsubscribe/${unsubToken}`;

      const innerHtml = `<p>Contact Alex Rivera at <a href="mailto:o.w.n.e.r+inner@googlemail.com">owner@gmail.com</a> or <a href="${unsubUrl}">Unsub</a>. CC: ${ccRaEmail}</p>`;
      const innerText = `Plain inner owner+txt@gmail.com and Alex Rivera and ${unsubUrl}`;

      const nestedEml = [
        "Authentication-Results: mx.cloudflare.net; dmarc=pass",
        "Received: from internal.mx.example by gmail.com",
        "DKIM-Signature: v=1; a=rsa-sha256; d=gmail.com; b=secret",
        `List-Unsubscribe: <${unsubUrl}>`,
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
        "From: Alex Rivera <owner@gmail.com>",
        `To: ${raEmail}`,
        "Subject: Inner secret for owner@gmail.com",
        "Message-ID: <internal-nested@mail.gmail.com>",
        "MIME-Version: 1.0",
        'Content-Type: multipart/alternative; boundary="inner-alt-01"',
        "",
        "--inner-alt-01",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(innerText),
        "--inner-alt-01",
        "Content-Type: text/html; charset=UTF-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        innerHtml.replace(/@/g, "=40").replace(/=/g, "=3D").replace(/=3D40/g, "=40"),
        "--inner-alt-01--",
        "",
      ].join("\r\n");

      const foldedIcs = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "BEGIN:VEVENT",
        "ORGANIZER;CN=Alex",
        " Rivera:mailto:owner+cal",
        " @gmail.com",
        `ATTENDEE:mailto:${ccRaEmail}`,
        "END:VEVENT",
        "END:VCALENDAR",
      ].join("\r\n");

      const boundary = "sec02-mixed-01";
      const rawMime = [
        "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=owner@gmail.com; dmarc=pass header.from=gmail.com",
        "From: Alex Rivera <owner@gmail.com>",
        `To: ${raEmail}`,
        "Subject: Forwarding attachment probe",
        "MIME-Version: 1.0",
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        "Content-Type: text/plain; charset=UTF-8",
        "",
        `See attached. Do not leak ${unsubUrl}`,
        `--${boundary}`,
        `Content-Type: application/octet-stream; name="reply-owner@gmail.com.eml"`,
        `Content-Disposition: attachment; filename="reply-owner@gmail.com.eml"`,
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(nestedEml),
        `--${boundary}`,
        'Content-Type: application/octet-stream; name="invite-Alex.ics"',
        'Content-Disposition: attachment; filename="invite-Alex.ics"',
        "Content-Transfer-Encoding: base64",
        "",
        toBase64(foldedIcs),
        `--${boundary}--`,
        "",
      ].join("\r\n");

      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "owner@gmail.com",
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

      expect(sent.text).not.toContain(unsubToken);
      expect(sent.text).toContain("[redacted-unsubscribe-link]");

      expect(sent.attachments).toHaveLength(2);
      const emlAtt = sent.attachments![0];
      const icsAtt = sent.attachments![1];

      expect(emlAtt.filename).not.toContain("owner@gmail.com");
      expect(emlAtt.filename).toContain(alias.email);
      expect(icsAtt.filename).not.toContain("Alex");

      const decoder = new TextDecoder();
      const scrubbedEmlText = decoder.decode(emlAtt.content as Uint8Array);
      expect(scrubbedEmlText).not.toMatch(/owner|googlemail|Alex Rivera|List-Unsubscribe|Received:|DKIM-Signature:|mail\.gmail\.com/i);
      expect(scrubbedEmlText).not.toContain(unsubToken);
      expect(scrubbedEmlText).not.toContain(raEmail);
      expect(scrubbedEmlText).not.toContain(ccRaEmail);
      expect(scrubbedEmlText).toContain(alias.email);
      expect(scrubbedEmlText).toContain("partner@vendor.example");
      expect(scrubbedEmlText).toContain("cc@vendor.example");
      expect(scrubbedEmlText).toContain("[redacted-unsubscribe-link]");

      const scrubbedIcsText = decoder.decode(icsAtt.content as Uint8Array);
      expect(scrubbedIcsText).not.toMatch(/owner@gmail\.com|Alex Rivera/i);
      expect(scrubbedIcsText).not.toContain(ccRaEmail);
      expect(scrubbedIcsText).toContain(`mailto:${alias.email}`);
      expect(scrubbedIcsText).toContain("mailto:cc@vendor.example");
    });

    it("SEC-03 & SEC-04: rejects HTML-unsafe external local-parts, escapes HTML substitutions, preserves visible banner footer, and scrubs NBSP names", async () => {
      const cfg = parseConfig(env);
      expect(
        isRoutableExternalAddress('x"><a/href=https://evil.example>@attacker.example', cfg),
      ).toBe(false);
      expect(isRoutableExternalAddress("a,b@attacker.example", cfg)).toBe(false);
      expect(isRoutableExternalAddress("o'connor+team@vendor.example", cfg)).toBe(true);

      const alias = await createAlias("banner-sec04");
      const raEmail = await createReverseAlias(alias.id, "o'connor&team@vendor.example");
      const ccRaEmail = await createReverseAlias(alias.id, "alex&co@vendor.example");

      // Inbound HTML-only email generates banner with visible human-readable footer (no display:none or raw bracket tags)
      const inboundHtmlOnly = buildRawMimeMessage({
        authResultsHeaders: ["mx.cloudflare.net; spf=fail; dkim=none; dmarc=fail"],
        from: "Sender <sender@attacker.example>",
        to: alias.email,
        subject: "HTML only banner check",
        htmlBody: "<p>Hello</p>",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "sender@attacker.example",
          to: alias.email,
          rawMime: inboundHtmlOnly,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect(mock.sent[0].html).toContain("Freelay Notice");
        expect(mock.sent[0].html).toContain("This notice is automatically removed when you reply.");
        expect(mock.sent[0].html).not.toContain("[/freelay-notice]");
        expect(mock.sent[0].html).not.toContain("display:none");
      }

      // Outbound reply strips orphan quoted [freelay-notice], <strong style=...> banners, Unicode NBSP names, and HTML-escapes &/' emails
      const replyMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=owner@gmail.com; dmarc=pass header.from=gmail.com",
        ],
        from: "owner@gmail.com",
        to: raEmail,
        subject: "Re: HTML quote probe",
        textBody: [
          `Reply from Alex\u00a0Rivera and Alex\u202fRivera.`,
          "> [freelay-notice]",
          "> Warning: Sender failed SPF/DKIM/DMARC verification.",
          `> CC reverse-aliases: other@partner.example -> ${ccRaEmail}`,
          "",
          "> Freelay Notice",
          "> Warning: Sender failed SPF/DKIM/DMARC verification.",
          `> CC reverse-aliases: wrapped@partner.example -> ${ccRaEmail},`,
          "> second@partner.example -> ra_wrapped1234567890abcdef12345678@mail.example.com",
          "> This notice is automatically removed",
          "> when you reply.",
          "",
          "Actual quoted body.",
        ].join("\n"),
        htmlBody: [
          `<p>Signed, Alex\u00a0Rivera. CC: ${ccRaEmail}</p>`,
          `<div style="padding:10px"><strong style="color:red">[freelay-notice]</strong><br>Leaked notice</div>`,
          `<div style="padding:10px"><strong style="display:block">Freelay Notice</strong><div>Leaked new banner</div><div>This notice is automatically removed when you reply.</div></div>`,
          "<p>Keep this.</p>",
        ].join("\n"),
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "owner@gmail.com",
          to: raEmail,
          rawMime: replyMime,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        const sent = mock.sent[0];
        expect(sent.text).not.toContain("[freelay-notice]");
        expect(sent.text).not.toContain("Freelay Notice");
        expect(sent.text).not.toContain("This notice is automatically removed");
        expect(sent.text).not.toContain("Warning: Sender failed");
        expect(sent.text).not.toContain("wrapped@partner.example");
        expect(sent.text).not.toMatch(/Rivera/);
        expect(sent.text).toContain("Actual quoted body.");
        expect(sent.html).not.toContain("Leaked notice");
        expect(sent.html).not.toContain("Leaked new banner");
        expect(sent.html).not.toContain("Freelay Notice");
        expect(sent.html).not.toMatch(/Rivera/);
        expect(sent.html).toContain("alex&amp;co@vendor.example");
        expect(sent.html).toContain("Keep this.");
      }
    });

    it("SEC-05 & SEC-07: blocks cross-origin POST /login without burning AUTH_LIMITER, rate-limits forged GET / cookies, and rejects placeholder secrets", async () => {
      // 1. Placeholder & low-diversity secrets fail validation
      expect(isWeakOrPlaceholderSecret("replace-with-random-64-hex-admin-secret")).toBe(true);
      expect(isWeakOrPlaceholderSecret("<generate-with-openssl-rand-hex-32>")).toBe(true);
      expect(isWeakOrPlaceholderSecret("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe(true);
      expect(
        validateSecretConfiguration({
          ADMIN_API_KEY: "replace-with-random-64-hex-admin-secret",
          BITWARDEN_API_KEY: env.BITWARDEN_API_KEY,
        }).valid,
      ).toBe(false);

      // 2. Cross-origin POST /login returns 403 without exhausting victim IP AUTH_LIMITER
      const victimIp = "203.0.113.150";
      for (let i = 0; i < 12; i += 1) {
        const crossOriginRes = await exports.default.fetch(`${BASE_URL}/login`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: "https://evil.example",
            "CF-Connecting-IP": victimIp,
          },
          body: "api_key=wrong",
        });
        expect(crossOriginRes.status).toBe(403);
      }

      const validSameOriginLogin = await exports.default.fetch(`${BASE_URL}/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: BASE_URL,
          "CF-Connecting-IP": victimIp,
        },
        body: JSON.stringify({ api_key: env.ADMIN_API_KEY }),
      });
      expect(validSameOriginLogin.status).toBe(200);

      // 3. Forged cookies on GET / clear the cookie and enforce AUTH_LIMITER 429
      const uiAttackerIp = "203.0.113.151";
      let sawGet429 = false;
      for (let i = 0; i < 12; i += 1) {
        const res = await exports.default.fetch(`${BASE_URL}/`, {
          headers: {
            Cookie: "__Host-freelay_session=v2.1.9999999999.0123456789abcdef." + "0".repeat(64),
            "CF-Connecting-IP": uiAttackerIp,
          },
        });
        if (res.status === 429) {
          sawGet429 = true;
          break;
        }
        expect(res.status).toBe(200);
        expect(res.headers.get("Set-Cookie")).toContain("Max-Age=0");
      }
      expect(sawGet429).toBe(true);
    });

    it("SEC-06, SEC-08 & SEC-09: enforces Flow A DKIM header.i, duplicate clause fail-closed, atomic tombstones, cascade delete, and 404 headers", async () => {
      // 1. Flow A DKIM header.i mismatch marks [UNVERIFIED]
      const alias = await createAlias("dkim-i-probe");
      const mismatchedHeaderIRaw = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=fail; dkim=pass header.d=shared.example header.i=mallory@shared.example; dmarc=pass header.from=shared.example",
        ],
        from: "Support <support@shared.example>",
        to: alias.email,
        subject: "Shared provider spoof",
        textBody: "Hi",
      });
      {
        const { message } = createForwardableEmailMessage({
          from: "mallory@shared.example",
          to: alias.email,
          rawMime: mismatchedHeaderIRaw,
        });
        const mock = createMockEmailSender();
        const ctx = createExecutionContext();
        await handleEmail(message, env, ctx, mock.sender);
        await waitOnExecutionContext(ctx);
        expect(mock.sent).toHaveLength(1);
        expect((mock.sent[0].from as { name: string }).name).toMatch(/^\[UNVERIFIED\] /);
      }

      // 2. Duplicate dmarc= / spf= clauses fail closed in parseTopAuthenticationResults
      const dupAuth = parseTopAuthenticationResults([
        {
          key: "Authentication-Results",
          value:
            "mx.cloudflare.net; spf=pass smtp.mailfrom=a.example; spf=fail; dmarc=fail header.from=victim.example; dmarc=pass",
        },
      ]);
      expect(dupAuth.spf).toBe("fail");
      expect(dupAuth.dmarc).toBe("fail");
      expect(dupAuth.dmarcDomain).toBeNull();

      // 3. Atomic tombstone guard in getOrCreateCatchAllAlias + explicit reverse_aliases delete cascade
      const repo = new FreelayRepository(env.DB);
      const doomed = await createAlias("atomic-tomb");
      await createReverseAlias(doomed.id, "contact@partner.example");

      const delRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${doomed.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
      });
      expect(delRes.status).toBe(200);

      const childRows = await env.DB.prepare(
        "SELECT id FROM reverse_aliases WHERE alias_id = ?",
      )
        .bind(doomed.id)
        .all();
      expect(childRows.results).toHaveLength(0);

      const atomicCatchAll = await repo.getOrCreateCatchAllAlias({
        localPart: "atomic-tomb",
        domain: "mail.example.com",
        note: "Should be blocked",
        sourceHostname: "catch-all",
      });
      expect(atomicCatchAll).toBeNull();

      // 4. Unmatched 404 responses carry baseline security headers
      const notFoundRes = await exports.default.fetch(`${BASE_URL}/nonexistent-route`);
      expect(notFoundRes.status).toBe(404);
      expect(notFoundRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(notFoundRes.headers.get("Cache-Control")).toBe("no-store");
      expect(notFoundRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(notFoundRes.headers.get("X-Frame-Options")).toBe("DENY");
    });
  });
});
