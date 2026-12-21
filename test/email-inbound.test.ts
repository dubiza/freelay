import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { adminFetch } from "./admin-helper";
import worker from "../src/index";
import { verifyUnsubscribeToken } from "../src/services/crypto";
import { handleEmail } from "../src/services/email-router";
import {
  buildInboundMultipartFixture,
  buildRawMimeMessage,
  createForwardableEmailMessage,
  createMockEmailSender,
} from "./fixtures/mime-messages";

const BASE_URL = "https://freelay.example.com";

async function createTestAlias(localPart: string, note = "Test alias"): Promise<string> {
  const res = await adminFetch(`${BASE_URL}/api/manage/aliases`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ local_part: localPart, note }),
  });
  expect(res.status).toBe(201);
  const json = (await res.json()) as { alias: { id: string } };
  return json.alias.id;
}

describe("Flow A: Inbound email routing (External -> Alias -> OWNER_EMAIL)", () => {
  it("parses multipart MIME, strips <cid:...> brackets, trims References <= 25, injects HMAC List-Unsubscribe, and updates D1", async () => {
    const aliasId = await createTestAlias("shop", "Vendor billing");
    const aliasEmail = "shop@mail.example.com";

    // Build 30 historical References IDs to verify root + newest 24 trimming (= 25 total with incoming Message-ID).
    const oldRefs = Array.from({ length: 30 }, (_, i) => `<ref-${i}@thread.example.org>`).join(" ");
    const rawMime = buildInboundMultipartFixture({
      aliasEmail,
      references: oldRefs,
      messageId: "<invoice-2026-01@vendor.example.org>",
    });

    const { message, rejectReasons, forwards } = createForwardableEmailMessage({
      from: "billing@vendor.example.org",
      to: aliasEmail,
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(forwards).toEqual([]);
    expect(mock.sent).toHaveLength(1);

    const payload = mock.sent[0];
    expect(payload.to).toBe(env.OWNER_EMAIL);
    expect(payload.subject).toBe("Your Invoice #2026-01");
    expect(typeof payload.from).toBe("object");
    const fromObj = payload.from as { email: string; name: string };
    expect(fromObj.email).toMatch(/^ra_[a-f0-9]{32}@mail\.example\.com$/);
    expect(fromObj.name).toBe("Acme Billing (billing@vendor.example.org via shop)");
    expect(payload.replyTo).toBe(fromObj.email);

    // Check attachments: inline PNG with stripped contentId + PDF attachment
    expect(payload.attachments).toHaveLength(2);
    const inlineImg = payload.attachments?.find((a) => a.disposition === "inline");
    const pdfAtt = payload.attachments?.find((a) => a.disposition === "attachment");
    expect(inlineImg).toBeDefined();
    expect(inlineImg?.type).toBe("image/png");
    expect(inlineImg?.contentId).toBe("logo-123@vendor.example.org");
    expect(inlineImg?.content).toBeInstanceOf(Uint8Array);
    expect(pdfAtt).toBeDefined();
    expect(pdfAtt?.type).toBe("application/pdf");
    expect(pdfAtt?.filename).toBe("invoice.pdf");
    expect(pdfAtt?.contentId).toBeUndefined();

    // Check headers: X-Relay-Processed, trimmed References (25), RFC 8058 List-Unsubscribe without external mailto:
    const headers = payload.headers ?? {};
    expect(headers["X-Relay-Processed"]).toBe("inbound");
    expect(headers["In-Reply-To"]).toBe("<invoice-2026-01@vendor.example.org>");

    const refs = (headers["References"] ?? "").split(/\s+/).filter(Boolean);
    expect(refs).toHaveLength(25);
    expect(refs[0]).toBe("<ref-0@thread.example.org>");
    expect(refs[24]).toBe("<invoice-2026-01@vendor.example.org>");
    expect(refs).not.toContain("<ref-1@thread.example.org>");

    const listUnsub = headers["List-Unsubscribe"] ?? "";
    expect(listUnsub).toMatch(/^<https:\/\/freelay\.example\.com\/api\/unsubscribe\/[^>]+>$/);
    expect(listUnsub).not.toContain("mailto:");
    expect(headers["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");

    const tokenMatch = /\/api\/unsubscribe\/([^>]+)>$/.exec(listUnsub);
    expect(tokenMatch).not.toBeNull();
    const verifiedAliasId = await verifyUnsubscribeToken(env.ADMIN_API_KEY, tokenMatch![1]);
    expect(verifiedAliasId).toBe(aliasId);

    // Check D1 aliases + reverse_aliases state
    const aliasRow = await env.DB.prepare(
      "SELECT inbound_count, outbound_count, last_used_at FROM aliases WHERE id = ?",
    )
      .bind(aliasId)
      .first<{ inbound_count: number; outbound_count: number; last_used_at: string | null }>();
    expect(aliasRow?.inbound_count).toBe(1);
    expect(aliasRow?.outbound_count).toBe(0);
    expect(aliasRow?.last_used_at).not.toBeNull();

    const raRow = await env.DB.prepare(
      "SELECT token, recipient_email, recipient_name FROM reverse_aliases WHERE alias_id = ?",
    )
      .bind(aliasId)
      .first<{ token: string; recipient_email: string; recipient_name: string }>();
    expect(raRow).not.toBeNull();
    expect(fromObj.email).toBe(`ra_${raRow!.token}@mail.example.com`);
    expect(raRow?.recipient_email).toBe("billing@vendor.example.org");
    expect(raRow?.recipient_name).toBe("Acme Billing");
  });

  it("enforces all 3 catch-all modes (disabled, rules, all) and respects blocked_local_parts tombstones and reserved names", async () => {
    const validRaw = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=sender.example; dmarc=pass",
      ],
      from: "Sender <sender@sender.example>",
      to: "unknown@mail.example.com",
      subject: "Catch-all test",
      textBody: "Hello",
    });

    // 1. Mode "disabled": rejects unknown via default worker email() entrypoint as well
    {
      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "sender@sender.example",
        to: "unknown@mail.example.com",
        rawMime: validRaw,
      });
      const ctx = createExecutionContext();
      await worker.email(message, env, ctx);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Address does not exist"]);
    }

    // 2. Mode "rules": create rules `go-*` and `*.vip`, switch mode to "rules"
    const setRulesMode = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "rules" }),
    });
    expect(setRulesMode.status).toBe(200);

    for (const pattern of ["go-*", "*.vip"]) {
      const r = await adminFetch(`${BASE_URL}/api/manage/catch-all/rules`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.ADMIN_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ pattern, note: `Rule ${pattern}` }),
      });
      expect(r.status).toBe(201);
    }

    // Matching `go-airline@mail.example.com` and `member.vip@mail.example.com` auto-create
    for (const [addr, expectedSource] of [
      ["go-airline@mail.example.com", "rule:go-*"],
      ["member.vip@mail.example.com", "rule:*.vip"],
    ] as const) {
      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "sender@sender.example",
        to: addr,
        rawMime: validRaw,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);

      const created = await env.DB.prepare("SELECT source_hostname FROM aliases WHERE email = ?")
        .bind(addr)
        .first<{ source_hostname: string }>();
      expect(created?.source_hostname).toBe(expectedSource);
    }

    // Non-matching `info@mail.example.com` is rejected
    {
      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "sender@sender.example",
        to: "info@mail.example.com",
        rawMime: validRaw,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Address does not exist"]);
      expect(mock.sent).toHaveLength(0);
    }

    // 3. Mode "all": auto-creates valid unknown addresses, still rejects tombstones & reserved names
    const doomedId = await createTestAlias("tombstoned", "Delete me");
    const delRes = await adminFetch(`${BASE_URL}/api/manage/aliases/${doomedId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${env.ADMIN_API_KEY}` },
    });
    expect(delRes.status).toBe(200);

    const setAllMode = await adminFetch(`${BASE_URL}/api/manage/catch-all`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "all" }),
    });
    expect(setAllMode.status).toBe(200);

    // Valid unknown address auto-creates
    {
      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "sender@sender.example",
        to: "anythingnew@mail.example.com",
        rawMime: validRaw,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);
      const created = await env.DB.prepare("SELECT source_hostname FROM aliases WHERE email = ?")
        .bind("anythingnew@mail.example.com")
        .first<{ source_hostname: string }>();
      expect(created?.source_hostname).toBe("catch-all");
    }

    // Tombstoned, reserved, and invalid local-parts are still rejected in "all" mode
    for (const blockedAddr of [
      "tombstoned@mail.example.com",
      "postmaster@mail.example.com",
      "abuse@mail.example.com",
      "bounce-alert@mail.example.com",
      "bad..dots@mail.example.com",
    ]) {
      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "sender@sender.example",
        to: blockedAddr,
        rawMime: validRaw,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Address does not exist"]);
      expect(mock.sent).toHaveLength(0);
    }
  });

  it("prepends [UNVERIFIED] banner when mx.cloudflare.net reports dmarc=fail and discloses mismatched Reply-To", async () => {
    await createTestAlias("bank");

    const rawMime = buildInboundMultipartFixture({
      aliasEmail: "bank@mail.example.com",
      from: "Spoofer <alerts@trustedbank.example>",
      replyTo: "attacker@evil-reply.example",
      authResultsHeaders: [
        "mx.cloudflare.net; spf=fail; dkim=none; dmarc=fail header.from=trustedbank.example",
      ],
    });

    const { message, rejectReasons } = createForwardableEmailMessage({
      from: "bounce@spoofer.example",
      to: "bank@mail.example.com",
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(mock.sent).toHaveLength(1);

    const payload = mock.sent[0];
    const fromObj = payload.from as { email: string; name: string };
    expect(fromObj.name.startsWith("[UNVERIFIED] ")).toBe(true);
    expect(fromObj.name).toContain("[Reply-To: attacker@evil-reply.example]");

    expect(payload.text).toContain("[freelay-notice]");
    expect(payload.text).toContain("Warning: Sender failed SPF/DKIM/DMARC verification.");
    expect(payload.text).toContain("Reply-To differs from From: attacker@evil-reply.example");
    expect(payload.text).toContain("[/freelay-notice]");

    expect(payload.html).toContain('id="freelay-banner"');
    expect(payload.html).toContain('data-freelay-banner="1"');
    expect(payload.html).toContain("Freelay Notice");
    expect(payload.html).toContain("Warning: Sender failed SPF/DKIM/DMARC verification.");
    expect(payload.html).toContain("Reply-To differs from From: attacker@evil-reply.example");
    expect(payload.html).toContain("This notice is automatically removed when you reply.");
    expect(payload.html).not.toContain("[/freelay-notice]");

    // Reverse alias must map to the Reply-To target so replies follow disclosure
    const raRow = await env.DB.prepare("SELECT recipient_email FROM reverse_aliases WHERE recipient_email = ?")
      .bind("attacker@evil-reply.example")
      .first<{ recipient_email: string }>();
    expect(raRow?.recipient_email).toBe("attacker@evil-reply.example");
  });

  it("never stores internal Reply-To (OWNER_EMAIL or @ALIAS_DOMAIN) in reverse_aliases", async () => {
    const aliasId = await createTestAlias("internaltest");

    for (const internalAddr of [
      "o.w.n.e.r+tag@googlemail.com",
      "another@mail.example.com",
    ]) {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=vendor.example; dmarc=pass",
        ],
        from: "Vendor <hello@vendor.example>",
        replyTo: internalAddr,
        to: "internaltest@mail.example.com",
        subject: "Internal reply-to check",
        textBody: "Body text",
      });

      const { message } = createForwardableEmailMessage({
        from: "hello@vendor.example",
        to: "internaltest@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(mock.sent).toHaveLength(1);
      const sent = mock.sent[0];
      expect((sent.from as { email: string }).email).toBe("noreply@mail.example.com");
      expect(sent.replyTo).toBeUndefined();
    }

    const rows = await env.DB.prepare("SELECT * FROM reverse_aliases WHERE alias_id = ?")
      .bind(aliasId)
      .all();
    expect(rows.results).toHaveLength(0);
  });

  it("pre-creates reverse_aliases for external CC recipients while excluding internal addresses", async () => {
    const aliasId = await createTestAlias("project");

    const rawMime = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=partner.example; dmarc=pass",
      ],
      from: "Lead <lead@partner.example>",
      to: "project@mail.example.com",
      cc: "Colleague <cc1@partner.example>, Owner Leak <owner+cc@gmail.com>, Alias Loop <loop@mail.example.com>",
      subject: "Project thread",
      textBody: "Thread update",
      htmlBody: "<p>Thread update</p>",
    });

    const { message } = createForwardableEmailMessage({
      from: "lead@partner.example",
      to: "project@mail.example.com",
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(mock.sent).toHaveLength(1);
    const sent = mock.sent[0];

    const raRows = await env.DB.prepare(
      "SELECT token, recipient_email FROM reverse_aliases WHERE alias_id = ? ORDER BY recipient_email ASC",
    )
      .bind(aliasId)
      .all<{ token: string; recipient_email: string }>();

    expect(raRows.results.map((r) => r.recipient_email)).toEqual([
      "cc1@partner.example",
      "lead@partner.example",
    ]);

    const ccToken = raRows.results.find((r) => r.recipient_email === "cc1@partner.example")!.token;
    const ccRaEmail = `ra_${ccToken}@mail.example.com`;
    expect(sent.headers?.["X-Original-Cc"]).toContain(`cc1@partner.example (${ccRaEmail})`);
    expect(sent.text).toContain(`CC reverse-aliases: cc1@partner.example -> ${ccRaEmail}`);
    expect(sent.html).toContain(ccRaEmail);
  });

  it("fails closed by default on >15 MB / send failures, retries body-only on attachment error, and dispatches threaded warnings when ALLOW_RAW_FORWARD_FALLBACK=true", async () => {
    await createTestAlias("heavy");
    const fallbackEnv = { ...env, ALLOW_RAW_FORWARD_FALLBACK: "true" } as unknown as Env;

    // 1. Default ALLOW_RAW_FORWARD_FALLBACK=false rejects >15 MB without calling message.forward()
    {
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "sender@vendor.example",
        to: "heavy@mail.example.com",
        rawMime: "Subject: Huge file\r\n\r\nPlaceholder",
        rawSize: 15_728_641,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(forwards).toEqual([]);
      expect(mock.sent).toEqual([]);
      expect(rejectReasons).toEqual(["Message exceeds 15 MB relay limit"]);
    }

    // 2. Opt-in ALLOW_RAW_FORWARD_FALLBACK=true forwards >15 MB and threads [freelay Security Warning]
    {
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "sender@vendor.example",
        to: "heavy@mail.example.com",
        headers: { "Message-ID": "<huge-inbound-1@vendor.example>" },
        rawMime: "Subject: Huge file\r\n\r\nPlaceholder",
        rawSize: 15_728_641,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, fallbackEnv, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(forwards).toHaveLength(1);
      expect(forwards[0].rcptTo).toBe(env.OWNER_EMAIL);
      expect(forwards[0].headers?.get("X-Relay-Fallback")).toBe("size-limit");
      expect(forwards[0].headers?.get("X-Relay-Alias")).toBe("heavy@mail.example.com");

      expect(mock.sent).toHaveLength(1);
      expect(mock.sent[0].to).toBe(env.OWNER_EMAIL);
      expect(mock.sent[0].subject).toBe(
        "[freelay Security Warning] Raw email forwarded directly to heavy@mail.example.com",
      );
      expect(mock.sent[0].headers?.["X-Relay-Processed"]).toBe("inbound");
      expect(mock.sent[0].headers?.["In-Reply-To"]).toBe("<huge-inbound-1@vendor.example>");
      expect(mock.sent[0].headers?.["References"]).toBe("<huge-inbound-1@vendor.example>");
      expect(mock.sent[0].text).toContain("do NOT click Reply or Unsubscribe");
    }

    // 3. Attachment-only send error retries body-only with ra_ intact (no raw forward needed)
    {
      const rawMime = buildInboundMultipartFixture({
        aliasEmail: "heavy@mail.example.com",
      });
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "billing@vendor.example.org",
        to: "heavy@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender((payload) => {
        if (payload.attachments && payload.attachments.length > 0) {
          throw new Error("Simulated attachment rejection");
        }
      });
      const ctx = createExecutionContext();

      await handleEmail(message, fallbackEnv, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(forwards).toEqual([]);
      expect(mock.sent).toHaveLength(2);
      expect(mock.sent[1].attachments).toBeUndefined();
      expect(mock.sent[1].replyTo).toMatch(/^ra_[a-f0-9]{32}@mail\.example\.com$/);
      expect(mock.sent[1].text).toContain("2 attachment(s) could not be relayed and were omitted.");
    }

    // 4. Total EmailSender failure with ALLOW_RAW_FORWARD_FALLBACK=true falls back and dispatches threaded warning
    {
      const rawMime = buildInboundMultipartFixture({
        aliasEmail: "heavy@mail.example.com",
        messageId: "<send-err-1@vendor.example.org>",
      });
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "billing@vendor.example.org",
        to: "heavy@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender((payload) => {
        if (!payload.subject.startsWith("[freelay Security Warning]")) {
          throw new Error("Simulated send failure");
        }
      });
      const ctx = createExecutionContext();

      await handleEmail(message, fallbackEnv, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(forwards).toHaveLength(1);
      expect(forwards[0].rcptTo).toBe(env.OWNER_EMAIL);
      expect(forwards[0].headers?.get("X-Relay-Fallback")).toBe("send-error");
      expect(forwards[0].headers?.get("X-Relay-Alias")).toBe("heavy@mail.example.com");

      const warning = mock.sent.find((s) =>
        s.subject.startsWith("[freelay Security Warning]"),
      );
      expect(warning).toBeDefined();
      expect(warning?.headers?.["In-Reply-To"]).toBe("<send-err-1@vendor.example.org>");
    }
  });

  it("silently drops disabled aliases and messages carrying X-Relay-Processed", async () => {
    const aliasId = await createTestAlias("mutedalias");
    const patchRes = await adminFetch(`${BASE_URL}/api/manage/aliases/${aliasId}`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ enabled: false }),
    });
    expect(patchRes.status).toBe(200);

    const rawMime = buildInboundMultipartFixture({
      aliasEmail: "mutedalias@mail.example.com",
    });

    // Disabled alias -> silent drop (no send, no forward, no reject)
    {
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "billing@vendor.example.org",
        to: "mutedalias@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
      expect(rejectReasons).toEqual([]);
    }

    // X-Relay-Processed loop guard -> silent drop
    await createTestAlias("activealias");
    {
      const { message, forwards, rejectReasons } = createForwardableEmailMessage({
        from: "billing@vendor.example.org",
        to: "activealias@mail.example.com",
        headers: { "X-Relay-Processed": "inbound" },
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
      expect(rejectReasons).toEqual([]);
    }
  });

  it("flags unaligned dmarc=none spoofing as [UNVERIFIED] without CC pre-creation, while trusting aligned dmarc=none", async () => {
    // 1. Unaligned dmarc=none (attacker passes SPF/DKIM on attacker.example while spoofing From: trustedbank.example)
    const unalignedAliasId = await createTestAlias("dmarc-unaligned");
    {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=bounce@attacker.example; dkim=pass header.d=attacker.example; dmarc=none",
        ],
        from: "Bank Alerts <alerts@trustedbank.example>",
        to: "dmarc-unaligned@mail.example.com",
        cc: "spam1@evil.example, spam2@evil.example",
        subject: "Urgent login",
        textBody: "Click here",
        htmlBody: "<p>Click here</p>",
      });

      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "bounce@attacker.example",
        to: "dmarc-unaligned@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);
      const fromObj = mock.sent[0].from as { email: string; name: string };
      expect(fromObj.name.startsWith("[UNVERIFIED] ")).toBe(true);
      expect(mock.sent[0].text).toContain("Warning: Sender failed SPF/DKIM/DMARC verification.");
      expect(mock.sent[0].headers?.["X-Original-Cc"]).toBeUndefined();

      // Verify CC amplification was blocked (only primary From reverse-alias created, not CC targets)
      const ccRows = await env.DB.prepare(
        "SELECT recipient_email FROM reverse_aliases WHERE alias_id = ? ORDER BY recipient_email ASC",
      )
        .bind(unalignedAliasId)
        .all<{ recipient_email: string }>();
      expect(ccRows.results.map((r) => r.recipient_email)).toEqual([
        "alerts@trustedbank.example",
      ]);
    }

    // 2. Aligned dmarc=none (e.g. smallbiz.example has no DMARC record, but SPF smtp.mailfrom aligns)
    const alignedAliasId = await createTestAlias("dmarc-aligned");
    {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass smtp.mailfrom=mailer@smallbiz.example; dkim=none; dmarc=none",
        ],
        from: "Small Biz <billing@smallbiz.example>",
        to: "dmarc-aligned@mail.example.com",
        cc: "accountant@smallbiz.example",
        subject: "Receipt",
        textBody: "Thanks",
      });

      const { message, rejectReasons } = createForwardableEmailMessage({
        from: "mailer@smallbiz.example",
        to: "dmarc-aligned@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons).toEqual([]);
      expect(mock.sent).toHaveLength(1);
      const fromObj = mock.sent[0].from as { email: string; name: string };
      expect(fromObj.name.startsWith("[UNVERIFIED] ")).toBe(false);
      expect(mock.sent[0].headers?.["X-Original-Cc"]).toContain("accountant@smallbiz.example");

      const raRows = await env.DB.prepare(
        "SELECT recipient_email FROM reverse_aliases WHERE alias_id = ? ORDER BY recipient_email ASC",
      )
        .bind(alignedAliasId)
        .all<{ recipient_email: string }>();
      expect(raRows.results.map((r) => r.recipient_email)).toEqual([
        "accountant@smallbiz.example",
        "billing@smallbiz.example",
      ]);
    }
  });

  it("caps inbound attachments at 32 and appends an omission notice banner when exceeded", async () => {
    await createTestAlias("manyfiles");

    const boundary = "cap-boundary-35";
    const parts: string[] = [
      `--${boundary}`,
      "Content-Type: text/plain; charset=UTF-8",
      "",
      "Please see attached files.",
      `--${boundary}`,
      "Content-Type: text/html; charset=UTF-8",
      "",
      "<p>Please see attached files.</p>",
    ];

    for (let i = 1; i <= 35; i++) {
      parts.push(
        `--${boundary}`,
        `Content-Type: text/plain; name="file-${i}.txt"`,
        `Content-Disposition: attachment; filename="file-${i}.txt"`,
        "",
        `content-${i}`,
      );
    }
    parts.push(`--${boundary}--`, "");

    const rawMime = [
      "Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=sender.example; dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example",
      "From: Sender <sender@sender.example>",
      "To: manyfiles@mail.example.com",
      "Subject: 35 attachments",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      "",
      parts.join("\r\n"),
    ].join("\r\n");

    const { message, rejectReasons } = createForwardableEmailMessage({
      from: "sender@sender.example",
      to: "manyfiles@mail.example.com",
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(mock.sent).toHaveLength(1);
    const payload = mock.sent[0];
    expect(payload.attachments).toHaveLength(32);
    expect(payload.text).toContain(
      "Note: 3 additional attachment(s) omitted (32-attachment relay limit).",
    );
    expect(payload.html).toContain(
      "Note: 3 additional attachment(s) omitted (32-attachment relay limit).",
    );
  });

  it("marks single-header multi-mailbox From as [UNVERIFIED] without CC pre-creation", async () => {
    const aliasId = await createTestAlias("multifrom-in");
    const rawMime = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example",
      ],
      from: "Billing <billing@vendor.example>, Attacker <attacker@evil.example>",
      to: "multifrom-in@mail.example.com",
      cc: "cc-victim@evil.example",
      subject: "Multi-mailbox From",
      textBody: "Body",
    });

    const { message, rejectReasons } = createForwardableEmailMessage({
      from: "billing@vendor.example",
      to: "multifrom-in@mail.example.com",
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(mock.sent).toHaveLength(1);
    const fromObj = mock.sent[0].from as { email: string; name: string };
    expect(fromObj.name.startsWith("[UNVERIFIED] ")).toBe(true);
    expect(mock.sent[0].headers?.["X-Original-Cc"]).toBeUndefined();

    const raRows = await env.DB.prepare(
      "SELECT recipient_email FROM reverse_aliases WHERE alias_id = ?",
    )
      .bind(aliasId)
      .all<{ recipient_email: string }>();
    expect(raRows.results.map((r) => r.recipient_email)).toEqual([
      "billing@vendor.example",
    ]);
  });

  it("strips spy pixels, CSS beacons, UTMs, and static redirects by default without polluting [freelay-notice], and records D1 metrics", async () => {
    const aliasId = await createTestAlias("privacy-in", "Newsletter");
    const rawMime = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass smtp.mailfrom=news.example.org; dkim=pass header.d=news.example.org; dmarc=pass header.from=news.example.org",
      ],
      from: "News <digest@news.example.org>",
      to: "privacy-in@mail.example.com",
      subject: "Weekly Digest",
      textBody: "Read more: https://example.org/post?id=9&utm_source=email&fbclid=xyz123",
      htmlBody:
        '<html><head><style>table > tr { color: #222; } .t { background-image: url("https://email.news.example.org/wf/open?upn=tok123"); }</style></head>' +
        '<body><p>Story</p><img src="https://u99.ct.sendgrid.net/wf/open?upn=px1">' +
        '<a href="https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fstory%3Fref%3Dtop%26utm_medium%3Demail%23lead">Read</a></body></html>',
    });

    const { message, rejectReasons } = createForwardableEmailMessage({
      from: "digest@news.example.org",
      to: "privacy-in@mail.example.com",
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(mock.sent).toHaveLength(1);
    const payload = mock.sent[0];
    expect(payload.html).not.toContain("sendgrid.net");
    expect(payload.html).not.toContain("email.news.example.org/wf/open");
    expect(payload.html).toContain("table > tr { color: #222; }");
    expect(payload.html).toContain('href="https://example.org/story?ref=top#lead"');
    expect(payload.html).not.toContain("[freelay-notice]");
    expect(payload.text).toBe("Read more: https://example.org/post?id=9");
    expect(payload.text).not.toContain("[freelay-notice]");
    expect(payload.headers?.["X-Freelay-Trackers-Stripped"]).toBe(
      "pixels=2; params=3; redirects=1",
    );

    const aliasRow = await env.DB.prepare(
      "SELECT pixels_stripped_count, links_cleaned_count FROM aliases WHERE id = ?",
    )
      .bind(aliasId)
      .first<{ pixels_stripped_count: number; links_cleaned_count: number }>();
    expect(aliasRow?.pixels_stripped_count).toBe(2);
    expect(aliasRow?.links_cleaned_count).toBe(2);

    const statsRow = await env.DB.prepare(
      "SELECT emails_cleaned, pixels_stripped, params_stripped, redirects_unwrapped FROM tracker_stats WHERE id = 1",
    ).first<{
      emails_cleaned: number;
      pixels_stripped: number;
      params_stripped: number;
      redirects_unwrapped: number;
    }>();
    expect(statsRow?.emails_cleaned).toBe(1);
    expect(statsRow?.pixels_stripped).toBe(2);
    expect(statsRow?.params_stripped).toBe(3);
    expect(statsRow?.redirects_unwrapped).toBe(1);
  });

  it("honors live tracker protection mode switches (pixels_only and disabled)", async () => {
    await createTestAlias("privacy-modes");
    const htmlBody =
      '<img src="https://u1.ct.sendgrid.net/wf/open?upn=abc">' +
      '<a href="https://example.org/?utm_source=test">Link</a>';
    const textBody = "See https://example.org/?utm_campaign=fall";

    // Switch to pixels_only via management API
    const pixelsOnlyRes = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "pixels_only" }),
    });
    expect(pixelsOnlyRes.status).toBe(200);

    const rawMime = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass smtp.mailfrom=news.example.org; dkim=pass header.d=news.example.org; dmarc=pass header.from=news.example.org",
      ],
      from: "News <digest@news.example.org>",
      to: "privacy-modes@mail.example.com",
      subject: "Mode Test",
      textBody,
      htmlBody,
    });

    const first = createForwardableEmailMessage({
      from: "digest@news.example.org",
      to: "privacy-modes@mail.example.com",
      rawMime,
    });
    const mock1 = createMockEmailSender();
    const ctx1 = createExecutionContext();
    await handleEmail(first.message, env, ctx1, mock1.sender);
    await waitOnExecutionContext(ctx1);

    expect(mock1.sent[0].html).not.toContain("sendgrid.net");
    expect(mock1.sent[0].html).toContain("utm_source=test");
    expect(mock1.sent[0].text).toContain("utm_campaign=fall");
    expect(mock1.sent[0].headers?.["X-Freelay-Trackers-Stripped"]).toBe(
      "pixels=1; params=0; redirects=0",
    );

    // Switch to disabled via management API
    const disabledRes = await adminFetch(`${BASE_URL}/api/manage/tracker-protection`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "disabled" }),
    });
    expect(disabledRes.status).toBe(200);

    const second = createForwardableEmailMessage({
      from: "digest@news.example.org",
      to: "privacy-modes@mail.example.com",
      rawMime,
    });
    const mock2 = createMockEmailSender();
    const ctx2 = createExecutionContext();
    await handleEmail(second.message, env, ctx2, mock2.sender);
    await waitOnExecutionContext(ctx2);

    expect(mock2.sent[0].html).toContain("sendgrid.net");
    expect(mock2.sent[0].html).toContain("utm_source=test");
    expect(mock2.sent[0].text).toContain("utm_campaign=fall");
    expect(mock2.sent[0].headers?.["X-Freelay-Trackers-Stripped"]).toBeUndefined();
  });
});
