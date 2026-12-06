import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { handleEmail } from "../src/services/email-router";
import {
  buildGmailReplyFixture,
  buildRawMimeMessage,
  createForwardableEmailMessage,
  createMockEmailSender,
} from "./fixtures/mime-messages";

const BASE_URL = "https://freelay.example.com";

async function setupAliasAndReverseAlias(
  localPart: string,
  recipientEmail: string,
): Promise<{ aliasId: string; aliasEmail: string; reverseAliasEmail: string }> {
  const createRes = await exports.default.fetch(`${BASE_URL}/api/manage/aliases`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ local_part: localPart, note: "Outbound test" }),
  });
  expect(createRes.status).toBe(201);
  const { alias } = (await createRes.json()) as {
    alias: { id: string; email: string };
  };

  const raRes = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.ADMIN_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      alias_id: alias.id,
      recipient_email: recipientEmail,
    }),
  });
  expect(raRes.status).toBe(200);
  const raJson = (await raRes.json()) as { reverse_alias: string };

  return {
    aliasId: alias.id,
    aliasEmail: alias.email,
    reverseAliasEmail: raJson.reverse_alias,
  };
}

describe("Flow B: Outbound reply & cold send (OWNER_EMAIL -> ra_<token> -> External)", () => {
  it("rejects spoofed, unaligned, forged-header, and RFC 5322 comment-injected Authentication-Results", async () => {
    const { aliasEmail, reverseAliasEmail } = await setupAliasAndReverseAlias(
      "security",
      "support@vendor.example.org",
    );

    const invalidAuthCases: Array<{ name: string; authHeaders: string[] }> = [
      {
        name: "missing Authentication-Results",
        authHeaders: [],
      },
      {
        name: "non-mx.cloudflare.net authserv-id",
        authHeaders: [
          "mx.attacker.example; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
      },
      {
        name: "dmarc=fail",
        authHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=fail",
        ],
      },
      {
        name: "unaligned dkim domain (evilgmail.com)",
        authHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=evilgmail.com; dmarc=pass",
        ],
      },
      {
        name: "forged downstream Authentication-Results below failing mx.cloudflare.net",
        authHeaders: [
          "mx.cloudflare.net; spf=fail; dkim=fail header.d=gmail.com; dmarc=fail",
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
      },
      {
        name: "forged topmost non-cloudflare header hiding real header",
        authHeaders: [
          "mail.fake-relay.example; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
        ],
      },
      {
        name: "RFC 5322 comment injection inside dkim=fail (...)",
        authHeaders: [
          "mx.cloudflare.net; dkim=fail (dkim=pass header.d=gmail.com); dmarc=pass",
        ],
      },
      {
        name: "nested escaped RFC 5322 comment injection",
        authHeaders: [
          "mx.cloudflare.net; dkim=fail (outer \\) (dkim=pass header.d=gmail.com)); dmarc=pass",
        ],
      },
    ];

    for (const testCase of invalidAuthCases) {
      const rawMime = buildGmailReplyFixture({
        fromHeader: "Alex Rivera <owner@gmail.com>",
        reverseAliasEmail,
        authResultsHeaders: testCase.authHeaders,
        aliasEmail,
      });

      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: reverseAliasEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();

      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);

      expect(rejectReasons, testCase.name).toEqual(["Unauthorized sender"]);
      expect(mock.sent, testCase.name).toHaveLength(0);
      expect(forwards, testCase.name).toEqual([]);
    }
  });

  it("rejects envelope sender mismatch, MIME From mismatch, unknown ra_ token, and >15 MB without forwarding", async () => {
    const { aliasEmail, reverseAliasEmail } = await setupAliasAndReverseAlias(
      "guard",
      "support@vendor.example.org",
    );

    const validAuth = [
      "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
    ];

    // 1. Envelope sender mismatch
    {
      const rawMime = buildGmailReplyFixture({
        fromHeader: "owner@gmail.com",
        reverseAliasEmail,
        authResultsHeaders: validAuth,
        aliasEmail,
      });
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "imposter@evil.example",
        to: reverseAliasEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Unauthorized sender"]);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
    }

    // 2. MIME From mismatch
    {
      const rawMime = buildGmailReplyFixture({
        fromHeader: "Spoofed Header <imposter@evil.example>",
        reverseAliasEmail,
        authResultsHeaders: validAuth,
        aliasEmail,
      });
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: reverseAliasEmail,
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Unauthorized sender"]);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
    }

    // 3. Unknown ra_<token>
    {
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: "ra_00000000000000000000000000000000@mail.example.com",
        rawMime: "Subject: Hi\r\n\r\nBody",
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Invalid reverse alias"]);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
    }

    // 4. >15 MB rawSize limit rejects cleanly without forwarding
    {
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: reverseAliasEmail,
        rawMime: "Subject: Too big\r\n\r\nBody",
        rawSize: 15_728_641,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Message exceeds 15 MB relay limit"]);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
    }
  });

  it("accepts canonical Gmail variants (o.w.n.e.r+tag@googlemail.com), scrubs PII/banners/ra_/Gmail IDs, and sends 1-to-1", async () => {
    const { aliasId, aliasEmail, reverseAliasEmail } = await setupAliasAndReverseAlias(
      "bank",
      "support@vendor.example.org",
    );

    // Create secondary reverse-alias to test secondary ra_ token resolution in quoted bodies
    const secondaryRaRes = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        alias_id: aliasId,
        recipient_email: "cc-partner@vendor.example.org",
      }),
    });
    expect(secondaryRaRes.status).toBe(200);
    const { reverse_alias: secondaryRaEmail } = (await secondaryRaRes.json()) as {
      reverse_alias: string;
    };

    // Mute alias to verify outbound sending STILL works on disabled aliases
    await exports.default.fetch(`${BASE_URL}/api/manage/aliases/${aliasId}`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ enabled: false }),
    });

    const rawMime = buildGmailReplyFixture({
      fromHeader: "Alex Rivera <o.w.n.e.r+tag@googlemail.com>",
      reverseAliasEmail,
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=googlemail.com; dmarc=pass header.from=googlemail.com",
      ],
      aliasEmail,
      secondaryReverseAliasEmail: secondaryRaEmail,
    });

    const { message, rejectReasons, forwards } = createForwardableEmailMessage({
      from: "o.w.n.e.r+tag@googlemail.com",
      to: reverseAliasEmail,
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(forwards).toEqual([]);
    expect(mock.sent).toHaveLength(1);

    const sent = mock.sent[0];
    expect(sent.from).toBe("bank@mail.example.com");
    expect(sent.to).toBe("support@vendor.example.org");
    expect(sent.subject).toBe("Re: Your Invoice #2026-01");

    // Deep text scrubbing checks
    const text = sent.text ?? "";
    expect(text).not.toMatch(/owner|o\.w\.n\.e\.r|googlemail\.com/i);
    expect(text).not.toMatch(/Alex Rivera|\bAlex\b/i);
    expect(text).not.toContain("[freelay-notice]");
    expect(text).not.toContain("[/freelay-notice]");
    expect(text).not.toMatch(/ra_[a-z0-9]+@mail\.example\.com/i);
    expect(text).not.toContain("[via bank]");
    expect(text).toContain("bank@mail.example.com");
    expect(text).toContain("support@vendor.example.org");
    expect(text).toContain("cc-partner@vendor.example.org");

    // Deep HTML scrubbing checks
    const html = sent.html ?? "";
    expect(html).not.toMatch(/owner|o\.w\.n\.e\.r|googlemail\.com/i);
    expect(html).not.toMatch(/Alex Rivera|\bAlex\b/i);
    expect(html).not.toContain("data-freelay-banner");
    expect(html).not.toMatch(/ra_[a-z0-9]+@mail\.example\.com/i);
    expect(html).not.toContain("[via bank]");
    expect(html).not.toContain(`via ${aliasEmail}`);
    expect(html).toContain(`mailto:${aliasEmail}`);
    expect(html).toContain("mailto:cc-partner@vendor.example.org");

    // Header scrubbing checks: Gmail Message-ID stripped, external IDs preserved, X-Relay-Processed set
    const headers = sent.headers ?? {};
    expect(headers["X-Relay-Processed"]).toBe("outbound");
    expect(headers["In-Reply-To"]).toBe("<invoice-2026-01@vendor.example.org>");
    expect(headers["References"]).toBe(
      "<thread-root@vendor.example.org> <invoice-2026-01@vendor.example.org>",
    );
    expect(headers["References"]).not.toContain("mail.gmail.com");
    expect(headers["Received"]).toBeUndefined();
    expect(headers["DKIM-Signature"]).toBeUndefined();
    expect(headers["ARC-Seal"]).toBeUndefined();
    expect(headers["X-Google-DKIM-Signature"]).toBeUndefined();

    // Verify D1 outbound telemetry updated
    const aliasRow = await env.DB.prepare(
      "SELECT outbound_count, last_used_at FROM aliases WHERE id = ?",
    )
      .bind(aliasId)
      .first<{ outbound_count: number; last_used_at: string | null }>();
    expect(aliasRow?.outbound_count).toBe(1);
    expect(aliasRow?.last_used_at).not.toBeNull();
  });

  it("omits In-Reply-To and References when only @mail.gmail.com and internal Message-IDs exist", async () => {
    const { reverseAliasEmail } = await setupAliasAndReverseAlias(
      "threads",
      "contact@partner.example",
    );

    const rawMime = buildRawMimeMessage({
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
      ],
      from: "owner@gmail.com",
      to: reverseAliasEmail,
      subject: "Fresh thread",
      inReplyTo: "<internal-1@mail.gmail.com>",
      references: "<internal-1@mail.gmail.com> <internal-2@mail.example.com>",
      textBody: "Hello there",
    });

    const { message, rejectReasons } = createForwardableEmailMessage({
      from: "owner@gmail.com",
      to: reverseAliasEmail,
      rawMime,
    });
    const mock = createMockEmailSender();
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(rejectReasons).toEqual([]);
    expect(mock.sent).toHaveLength(1);
    expect(mock.sent[0].headers?.["In-Reply-To"]).toBeUndefined();
    expect(mock.sent[0].headers?.["References"]).toBeUndefined();
    expect(mock.sent[0].headers?.["X-Relay-Processed"]).toBe("outbound");
  });

  it("calls message.setReject('Outbound relay delivery failed') and never message.forward() when EmailSender throws", async () => {
    const { aliasEmail, reverseAliasEmail } = await setupAliasAndReverseAlias(
      "bouncecheck",
      "suppressed@vendor.example.org",
    );

    const rawMime = buildGmailReplyFixture({
      fromHeader: "owner@gmail.com",
      reverseAliasEmail,
      authResultsHeaders: [
        "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass",
      ],
      aliasEmail,
    });

    const { message, rejectReasons, forwards } = createForwardableEmailMessage({
      from: "owner@gmail.com",
      to: reverseAliasEmail,
      rawMime,
    });
    const mock = createMockEmailSender(() => {
      throw new Error("E_RECIPIENT_SUPPRESSED");
    });
    const ctx = createExecutionContext();

    await handleEmail(message, env, ctx, mock.sender);
    await waitOnExecutionContext(ctx);

    expect(mock.sent).toHaveLength(1);
    expect(forwards).toEqual([]);
    expect(rejectReasons).toEqual(["Outbound relay delivery failed"]);
  });
});
