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

    // 3. Authenticated owner targeting unknown ra_<token> -> Invalid reverse alias
    {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: validAuth,
        from: "owner@gmail.com",
        to: "ra_00000000000000000000000000000000@mail.example.com",
        subject: "Hi",
        textBody: "Body",
      });
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: "ra_00000000000000000000000000000000@mail.example.com",
        rawMime,
      });
      const mock = createMockEmailSender();
      const ctx = createExecutionContext();
      await handleEmail(message, env, ctx, mock.sender);
      await waitOnExecutionContext(ctx);
      expect(rejectReasons).toEqual(["Invalid reverse alias"]);
      expect(mock.sent).toHaveLength(0);
      expect(forwards).toEqual([]);
    }

    // 4. Authenticated owner >15 MB rawSize limit rejects cleanly without forwarding
    {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: validAuth,
        from: "owner@gmail.com",
        to: reverseAliasEmail,
        subject: "Too big",
        textBody: "Body",
      });
      const { message, rejectReasons, forwards } = createForwardableEmailMessage({
        from: "owner@gmail.com",
        to: reverseAliasEmail,
        rawMime,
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

    // 5. Zero-oracle: unauthenticated MAIL FROM: owner@gmail.com probes (unknown ra_, known ra_, >15 MB) all get "Unauthorized sender"
    for (const probe of [
      {
        name: "unauthenticated unknown ra_",
        to: "ra_00000000000000000000000000000000@mail.example.com",
        rawSize: undefined,
      },
      {
        name: "unauthenticated known ra_",
        to: reverseAliasEmail,
        rawSize: undefined,
      },
      {
        name: "unauthenticated >15 MB known ra_",
        to: reverseAliasEmail,
        rawSize: 15_728_641,
      },
      {
        name: "unauthenticated >15 MB unknown ra_",
        to: "ra_00000000000000000000000000000000@mail.example.com",
        rawSize: 15_728_641,
      },
    ]) {
      const rawMime = buildRawMimeMessage({
        authResultsHeaders: [],
        from: "owner@gmail.com",
        to: probe.to,
        subject: "Probe",
        textBody: "Body",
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
      expect(rejectReasons, probe.name).toEqual(["Unauthorized sender"]);
      expect(mock.sent, probe.name).toHaveLength(0);
      expect(forwards, probe.name).toEqual([]);
    }

    // 6. DKIM header.i with mismatched local-part (anotheruser@gmail.com) is rejected
    {
      const rawMime = buildGmailReplyFixture({
        fromHeader: "owner@gmail.com",
        reverseAliasEmail,
        authResultsHeaders: [
          "mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com header.i=otheruser@gmail.com; dmarc=pass header.from=gmail.com",
        ],
        aliasEmail,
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
      expect(rejectReasons).toEqual(["Unauthorized sender"]);
      expect(mock.sent).toHaveLength(0);
    }

    // 7. Single-header multi-mailbox From (owner@gmail.com, attacker@evil.example) is rejected
    {
      const rawMime = buildGmailReplyFixture({
        fromHeader: "owner@gmail.com, attacker@evil.example",
        reverseAliasEmail,
        authResultsHeaders: validAuth,
        aliasEmail,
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
      expect(rejectReasons).toEqual(["Unauthorized sender"]);
      expect(mock.sent).toHaveLength(0);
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

  it("strips Gmail data-*-stripped banners and scrubs Subject, .ics attachments, %2B/%40 links, and wrapped OWNER_REDACT_NAMES", async () => {
    const { aliasId, aliasEmail, reverseAliasEmail } = await setupAliasAndReverseAlias(
      "alex.shop",
      "calendar@partner.example",
    );

    const secondaryRaRes = await exports.default.fetch(`${BASE_URL}/api/manage/reverse-alias`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.ADMIN_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        alias_id: aliasId,
        recipient_email: "guest@partner.example",
      }),
    });
    expect(secondaryRaRes.status).toBe(200);
    const { reverse_alias: secondaryRaEmail } = (await secondaryRaRes.json()) as {
      reverse_alias: string;
    };

    const encodedReverseAlias = reverseAliasEmail.replace("@", "%40");
    const encodedSecondaryRa = secondaryRaEmail.replace("@", "%40");
    const encodedAlias = aliasEmail.replace("@", "%40");

    const icsContent = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "BEGIN:VEVENT",
      "SUMMARY:Sync with Alex Rivera",
      "ORGANIZER;CN=Alex Rivera:mailto:o.w.n.e.r+cal@googlemail.com",
      `ATTENDEE:mailto:${secondaryRaEmail}`,
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const textBody = [
      "Confirmed!",
      `Link: https://partner.example/rsvp?email=owner%2Btag%40gmail.com&ra=${encodedReverseAlias}&cc=${encodedSecondaryRa}`,
      `Keep safe: ${encodedAlias}`,
      "> On Sat, Dec 5, 2026 [UNVERIFIED] Alex",
      "> Rivera [Reply-To: calendar@partner.example] wrote:",
    ].join("\r\n");

    const htmlBody = [
      `<div id="m_98765freelay-banner" style="padding:10px"><div><strong>[freelay-notice]</strong><br>Warning: Leaked banner 1</div></div>`,
      `<div style="padding:10px"><strong>freelay notice:</strong><br>Warning: Leaked banner 2</div>`,
      `<p>Hi from Alex&nbsp;Rivera and Alex&#160;Rivera!</p>`,
      `<p><a href="https://partner.example/u?e=o.w.n.e.r%2B1%40googlemail.com&amp;a=${encodedAlias}">Link</a></p>`,
      `<p>Real content stays.</p>`,
    ].join("\n");

    const boundary = "ics-mixed-boundary-001";
    const altBoundary = "ics-alt-boundary-002";
    const rawMime = [
      "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com",
      "From: Alex Rivera <owner@gmail.com>",
      `To: ${reverseAliasEmail}`,
      `Subject: Re: Meeting for Alex Rivera (owner+cal@gmail.com) via ${secondaryRaEmail}`,
      "Message-ID: <custom-owner-msg@gmail.com>",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      "",
      `--${boundary}`,
      `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
      "",
      `--${altBoundary}`,
      "Content-Type: text/plain; charset=UTF-8",
      "",
      textBody,
      `--${altBoundary}`,
      "Content-Type: text/html; charset=UTF-8",
      "",
      htmlBody,
      `--${altBoundary}--`,
      `--${boundary}`,
      'Content-Type: text/calendar; charset=UTF-8; name="invite.ics"',
      'Content-Disposition: attachment; filename="invite.ics"',
      "",
      icsContent,
      `--${boundary}--`,
      "",
    ].join("\r\n");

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
    const sent = mock.sent[0];

    // Subject scrubbed while preserving alias alex.shop@mail.example.com
    expect(sent.subject).toBe(
      `Re: Meeting for (${aliasEmail}) via guest@partner.example`,
    );
    expect(sent.subject).not.toMatch(/Alex Rivera|owner|ra_/i);

    // Text scrubbed (%2B/%40, wrapped Alex\r\n> Rivera, [UNVERIFIED], [Reply-To:]) while preserving alex.shop%40mail.example.com
    expect(sent.text).not.toMatch(/owner|o\.w\.n\.e\.r|googlemail|Alex Rivera|\[UNVERIFIED\]|\[Reply-To:|ra_/i);
    expect(sent.text).not.toContain("Rivera");
    expect(sent.text).toContain(`email=${encodedAlias}`);
    expect(sent.text).toContain("ra=calendar%40partner.example");
    expect(sent.text).toContain("cc=guest%40partner.example");
    expect(sent.text).toContain(`Keep safe: ${encodedAlias}`);

    // HTML scrubbed (id="m_...freelay-banner", bare <strong>freelay notice:</strong>, &nbsp;/&#160; names, %2B/%40)
    expect(sent.html).not.toContain("Leaked banner 1");
    expect(sent.html).not.toContain("Leaked banner 2");
    expect(sent.html).not.toContain("[freelay-notice]");
    expect(sent.html).not.toMatch(/Alex Rivera|Alex&nbsp;Rivera|Alex&#160;Rivera|owner|o\.w\.n\.e\.r|googlemail/i);
    expect(sent.html).not.toContain("Rivera");
    expect(sent.html).toContain(`e=${encodedAlias}`);
    expect(sent.html).toContain(`a=${encodedAlias}`);
    expect(sent.html).toContain("Real content stays.");

    // .ics attachment scrubbed
    expect(sent.attachments).toHaveLength(1);
    const icsBytes = sent.attachments![0].content as Uint8Array;
    const scrubbedIcs = new TextDecoder().decode(icsBytes);
    expect(scrubbedIcs).not.toMatch(/Alex Rivera|owner|o\.w\.n\.e\.r|googlemail|ra_/i);
    expect(scrubbedIcs).toContain(`mailto:${aliasEmail}`);
    expect(scrubbedIcs).toContain("mailto:guest@partner.example");
  });
});
