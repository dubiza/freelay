import type { EmailSender, SendEmailPayload } from "../../src/types";

export interface RecordedForward {
  rcptTo: string;
  headers?: Headers;
}

export interface MockForwardableEmailResult {
  message: ForwardableEmailMessage;
  rejectReasons: string[];
  forwards: RecordedForward[];
  replies: Array<EmailMessage | EmailReplyMessageBuilder>;
}

export interface CreateEmailMessageOptions {
  from: string;
  to: string;
  rawMime: string | Uint8Array;
  headers?: Record<string, string>;
  rawSize?: number;
  canBeForwarded?: boolean;
}

const textEncoder = new TextEncoder();

/**
 * Builds a single-use `ForwardableEmailMessage` mock with spies for `setReject`, `forward`, and `reply`.
 */
export function createForwardableEmailMessage(
  opts: CreateEmailMessageOptions,
): MockForwardableEmailResult {
  const bytes =
    typeof opts.rawMime === "string"
      ? textEncoder.encode(opts.rawMime)
      : opts.rawMime;

  let streamConsumed = false;
  const raw = new ReadableStream<Uint8Array>({
    start(controller) {
      if (streamConsumed) {
        controller.error(new Error("message.raw stream already consumed"));
        return;
      }
      streamConsumed = true;
      controller.enqueue(bytes);
      controller.close();
    },
  });

  const headers = new Headers(opts.headers);
  const rejectReasons: string[] = [];
  const forwards: RecordedForward[] = [];
  const replies: Array<EmailMessage | EmailReplyMessageBuilder> = [];

  const message: ForwardableEmailMessage = {
    from: opts.from,
    to: opts.to,
    raw,
    headers,
    rawSize: opts.rawSize ?? bytes.byteLength,
    canBeForwarded: opts.canBeForwarded ?? true,
    setReject(reason: string): void {
      rejectReasons.push(reason);
    },
    async forward(rcptTo: string, fwdHeaders?: Headers): Promise<EmailSendResult> {
      forwards.push({ rcptTo, headers: fwdHeaders });
      return { messageId: `fwd-${forwards.length}@example.test` };
    },
    async reply(
      replyMsg: EmailMessage | EmailReplyMessageBuilder,
    ): Promise<EmailSendResult> {
      replies.push(replyMsg);
      return { messageId: `reply-${replies.length}@example.test` };
    },
  };

  return { message, rejectReasons, forwards, replies };
}

export interface MockEmailSenderController {
  sender: EmailSender;
  sent: SendEmailPayload[];
}

/**
 * Builds a deterministic `EmailSender` test double that captures payloads or simulates errors.
 */
export function createMockEmailSender(
  onSend?: (payload: SendEmailPayload, index: number) => Promise<{ messageId: string } | void> | { messageId: string } | void,
): MockEmailSenderController {
  const sent: SendEmailPayload[] = [];
  const sender: EmailSender = {
    async send(payload: SendEmailPayload): Promise<{ messageId: string }> {
      sent.push(payload);
      if (onSend) {
        const result = await onSend(payload, sent.length - 1);
        if (result) {
          return result;
        }
      }
      return { messageId: `mock-msg-${sent.length}@mail.example.com` };
    },
  };
  return { sender, sent };
}

/**
 * Encodes UTF-8 text to standard Base64 without relying on Node `Buffer`.
 */
export function toBase64(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export interface BuildRawMimeOptions {
  authResultsHeaders?: string[];
  from: string;
  to: string;
  cc?: string;
  replyTo?: string;
  subject: string;
  messageId?: string;
  inReplyTo?: string;
  references?: string;
  listUnsubscribe?: string;
  extraHeaders?: string[];
  textBody?: string;
  htmlBody?: string;
  inlineImage?: {
    filename: string;
    contentId: string;
    mimeType?: string;
    base64Content?: string;
  };
  pdfAttachment?: {
    filename: string;
    base64Content?: string;
  };
}

/**
 * 1x1 transparent PNG encoded as Base64 for lightweight `<cid:...>` inline image fixtures.
 */
export const SAMPLE_INLINE_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

/**
 * Minimal valid PDF document encoded as Base64 for attachment fixtures.
 */
export const SAMPLE_PDF_BASE64 = toBase64(
  "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n",
);

/**
 * Constructs an RFC 5322 raw MIME message supporting multipart/mixed, multipart/related,
 * multipart/alternative, `<cid:...>` inline images, PDF attachments, and arbitrary top-to-bottom headers.
 */
export function buildRawMimeMessage(opts: BuildRawMimeOptions): string {
  const headers: string[] = [];

  for (const authHeader of opts.authResultsHeaders ?? []) {
    headers.push(`Authentication-Results: ${authHeader}`);
  }

  headers.push(`From: ${opts.from}`);
  headers.push(`To: ${opts.to}`);
  if (opts.cc) {
    headers.push(`Cc: ${opts.cc}`);
  }
  if (opts.replyTo) {
    headers.push(`Reply-To: ${opts.replyTo}`);
  }
  headers.push(`Subject: ${opts.subject}`);
  headers.push(`Date: Sat, 05 Dec 2026 18:00:00 +0000`);
  headers.push(`Message-ID: ${opts.messageId ?? "<msg-1@vendor.example.org>"}`);
  if (opts.inReplyTo) {
    headers.push(`In-Reply-To: ${opts.inReplyTo}`);
  }
  if (opts.references) {
    headers.push(`References: ${opts.references}`);
  }
  if (opts.listUnsubscribe) {
    headers.push(`List-Unsubscribe: ${opts.listUnsubscribe}`);
  }
  for (const line of opts.extraHeaders ?? []) {
    headers.push(line);
  }
  headers.push("MIME-Version: 1.0");

  const hasText = opts.textBody !== undefined;
  const hasHtml = opts.htmlBody !== undefined;
  const hasInline = Boolean(opts.inlineImage);
  const hasPdf = Boolean(opts.pdfAttachment);

  if (!hasInline && !hasPdf) {
    if (hasText && hasHtml) {
      const altBoundary = "alt-boundary-freelay-001";
      headers.push(`Content-Type: multipart/alternative; boundary="${altBoundary}"`);
      const parts = [
        `--${altBoundary}`,
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: 7bit",
        "",
        opts.textBody ?? "",
        `--${altBoundary}`,
        "Content-Type: text/html; charset=UTF-8",
        "Content-Transfer-Encoding: 7bit",
        "",
        opts.htmlBody ?? "",
        `--${altBoundary}--`,
        "",
      ];
      return `${headers.join("\r\n")}\r\n\r\n${parts.join("\r\n")}`;
    }

    if (hasHtml) {
      headers.push("Content-Type: text/html; charset=UTF-8");
      return `${headers.join("\r\n")}\r\n\r\n${opts.htmlBody ?? ""}`;
    }

    headers.push("Content-Type: text/plain; charset=UTF-8");
    return `${headers.join("\r\n")}\r\n\r\n${opts.textBody ?? ""}`;
  }

  const mixedBoundary = "mixed-boundary-freelay-001";
  const relatedBoundary = "related-boundary-freelay-002";
  const altBoundary = "alt-boundary-freelay-003";

  headers.push(`Content-Type: multipart/mixed; boundary="${mixedBoundary}"`);

  const bodyLines: string[] = [];

  if (hasInline) {
    bodyLines.push(`--${mixedBoundary}`);
    bodyLines.push(`Content-Type: multipart/related; boundary="${relatedBoundary}"`);
    bodyLines.push("");
    bodyLines.push(`--${relatedBoundary}`);
    bodyLines.push(`Content-Type: multipart/alternative; boundary="${altBoundary}"`);
    bodyLines.push("");
  } else {
    bodyLines.push(`--${mixedBoundary}`);
    bodyLines.push(`Content-Type: multipart/alternative; boundary="${altBoundary}"`);
    bodyLines.push("");
  }

  if (hasText) {
    bodyLines.push(`--${altBoundary}`);
    bodyLines.push("Content-Type: text/plain; charset=UTF-8");
    bodyLines.push("Content-Transfer-Encoding: 7bit");
    bodyLines.push("");
    bodyLines.push(opts.textBody ?? "");
  }

  if (hasHtml) {
    bodyLines.push(`--${altBoundary}`);
    bodyLines.push("Content-Type: text/html; charset=UTF-8");
    bodyLines.push("Content-Transfer-Encoding: 7bit");
    bodyLines.push("");
    bodyLines.push(opts.htmlBody ?? "");
  }

  bodyLines.push(`--${altBoundary}--`);

  if (opts.inlineImage) {
    bodyLines.push(`--${relatedBoundary}`);
    bodyLines.push(
      `Content-Type: ${opts.inlineImage.mimeType ?? "image/png"}; name="${opts.inlineImage.filename}"`,
    );
    bodyLines.push("Content-Transfer-Encoding: base64");
    bodyLines.push(`Content-ID: ${opts.inlineImage.contentId}`);
    bodyLines.push(
      `Content-Disposition: inline; filename="${opts.inlineImage.filename}"`,
    );
    bodyLines.push("");
    bodyLines.push(opts.inlineImage.base64Content ?? SAMPLE_INLINE_PNG_BASE64);
    bodyLines.push(`--${relatedBoundary}--`);
  }

  if (opts.pdfAttachment) {
    bodyLines.push(`--${mixedBoundary}`);
    bodyLines.push(
      `Content-Type: application/pdf; name="${opts.pdfAttachment.filename}"`,
    );
    bodyLines.push("Content-Transfer-Encoding: base64");
    bodyLines.push(
      `Content-Disposition: attachment; filename="${opts.pdfAttachment.filename}"`,
    );
    bodyLines.push("");
    bodyLines.push(opts.pdfAttachment.base64Content ?? SAMPLE_PDF_BASE64);
  }

  bodyLines.push(`--${mixedBoundary}--`);
  bodyLines.push("");

  return `${headers.join("\r\n")}\r\n\r\n${bodyLines.join("\r\n")}`;
}

/**
 * Sample inbound multipart MIME fixture featuring HTML, plain text, `<cid:...>` inline image,
 * PDF attachment, `List-Unsubscribe: <mailto:...>`, and verified `mx.cloudflare.net` headers.
 */
export function buildInboundMultipartFixture(opts: {
  aliasEmail: string;
  from?: string;
  replyTo?: string;
  cc?: string;
  authResultsHeaders?: string[];
  references?: string;
  messageId?: string;
}): string {
  return buildRawMimeMessage({
    authResultsHeaders: opts.authResultsHeaders ?? [
      "mx.cloudflare.net; spf=pass smtp.mailfrom=vendor.example.org; dkim=pass header.d=vendor.example.org header.i=@vendor.example.org; dmarc=pass header.from=vendor.example.org",
    ],
    from: opts.from ?? "Acme Billing <billing@vendor.example.org>",
    to: opts.aliasEmail,
    cc: opts.cc,
    replyTo: opts.replyTo,
    subject: "Your Invoice #2026-01",
    messageId: opts.messageId ?? "<invoice-2026-01@vendor.example.org>",
    references: opts.references,
    listUnsubscribe: "<mailto:unsub@vendor.example.org?subject=stop>, <https://vendor.example.org/unsub>",
    textBody: "Hello, your invoice is ready. See attached PDF.",
    htmlBody:
      '<p>Hello, your invoice is ready.</p><img src="cid:logo-123@vendor.example.org" alt="Logo">',
    inlineImage: {
      filename: "logo.png",
      contentId: "<logo-123@vendor.example.org>",
    },
    pdfAttachment: {
      filename: "invoice.pdf",
    },
  });
}

/**
 * Sample Gmail reply fixture addressed to `ra_<token>@...` containing quoted banners,
 * `OWNER_EMAIL` variants, `OWNER_REDACT_NAMES`, secondary `ra_` tokens, and `@mail.gmail.com` IDs.
 */
export function buildGmailReplyFixture(opts: {
  fromHeader: string;
  reverseAliasEmail: string;
  authResultsHeaders: string[];
  aliasEmail: string;
  secondaryReverseAliasEmail?: string;
  inReplyTo?: string;
  references?: string;
}): string {
  const secondaryLine = opts.secondaryReverseAliasEmail
    ? `\nCc note: ${opts.secondaryReverseAliasEmail} and mailto:${opts.secondaryReverseAliasEmail}`
    : "";
  const secondaryHtml = opts.secondaryReverseAliasEmail
    ? `<p>Cc: <a href="mailto:${opts.secondaryReverseAliasEmail}">${opts.secondaryReverseAliasEmail}</a></p>`
    : "";

  const textBody = [
    "Thanks for the invoice! Please reach me at o.w.n.e.r+billing@googlemail.com or OWNER@gmail.com.",
    `Regards, Alex Rivera (Alex)`,
    `> [freelay-notice]`,
    `> Warning: Sender failed SPF/DKIM/DMARC verification.`,
    `> CC reverse-aliases: other@partner.example -> ${opts.reverseAliasEmail}`,
    `> [/freelay-notice]`,
    `On Sat, Dec 5, 2026 at 10:00 AM Alex Rivera <${opts.reverseAliasEmail}> [via bank] wrote:`,
    `> Replying to ${opts.reverseAliasEmail}${secondaryLine}`,
  ].join("\n");

  const htmlBody = [
    `<p>Thanks! Reach me at <a href="mailto:o.w.n.e.r+vip@googlemail.com">o.w.n.e.r@gmail.com</a>.</p>`,
    `<p>Best,<br>Alex Rivera (Alex)</p>`,
    `<div data-freelay-banner="1" style="padding:10px"><strong>freelay notice:</strong><br>Internal warning</div>`,
    `<div class="gmail_quote">On Sat, Dec 5, 2026 Alex Rivera &lt;<a href="mailto:${opts.reverseAliasEmail}">${opts.reverseAliasEmail}</a>&gt; [via bank] wrote:`,
    `<blockquote>Previous message via ${opts.aliasEmail}</blockquote>${secondaryHtml}</div>`,
  ].join("\n");

  return buildRawMimeMessage({
    authResultsHeaders: opts.authResultsHeaders,
    from: opts.fromHeader,
    to: opts.reverseAliasEmail,
    subject: "Re: Your Invoice #2026-01",
    messageId: "<CAGmailReply123@mail.gmail.com>",
    inReplyTo: opts.inReplyTo ?? "<invoice-2026-01@vendor.example.org>",
    references:
      opts.references ??
      "<thread-root@vendor.example.org> <CAGmailIntermediate@mail.gmail.com> <invoice-2026-01@vendor.example.org>",
    extraHeaders: [
      "Received: by mail-sor-f41.google.com with SMTP id abc123",
      "DKIM-Signature: v=1; a=rsa-sha256; d=gmail.com; s=20230601; bh=abc; b=xyz",
      "ARC-Seal: i=1; a=rsa-sha256; d=google.com",
      "X-Google-DKIM-Signature: v=1; a=rsa-sha256",
    ],
    textBody,
    htmlBody,
  });
}
