import type { EmailSender, OutboundAttachment, SendEmailPayload } from "../types";

/**
 * Production `EmailSender` adapter over Cloudflare's native `SendEmail` binding (`env.EMAIL`).
 *
 * Strips undefined/empty optional properties and normalizes attachment descriptors so payloads
 * conform strictly to `EmailMessageBuilder` / `EmailAttachment` runtime validation.
 */
export class CloudflareEmailSender implements EmailSender {
  private readonly binding: SendEmail;

  /**
   * Creates a new sender wrapping the Worker's `EMAIL` binding.
   */
  constructor(binding: SendEmail) {
    this.binding = binding;
  }

  /**
   * Sends a structured email message through Cloudflare Email Sending.
   *
   * Omits optional keys when undefined or empty and normalizes attachment `contentId` fields
   * because Cloudflare's EmailMessageBuilder rejects unexpected `undefined` or invalid `contentId` shapes.
   */
  async send(payload: SendEmailPayload): Promise<{ messageId: string }> {
    const cleanPayload: EmailMessageBuilder = {
      from: payload.from,
      to: payload.to,
      subject: payload.subject,
    };

    if (
      payload.replyTo !== undefined &&
      (typeof payload.replyTo !== "string" || payload.replyTo.length > 0)
    ) {
      cleanPayload.replyTo = payload.replyTo;
    }

    if (payload.text !== undefined && payload.text.length > 0) {
      cleanPayload.text = payload.text;
    }

    if (payload.html !== undefined && payload.html.length > 0) {
      cleanPayload.html = payload.html;
    }

    if (payload.attachments !== undefined && payload.attachments.length > 0) {
      cleanPayload.attachments = payload.attachments.map(normalizeAttachment);
    }

    if (payload.headers !== undefined && Object.keys(payload.headers).length > 0) {
      cleanPayload.headers = { ...payload.headers };
    }

    const res = await this.binding.send(cleanPayload);
    return { messageId: res?.messageId ?? "" };
  }
}

/**
 * Converts an `OutboundAttachment` into Cloudflare's discriminated `EmailAttachment` union.
 *
 * Cloudflare requires `contentId` (without angle brackets) on `inline` attachments and forbids
 * `contentId` on `attachment` dispositions; inline parts lacking a valid `contentId` fall back
 * to `attachment` so `env.EMAIL.send()` does not reject the message.
 */
function normalizeAttachment(att: OutboundAttachment): EmailAttachment {
  const cleanedContentId = att.contentId?.replace(/^<|>$/g, "").trim();

  if (att.disposition === "inline" && cleanedContentId && cleanedContentId.length > 0) {
    return {
      disposition: "inline",
      contentId: cleanedContentId,
      filename: att.filename,
      type: att.type,
      content: att.content,
    };
  }

  return {
    disposition: "attachment",
    filename: att.filename,
    type: att.type,
    content: att.content,
  };
}
