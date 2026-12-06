import { isOwnerEmail, logStructured, normalizeEmailAddress, parseConfig } from "../config";
import type { BounceQueueHandler } from "../types";
import { CloudflareEmailSender } from "./cloudflare-sender";
import { escapeHtml, sanitizeSubject } from "./email-router";

const HANDLED_EVENT_TYPES = new Set([
  "cf.email.sending.message.bounced",
  "cf.email.sending.message.complained",
]);

/**
 * Processes Cloudflare Email Sending bounce and spam-complaint queue events (Flow C).
 *
 * Delivers concise Delivery Status Notifications to `OWNER_EMAIL` while enforcing a strict
 * loop guard so bounces involving `OWNER_EMAIL` or `bounce-alert@<ALIAS_DOMAIN>` never trigger
 * recursive alert storms.
 */
export const handleBounceQueue: BounceQueueHandler = async (batch, env, _ctx, sender) => {
  const config = parseConfig(env);
  // Prefer OWNER_EMAIL_SENDER when configured because Flow C delivers strictly to OWNER_EMAIL.
  const activeSender =
    sender ?? new CloudflareEmailSender(env.OWNER_EMAIL_SENDER ?? env.EMAIL);
  const bounceAlertAddress = `bounce-alert@${config.aliasDomain}`;

  for (const msg of batch.messages) {
    const event = msg.body;
    if (!event || !HANDLED_EVENT_TYPES.has(event.type)) {
      msg.ack();
      continue;
    }

    const payload = event.payload ?? {};
    const recipient = normalizeEmailAddress(payload.recipient || "");
    const originalSender = normalizeEmailAddress(payload.sender || "");

    // Loop guard: never alert on missing recipients, bounces to OWNER_EMAIL, or alerts from bounce-alert@.
    if (
      !recipient ||
      isOwnerEmail(recipient, config.ownerEmail) ||
      originalSender === bounceAlertAddress
    ) {
      logStructured("warn", "bounce_loop_guard_skipped", {
        type: event.type,
        hasRecipient: Boolean(recipient),
        sender: originalSender,
      });
      msg.ack();
      continue;
    }

    const eventLabel =
      event.type === "cf.email.sending.message.complained"
        ? "Spam Complaint"
        : payload.bounce?.type === "soft"
          ? "Soft Bounce"
          : "Hard Bounce";

    const aliasUsed = payload.sender || "(Unknown)";
    const originalSubject = payload.subject || "(Unknown)";
    const reason =
      payload.bounce?.reason ||
      payload.delivery?.smtpResponse ||
      "Unspecified SMTP failure";
    const smtpStatus = [
      payload.delivery?.smtpStatusCode,
      payload.delivery?.smtpEnhancedStatusCode,
    ]
      .filter((part): part is string => Boolean(part))
      .join(" ");
    const timestamp = event.metadata?.eventTimestamp || new Date().toISOString();

    const textLines = [
      `Event: ${eventLabel}`,
      `Alias Used: ${aliasUsed}`,
      `Failed Recipient: ${recipient}`,
      `Original Subject: ${originalSubject}`,
      `Reason: ${reason}`,
      ...(smtpStatus ? [`SMTP Status: ${smtpStatus}`] : []),
      `Timestamp: ${timestamp}`,
    ];
    const text = textLines.join("\n");

    const html = [
      "<div style=\"font-family:system-ui,-apple-system,sans-serif;line-height:1.5;color:#111\">",
      `<p><strong>freelay Delivery Alert: ${escapeHtml(eventLabel)}</strong></p>`,
      "<ul>",
      `<li><strong>Alias Used:</strong> ${escapeHtml(aliasUsed)}</li>`,
      `<li><strong>Failed Recipient:</strong> ${escapeHtml(recipient)}</li>`,
      `<li><strong>Original Subject:</strong> ${escapeHtml(originalSubject)}</li>`,
      `<li><strong>Reason:</strong> ${escapeHtml(reason)}</li>`,
      ...(smtpStatus
        ? [`<li><strong>SMTP Status:</strong> ${escapeHtml(smtpStatus)}</li>`]
        : []),
      `<li><strong>Timestamp:</strong> ${escapeHtml(timestamp)}</li>`,
      "</ul>",
      "</div>",
    ].join("\n");

    try {
      await activeSender.send({
        from: { email: bounceAlertAddress, name: "freelay Delivery Alert" },
        to: config.ownerEmail,
        subject: sanitizeSubject(`[Delivery Failed] ${recipient}`),
        text,
        html,
        headers: {
          "X-Relay-Processed": "bounce-alert",
        },
      });
      msg.ack();
    } catch (err) {
      logStructured("error", "bounce_alert_send_failed", {
        type: event.type,
        recipient,
        error: err instanceof Error ? err.message : String(err),
      });
      msg.retry();
    }
  }
};
