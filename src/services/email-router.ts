import PostalMime, {
  addressParser,
  type Address,
  type Attachment,
  type Email,
  type Mailbox,
} from "postal-mime";
import {
  canonicalizeGmailAddress,
  isOwnerEmail,
  isRoutableExternalAddress,
  logStructured,
  normalizeEmailAddress,
  parseConfig,
  sanitizeHeaderDisplayName,
} from "../config";
import { FreelayRepository } from "../db/repository";
import type {
  AliasRecord,
  AppConfig,
  DkimAuthResult,
  EmailRouteHandler,
  EmailSender,
  OutboundAttachment,
  SendEmailPayload,
  TrackerStripResultStats,
} from "../types";
import { matchesCatchAllPattern, validateLocalPart } from "./alias-generator";
import { isDomainAligned, parseTopAuthenticationResults } from "./auth-headers";
import { CloudflareEmailSender } from "./cloudflare-sender";
import { generateReverseAliasToken, signUnsubscribeToken } from "./crypto";
import { stripEmailTrackers } from "./tracker-stripper";

const DEFAULT_HEADER_BUDGET_BYTES = 16_384;
const MAX_REFERENCES_IDS = 25;
const MAX_CC_PRECREATE = 20;
const MAX_FROM_DISPLAY_NAME_CHARS = 200;
const MAX_OUTBOUND_HEADER_BYTES = 65_536;

/** Maximum length for sanitized email subjects and clamped single-line headers (RFC 5322 line limit). */
export const MAX_SUBJECT_CHARS = 998;

/** Maximum number of MIME attachments forwarded by the relay per message. */
export const MAX_ATTACHMENTS = 32;

const SCRUBBABLE_CALENDAR_VCARD_MIME_TYPES = new Set([
  "text/calendar",
  "application/ics",
  "text/x-vcalendar",
  "text/vcard",
  "text/x-vcard",
  "text/directory",
]);

const SCRUBBABLE_CALENDAR_VCARD_EXT_REGEX = /\.(?:ics|ical|ifb|vcs|vcf|vcard)$/i;
const MIME_TYPE_TOKEN_REGEX = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;
const MAX_EML_DEPTH = 3;
const MAX_ATTACHMENT_FILENAME_CHARS = 255;

const PROTECTED_HEADERS = new Set([
  "x-relay-processed",
  "list-unsubscribe",
  "list-unsubscribe-post",
  "in-reply-to",
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Sanitizes an email subject line by stripping CR/LF/NUL bytes, collapsing whitespace,
 * clamping to `MAX_SUBJECT_CHARS` (998 chars), and falling back to `"(No Subject)"`.
 */
export function sanitizeSubject(raw: string | undefined): string {
  const cleaned = (raw ?? "")
    .replace(/[\r\n\0]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) {
    return "(No Subject)";
  }
  return cleaned.slice(0, MAX_SUBJECT_CHARS);
}

/**
 * Escapes HTML special characters so untrusted email metadata renders safely inside banners and alerts.
 */
export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Appends an optional Message-ID to a `References` header and trims it to at most `maxIds` entries,
 * always preserving the root thread ID (`[0]`) and the newest conversation IDs.
 */
export function trimReferencesHeader(
  references: string | undefined,
  appendMessageId?: string,
  maxIds = MAX_REFERENCES_IDS,
): string | undefined {
  if (maxIds <= 0) {
    return undefined;
  }

  const ids = extractMessageIds(references);
  const seen = new Set<string>(ids);

  if (appendMessageId) {
    const normalizedAppend = normalizeMessageId(appendMessageId);
    if (normalizedAppend && !seen.has(normalizedAppend)) {
      ids.push(normalizedAppend);
      seen.add(normalizedAppend);
    }
  }

  if (ids.length === 0) {
    return undefined;
  }

  if (ids.length <= maxIds) {
    return ids.join(" ");
  }

  if (maxIds === 1) {
    return ids[0];
  }

  return [ids[0], ...ids.slice(-(maxIds - 1))].join(" ");
}

/**
 * Constructs outbound relay headers while stripping internal `@mail.gmail.com`, `@<ALIAS_DOMAIN>`,
 * and `@<ownerDomain>` Message-IDs and never copying `Received`, `DKIM-Signature`, `ARC-*`, or `X-Google-*`.
 */
export function scrubOutboundHeaders(opts: {
  inReplyTo?: string;
  references?: string;
  aliasDomain: string;
  ownerDomain?: string | null;
}): Record<string, string> {
  const headers: Record<string, string> = {
    "X-Relay-Processed": "outbound",
  };

  const externalInReplyToIds = extractMessageIds(opts.inReplyTo).filter(
    (id) => !isInternalOrGmailMessageId(id, opts.aliasDomain, opts.ownerDomain),
  );
  const externalReferenceIds = extractMessageIds(opts.references).filter(
    (id) => !isInternalOrGmailMessageId(id, opts.aliasDomain, opts.ownerDomain),
  );

  // Preserve an external In-Reply-To even when References collapses to empty; if In-Reply-To was
  // an internal/Gmail ID, fall back to the latest remaining external Reference ID.
  const finalInReplyTo =
    externalInReplyToIds[0] ??
    (externalReferenceIds.length > 0
      ? externalReferenceIds[externalReferenceIds.length - 1]
      : undefined);

  if (finalInReplyTo) {
    headers["In-Reply-To"] = finalInReplyTo;
  }

  if (externalReferenceIds.length > 0) {
    const trimmedRefs = trimReferencesHeader(
      externalReferenceIds.join(" "),
      undefined,
      MAX_REFERENCES_IDS,
    );
    if (trimmedRefs) {
      headers["References"] = trimmedRefs;
    }
  }

  return headers;
}

/**
 * Enforces Cloudflare Email Sending's combined custom header byte ceiling (`16,384` bytes).
 *
 * `X-Relay-Processed` is never dropped. Protected headers (`List-Unsubscribe`,
 * `List-Unsubscribe-Post`, `In-Reply-To`) are preserved across initial cleanup; over-budget
 * payloads trim oldest non-root IDs from `References` first, then truncate or drop
 * `X-Original-Cc`, then drop non-protected headers, and finally drop `In-Reply-To` if still over.
 */
export function enforceHeaderBudget(
  headers: Record<string, string>,
  maxBytes = DEFAULT_HEADER_BUDGET_BYTES,
): Record<string, string> {
  const result: Record<string, string> = { ...headers };

  if (measureHeadersBytes(result) <= maxBytes) {
    return result;
  }

  const refsKey = findHeaderKey(result, "References");
  if (refsKey) {
    const refIds = extractMessageIds(result[refsKey]);
    while (measureHeadersBytes(result) > maxBytes && refIds.length > 2) {
      // Remove oldest non-root ID (`index 1`) so root `[0]` and newest IDs remain intact.
      refIds.splice(1, 1);
      result[refsKey] = refIds.join(" ");
    }
  }

  if (measureHeadersBytes(result) <= maxBytes) {
    return result;
  }

  const ccKey = findHeaderKey(result, "X-Original-Cc");
  if (ccKey) {
    const ccValue = result[ccKey];
    delete result[ccKey];
    const remainingBudget = maxBytes - measureHeadersBytes(result);
    const prefixBytes = textEncoder.encode(`${ccKey}: \r\n`).byteLength;
    const valueBudget = remainingBudget - prefixBytes;

    if (valueBudget >= 16 && ccValue.length > 0) {
      const truncated = truncateUtf8(ccValue, valueBudget);
      if (truncated.length > 0) {
        result[ccKey] = truncated;
      }
    }
  }

  if (measureHeadersBytes(result) <= maxBytes) {
    return result;
  }

  // Last-resort cleanup for non-protected headers if a degenerate single Reference ID still exceeds budget.
  for (const key of Object.keys(result)) {
    if (measureHeadersBytes(result) <= maxBytes) {
      break;
    }
    if (!PROTECTED_HEADERS.has(key.toLowerCase())) {
      delete result[key];
    }
  }

  // Final fallback: drop In-Reply-To while always preserving X-Relay-Processed.
  if (measureHeadersBytes(result) > maxBytes) {
    const inReplyToKey = findHeaderKey(result, "In-Reply-To");
    if (inReplyToKey) {
      delete result[inReplyToKey];
    }
  }

  return result;
}

/**
 * Primary Cloudflare Email Routing entrypoint dispatching Flow A (inbound -> owner) and
 * Flow B (outbound `ra_<token>` -> external recipient).
 */
export const handleEmail: EmailRouteHandler = async (message, env, ctx, sender) => {
  const config = parseConfig(env);

  // Pre-stream loop guard: drop re-entrant messages immediately before touching `message.raw`.
  if (message.headers.get("X-Relay-Processed")) {
    logStructured("warn", "email_loop_guard_dropped", {
      to: normalizeEmailAddress(message.to),
    });
    return;
  }

  const recipientEmail = normalizeEmailAddress(message.to);
  const atIdx = recipientEmail.indexOf("@");
  if (
    atIdx <= 0 ||
    atIdx === recipientEmail.length - 1 ||
    atIdx !== recipientEmail.lastIndexOf("@")
  ) {
    message.setReject("Invalid recipient domain");
    return;
  }

  const localPart = recipientEmail.slice(0, atIdx);
  const domain = recipientEmail.slice(atIdx + 1);
  if (domain !== config.aliasDomain) {
    message.setReject("Invalid recipient domain");
    return;
  }

  const repo = new FreelayRepository(env.DB);

  if (localPart.startsWith("ra_")) {
    // Outbound Flow B always uses the unrestricted EMAIL binding to deliver to arbitrary external recipients.
    const outboundSender = sender ?? new CloudflareEmailSender(env.EMAIL);
    await handleOutboundFlow(message, localPart, config, repo, outboundSender, ctx);
    return;
  }

  // Inbound Flow A targets OWNER_EMAIL exclusively, so prefer the destination-restricted binding when configured.
  const inboundSender =
    sender ?? new CloudflareEmailSender(env.OWNER_EMAIL_SENDER ?? env.EMAIL);
  await handleInboundFlow(
    message,
    recipientEmail,
    localPart,
    config,
    repo,
    inboundSender,
    ctx,
  );
};

async function handleInboundFlow(
  message: ForwardableEmailMessage,
  recipientEmail: string,
  localPart: string,
  config: AppConfig,
  repo: FreelayRepository,
  inboundSender: EmailSender,
  ctx: ExecutionContext,
): Promise<void> {
  let alias: AliasRecord | null = await repo.getAliasByEmail(recipientEmail);

  if (alias) {
    if (!alias.enabled) {
      // Silent drop for disabled aliases prevents enumeration while muting unwanted senders.
      logStructured("log", "inbound_disabled_alias_dropped", { aliasId: alias.id });
      return;
    }
  } else {
    if (await repo.isLocalPartBlocked(localPart)) {
      message.setReject("Address does not exist");
      return;
    }

    const validation = validateLocalPart(localPart, config.aliasDomain);
    if (!validation.valid) {
      message.setReject("Address does not exist");
      return;
    }

    const mode = await repo.getCatchAllMode(config.defaultCatchAllMode);
    if (mode === "disabled") {
      message.setReject("Address does not exist");
      return;
    }

    if (mode === "all") {
      alias = await repo.getOrCreateCatchAllAlias({
        localPart: validation.normalized,
        domain: config.aliasDomain,
        note: "Auto-created (catch-all)",
        sourceHostname: "catch-all",
      });
    } else {
      const rules = await repo.listCatchAllRules(true);
      const matchedRule = rules.find((rule) =>
        matchesCatchAllPattern(validation.normalized, rule.pattern),
      );
      if (!matchedRule) {
        message.setReject("Address does not exist");
        return;
      }
      alias = await repo.getOrCreateCatchAllAlias({
        localPart: validation.normalized,
        domain: config.aliasDomain,
        note: matchedRule.note || `Auto-created (${matchedRule.pattern})`,
        sourceHostname: `rule:${matchedRule.pattern}`,
      });
    }

    if (!alias) {
      message.setReject("Address does not exist");
      return;
    }
  }

  const headerMessageId = extractMessageIds(
    message.headers.get("Message-ID") ?? undefined,
  )[0];

  // Pre-stream 15 MB size guard protects the Worker heap with a safe raw-forward fallback.
  if (message.rawSize > config.maxParseBytes) {
    logStructured("warn", "inbound_size_limit_fallback", {
      aliasId: alias.id,
      rawSize: message.rawSize,
      maxParseBytes: config.maxParseBytes,
    });
    const forwarded = await forwardInboundFallback({
      reason: "size-limit",
      message,
      alias,
      config,
      inboundSender,
      ctx,
      originalMessageId: headerMessageId,
    });
    if (forwarded) {
      ctx.waitUntil(
        repo.incrementInbound(alias.id).catch((err) => {
          logStructured("error", "inbound_stats_error", {
            aliasId: alias.id,
            error: err instanceof Error ? err.message : String(err),
          });
        }),
      );
    }
    return;
  }

  // Single-pass bounded MIME parse (`message.raw` can only be read once).
  const { bytes: rawBuffer, exceeded } = await readBoundedStream(
    message.raw,
    config.maxParseBytes,
  );
  if (exceeded) {
    logStructured("warn", "inbound_stream_size_limit_fallback", {
      aliasId: alias.id,
      rawSize: message.rawSize,
      maxParseBytes: config.maxParseBytes,
    });
    const forwarded = await forwardInboundFallback({
      reason: "size-limit",
      message,
      alias,
      config,
      inboundSender,
      ctx,
      originalMessageId: headerMessageId,
    });
    if (forwarded) {
      ctx.waitUntil(
        repo.incrementInbound(alias.id).catch((err) => {
          logStructured("error", "inbound_stats_error", {
            aliasId: alias.id,
            error: err instanceof Error ? err.message : String(err),
          });
        }),
      );
    }
    return;
  }

  const parsed = await PostalMime.parse(rawBuffer);
  const originalMessageId =
    extractMessageIds(parsed.messageId)[0] ?? headerMessageId;

  const { fromHeaderCount, fromMailboxes } = extractFromHeadersAndMailboxes(parsed);
  const primaryFrom = fromMailboxes[0];
  const rawFromAddr = normalizeEmailAddress(primaryFrom?.address || message.from || "");
  const fromAddress = rawFromAddr === "<>" ? "" : rawFromAddr;

  const auth = parseTopAuthenticationResults(parsed.headers);
  const fromDomain = extractDomainFromEmail(fromAddress);
  const envelopeFromDomain = extractDomainFromEmail(message.from);
  const effectiveSpfDomain = auth.spfDomain || envelopeFromDomain;
  const hasAlignedDkimPass =
    Boolean(fromDomain) &&
    auth.dkim.some((entry) =>
      isInboundDkimAligned(entry, fromAddress, fromDomain as string),
    );
  const hasAlignedSpfPass =
    Boolean(fromDomain) &&
    auth.spf === "pass" &&
    Boolean(effectiveSpfDomain) &&
    isDomainAligned(effectiveSpfDomain, fromDomain);
  const hasValidDmarcPass =
    auth.dmarc === "pass" &&
    (!auth.dmarcDomain || isDomainAligned(auth.dmarcDomain, fromDomain)) &&
    (hasAlignedDkimPass || hasAlignedSpfPass);
  const hasAlignedDmarcNone =
    auth.dmarc === "none" && (hasAlignedDkimPass || hasAlignedSpfPass);

  // Require alignment against the visible From domain so third-party dmarc=none/pass cannot pass silently.
  const isUnverifiedSender =
    !auth.trusted ||
    fromHeaderCount !== 1 ||
    fromMailboxes.length !== 1 ||
    !fromDomain ||
    !(hasValidDmarcPass || hasAlignedDmarcNone);

  const replyToMailboxes = flattenAddresses(parsed.replyTo);
  const rawReplyToAddr = normalizeEmailAddress(replyToMailboxes[0]?.address || "");
  const replyTarget = rawReplyToAddr && rawReplyToAddr !== "<>" ? rawReplyToAddr : fromAddress;
  const replyNameRaw =
    replyTarget && replyTarget !== fromAddress
      ? replyToMailboxes[0]?.name || primaryFrom?.name || ""
      : primaryFrom?.name || "";
  const cleanReplyName = sanitizeHeaderDisplayName(replyNameRaw);

  let reverseAliasEmail: string | undefined;
  if (isRoutableExternalAddress(replyTarget, config)) {
    const primaryReverse = await repo.upsertReverseAlias({
      aliasId: alias.id,
      recipientEmail: replyTarget,
      recipientName: cleanReplyName,
      tokenGenerator: generateReverseAliasToken,
    });
    reverseAliasEmail = `ra_${primaryReverse.token}@${config.aliasDomain}`;
  }

  // Only pre-create CC reverse-aliases for verified senders so unauthenticated mail cannot amplify D1 writes.
  const ccEntries: Array<{ originalEmail: string; reverseEmail: string }> = [];
  if (!isUnverifiedSender) {
    const candidateRecipients = [
      ...flattenAddresses(parsed.cc),
      ...flattenAddresses(parsed.to),
    ];
    const seenCcEmails = new Set<string>();
    const ccTargets: Array<{ email: string; name: string }> = [];

    for (const mailbox of candidateRecipients) {
      const normalized = normalizeEmailAddress(mailbox.address);
      if (!normalized || normalized === replyTarget || seenCcEmails.has(normalized)) {
        continue;
      }
      if (!isRoutableExternalAddress(normalized, config)) {
        continue;
      }
      seenCcEmails.add(normalized);
      ccTargets.push({
        email: normalized,
        name: sanitizeHeaderDisplayName(mailbox.name || ""),
      });
      if (ccTargets.length >= MAX_CC_PRECREATE) {
        break;
      }
    }

    for (const target of ccTargets) {
      const ccReverse = await repo.upsertReverseAlias({
        aliasId: alias.id,
        recipientEmail: target.email,
        recipientName: target.name,
        tokenGenerator: generateReverseAliasToken,
      });
      ccEntries.push({
        originalEmail: target.email,
        reverseEmail: `ra_${ccReverse.token}@${config.aliasDomain}`,
      });
    }
  }

  const formattedFromName = buildInboundDisplayName({
    rawFromName: primaryFrom?.name || "",
    fromAddress,
    replyTarget,
    aliasLocalPart: alias.local_part,
    isUnverifiedSender,
  });

  const { attachments, omittedCount } = mapAttachments(parsed.attachments);

  const bannerNotes: string[] = [];
  if (isUnverifiedSender) {
    bannerNotes.push("Warning: Sender failed SPF/DKIM/DMARC verification.");
  }
  if (replyTarget && replyTarget !== fromAddress) {
    bannerNotes.push(`Reply-To differs from From: ${replyTarget}`);
  }
  if (ccEntries.length > 0) {
    const ccSummary = ccEntries
      .map((entry) => `${entry.originalEmail} -> ${entry.reverseEmail}`)
      .join(", ");
    bannerNotes.push(`CC reverse-aliases: ${ccSummary}`);
  }
  if (omittedCount > 0) {
    bannerNotes.push(
      `Note: ${omittedCount} additional attachment(s) omitted (32-attachment relay limit).`,
    );
  }

  let textBody = parsed.text;
  let htmlBody = parsed.html;

  // Strip spy pixels and link trackers fail-open before banner injection so malformed HTML
  // never causes email delivery failures, and keep the visible [freelay-notice] banner clean.
  let trackerStats: TrackerStripResultStats = {
    pixelsStripped: 0,
    paramsStripped: 0,
    redirectsUnwrapped: 0,
    linksCleaned: 0,
  };
  const trackerMode = await repo.getTrackerStrippingMode(
    config.defaultTrackerStrippingMode,
  );
  if (trackerMode !== "disabled" && ((htmlBody && htmlBody.length > 0) || (textBody && textBody.length > 0))) {
    try {
      const stripped = await stripEmailTrackers({
        html: htmlBody,
        text: textBody,
        mode: trackerMode,
      });
      htmlBody = stripped.html;
      textBody = stripped.text;
      trackerStats = stripped.stats;
    } catch (err) {
      logStructured("warn", "tracker_strip_error", {
        aliasId: alias.id,
        mode: trackerMode,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (bannerNotes.length > 0) {
    const textBanner = `[freelay-notice]\n${bannerNotes.join("\n")}\n[/freelay-notice]`;
    textBody = textBody && textBody.length > 0 ? `${textBanner}\n\n${textBody}` : textBanner;

    if (htmlBody && htmlBody.length > 0) {
      const htmlBanner = buildHtmlNoticeBanner(bannerNotes);
      htmlBody = `${htmlBanner}\n${htmlBody}`;
    }
  }

  if ((!textBody || textBody.length === 0) && (!htmlBody || htmlBody.length === 0)) {
    textBody = " ";
  }

  const rawHeaders: Record<string, string> = {
    "X-Relay-Processed": "inbound",
  };

  if (
    trackerStats.pixelsStripped > 0 ||
    trackerStats.paramsStripped > 0 ||
    trackerStats.redirectsUnwrapped > 0
  ) {
    rawHeaders["X-Freelay-Trackers-Stripped"] =
      `pixels=${trackerStats.pixelsStripped}; params=${trackerStats.paramsStripped}; redirects=${trackerStats.redirectsUnwrapped}`;
  }

  if (config.publicBaseUrl && config.hmacSecret) {
    const unsubToken = await signUnsubscribeToken(
      config.hmacSecret,
      alias.id,
      alias.unsub_version,
    );
    rawHeaders["List-Unsubscribe"] = `<${config.publicBaseUrl}/api/unsubscribe/${unsubToken}>`;
    rawHeaders["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click";
  }

  const cleanInReplyTo =
    extractMessageIds(parsed.inReplyTo)[0] ?? extractMessageIds(parsed.messageId)[0];
  if (cleanInReplyTo) {
    rawHeaders["In-Reply-To"] = cleanInReplyTo.slice(0, MAX_SUBJECT_CHARS);
  }

  const trimmedRefs = trimReferencesHeader(parsed.references, parsed.messageId, MAX_REFERENCES_IDS);
  if (trimmedRefs) {
    rawHeaders["References"] = trimmedRefs;
  }

  if (ccEntries.length > 0) {
    rawHeaders["X-Original-Cc"] = ccEntries
      .map((entry) => `${entry.originalEmail} (${entry.reverseEmail})`)
      .join(", ");
  }

  const headers = enforceHeaderBudget(rawHeaders, DEFAULT_HEADER_BUDGET_BYTES);

  const sendPayload: SendEmailPayload = {
    from: {
      email: reverseAliasEmail ?? `noreply@${config.aliasDomain}`,
      name: formattedFromName,
    },
    to: config.ownerEmail,
    subject: sanitizeSubject(parsed.subject),
    headers,
  };

  if (reverseAliasEmail) {
    sendPayload.replyTo = reverseAliasEmail;
  }
  if (textBody !== undefined && textBody.length > 0) {
    sendPayload.text = textBody;
  }
  if (htmlBody !== undefined && htmlBody.length > 0) {
    sendPayload.html = htmlBody;
  }
  if (attachments.length > 0) {
    sendPayload.attachments = attachments;
  }

  let delivered = false;
  try {
    await inboundSender.send(sendPayload);
    delivered = true;
  } catch (err) {
    logStructured("warn", "inbound_send_error", {
      aliasId: alias.id,
      hasAttachments: attachments.length > 0,
      error: err instanceof Error ? err.message : String(err),
    });

    // Retry body-only before considering raw-forward fallback so malformed attachments never
    // silently strip ra_ reverse-aliases, List-Unsubscribe stripping, or [UNVERIFIED] warnings.
    if (attachments.length > 0) {
      const omittedAttachmentNote = `Note: ${attachments.length} attachment(s) could not be relayed and were omitted.`;
      const retryPayload: SendEmailPayload = {
        ...sendPayload,
        text: prependPlainNoticeBlock(sendPayload.text, omittedAttachmentNote),
      };
      delete retryPayload.attachments;
      if (sendPayload.html && sendPayload.html.length > 0) {
        retryPayload.html = prependHtmlNoticeBlock(sendPayload.html, omittedAttachmentNote);
      }

      try {
        await inboundSender.send(retryPayload);
        delivered = true;
      } catch (retryErr) {
        logStructured("warn", "inbound_attachment_strip_retry_failed", {
          aliasId: alias.id,
          error: retryErr instanceof Error ? retryErr.message : String(retryErr),
        });
      }
    }

    if (!delivered) {
      delivered = await forwardInboundFallback({
        reason: "send-error",
        message,
        alias,
        config,
        inboundSender,
        ctx,
        originalMessageId,
      });
    }
  }

  if (!delivered) {
    return;
  }

  // Isolate telemetry from delivery so a post-send D1 failure never causes duplicate forwarding.
  ctx.waitUntil(
    repo.incrementInbound(alias.id, trackerStats).catch((err) => {
      logStructured("error", "inbound_stats_error", {
        aliasId: alias.id,
        error: err instanceof Error ? err.message : String(err),
      });
    }),
  );
}

/**
 * Safely forwards an unparsed inbound email when `EmailSender` fails or payload size exceeds
 * `MAX_PARSE_BYTES`, respecting `ALLOW_RAW_FORWARD_FALLBACK` and `message.canBeForwarded`.
 *
 * On `size-limit` fallbacks, dispatches a separate security notice warning the owner not to
 * reply or click unsubscribe links directly on the unrewritten message.
 */
async function forwardInboundFallback(opts: {
  reason: "size-limit" | "send-error";
  message: ForwardableEmailMessage;
  alias: AliasRecord;
  config: AppConfig;
  inboundSender: EmailSender;
  ctx: ExecutionContext;
  originalMessageId?: string;
}): Promise<boolean> {
  if (!opts.config.allowRawForwardFallback || !opts.message.canBeForwarded) {
    logStructured("warn", "inbound_fallback_rejected", {
      aliasId: opts.alias.id,
      reason: opts.reason,
      allowRawForwardFallback: opts.config.allowRawForwardFallback,
      canBeForwarded: opts.message.canBeForwarded,
    });
    opts.message.setReject(
      opts.reason === "size-limit"
        ? "Message exceeds 15 MB relay limit"
        : "Temporary relay delivery failure",
    );
    return false;
  }

  try {
    await opts.message.forward(
      opts.config.ownerEmail,
      new Headers({
        "X-Relay-Fallback": opts.reason,
        "X-Relay-Alias": opts.alias.email,
      }),
    );
  } catch (err) {
    logStructured("error", "inbound_fallback_forward_failed", {
      aliasId: opts.alias.id,
      reason: opts.reason,
      error: err instanceof Error ? err.message : String(err),
    });
    opts.message.setReject("Temporary relay delivery failure");
    return false;
  }

  const reasonDescription =
    opts.reason === "size-limit"
      ? "A message exceeding the 15 MB parsing limit"
      : "An inbound message that failed standard relay delivery";

  const warningText = [
    `${reasonDescription} was forwarded directly to your inbox for alias ${opts.alias.email}.`,
    "",
    "Security warning: Because raw-forwarded messages bypass reverse-alias (ra_) rewriting, SPF/DKIM/DMARC verification banners, and List-Unsubscribe stripping, do NOT click Reply or Unsubscribe directly on that forwarded email.",
    "Replying or unsubscribing directly would reveal your personal email address instead of your alias.",
  ].join("\n");

  const warningHtml = [
    '<div style="font-family:system-ui,-apple-system,sans-serif;line-height:1.5;color:#111">',
    "<p><strong>freelay Security Warning</strong></p>",
    `<p>${escapeHtml(reasonDescription)} was forwarded directly to your inbox for alias <strong>${escapeHtml(opts.alias.email)}</strong>.</p>`,
    "<p><strong>Do NOT click Reply or Unsubscribe directly on that raw-forwarded message.</strong> Raw-forwarded messages bypass <code>ra_</code> reverse-alias rewriting, verification warnings, and <code>List-Unsubscribe</code> stripping, so replying or unsubscribing directly would expose your personal email address.</p>",
    "</div>",
  ].join("\n");

  const warningHeaders: Record<string, string> = {
    "X-Relay-Processed": "inbound",
  };
  if (opts.originalMessageId) {
    warningHeaders["In-Reply-To"] = opts.originalMessageId.slice(0, MAX_SUBJECT_CHARS);
    warningHeaders["References"] = opts.originalMessageId.slice(0, MAX_SUBJECT_CHARS);
  }

  opts.ctx.waitUntil(
    opts.inboundSender
      .send({
        from: {
          email: `noreply@${opts.config.aliasDomain}`,
          name: "freelay Security Warning",
        },
        to: opts.config.ownerEmail,
        subject: sanitizeSubject(
          `[freelay Security Warning] Raw email forwarded directly to ${opts.alias.email}`,
        ),
        text: warningText,
        html: warningHtml,
        headers: enforceHeaderBudget(warningHeaders, DEFAULT_HEADER_BUDGET_BYTES),
      })
      .catch((err) => {
        logStructured("error", "inbound_fallback_warning_send_failed", {
          aliasId: opts.alias.id,
          reason: opts.reason,
          error: err instanceof Error ? err.message : String(err),
        });
      }),
  );

  return true;
}

async function handleOutboundFlow(
  message: ForwardableEmailMessage,
  localPart: string,
  config: AppConfig,
  repo: FreelayRepository,
  outboundSender: EmailSender,
  ctx: ExecutionContext,
): Promise<void> {
  if (!isOwnerEmail(message.from, config.ownerEmail)) {
    logStructured("warn", "outbound_unauthorized_envelope_sender", {
      to: normalizeEmailAddress(message.to),
    });
    message.setReject("Unauthorized sender");
    return;
  }

  const token = localPart.slice(3);

  // Verify cryptographic sender authenticity BEFORE checking token existence or rawSize limits
  // so unauthenticated probes cannot enumerate valid ra_<token> addresses via error-message oracles.
  if (message.rawSize > config.maxParseBytes) {
    const headerBytes = await readBoundedHeaderBytes(
      message.raw,
      MAX_OUTBOUND_HEADER_BYTES,
    );
    const parsedHeaders = await PostalMime.parse(headerBytes);
    if (!verifyOutboundSenderAuth(parsedHeaders, config)) {
      logStructured("warn", "outbound_auth_verification_failed", {
        oversize: true,
      });
      message.setReject("Unauthorized sender");
      return;
    }

    if (!token || !(await repo.getReverseAliasByToken(token))) {
      message.setReject("Invalid reverse alias");
      return;
    }

    // Never fall back to `message.forward()` on Flow B; reject cleanly on size limit.
    message.setReject("Message exceeds 15 MB relay limit");
    return;
  }

  const { bytes: rawBuffer, exceeded } = await readBoundedStream(
    message.raw,
    config.maxParseBytes,
  );
  if (exceeded) {
    const parsedHeaders = await PostalMime.parse(
      rawBuffer.subarray(0, MAX_OUTBOUND_HEADER_BYTES),
    );
    if (!verifyOutboundSenderAuth(parsedHeaders, config)) {
      logStructured("warn", "outbound_auth_verification_failed", {
        oversize: true,
      });
      message.setReject("Unauthorized sender");
      return;
    }

    if (!token || !(await repo.getReverseAliasByToken(token))) {
      message.setReject("Invalid reverse alias");
      return;
    }

    message.setReject("Message exceeds 15 MB relay limit");
    return;
  }

  const parsed = await PostalMime.parse(rawBuffer);
  if (!verifyOutboundSenderAuth(parsed, config)) {
    logStructured("warn", "outbound_auth_verification_failed", {
      oversize: false,
    });
    message.setReject("Unauthorized sender");
    return;
  }

  if (!token) {
    message.setReject("Invalid reverse alias");
    return;
  }

  const lookup = await repo.getReverseAliasByToken(token);
  if (!lookup) {
    message.setReject("Invalid reverse alias");
    return;
  }

  const { reverseAlias, alias } = lookup;
  const ownerDomain = extractDomainFromEmail(config.ownerEmail);

  const { attachments } = mapAttachments(parsed.attachments);
  const parsedScrubbableAttachments = new Map<
    number,
    | { kind: "calendar_or_vcard"; unfoldedText: string }
    | { kind: "eml"; node: ParsedEmlNode }
  >();

  for (let i = 0; i < attachments.length; i++) {
    const att = attachments[i];
    const kind = classifyScrubbableAttachment(att);
    if (!kind) {
      continue;
    }
    const contentBytes = toUint8Array(att.content as ArrayBuffer | Uint8Array | string);
    if (kind === "calendar_or_vcard") {
      const rawText = textDecoder.decode(contentBytes);
      parsedScrubbableAttachments.set(i, {
        kind,
        unfoldedText: unfoldCalendarOrVcard(rawText),
      });
    } else {
      const node = await parseEmlTree(contentBytes, 0);
      parsedScrubbableAttachments.set(i, { kind: "eml", node });
    }
  }

  const tokenScanBodies: Array<string | undefined> = [
    parsed.subject,
    parsed.text,
    parsed.html,
    ...attachments.map((att) => att.filename),
  ];
  for (const entry of parsedScrubbableAttachments.values()) {
    if (entry.kind === "calendar_or_vcard") {
      tokenScanBodies.push(entry.unfoldedText);
    } else {
      collectEmlNodeBodies(entry.node, tokenScanBodies);
    }
  }

  const secondaryTokens = collectSecondaryReverseTokens(
    tokenScanBodies,
    config.aliasDomain,
    reverseAlias.token,
  );
  const tokenMap =
    secondaryTokens.length > 0
      ? await repo.getReverseAliasesByTokens(secondaryTokens)
      : new Map<string, { recipient_email: string }>();

  const scrubCtx: OutboundScrubContext = {
    config,
    alias,
    activeToken: reverseAlias.token,
    activeRecipient: reverseAlias.recipient_email,
    tokenMap,
  };

  for (let i = 0; i < attachments.length; i++) {
    const scrubbedFilename = scrubAttachmentFilename(
      attachments[i].filename,
      scrubCtx,
    );
    const entry = parsedScrubbableAttachments.get(i);
    if (entry?.kind === "calendar_or_vcard") {
      const scrubbedAttachmentText = scrubOutboundTextBody(
        entry.unfoldedText,
        scrubCtx,
      );
      attachments[i] = {
        ...attachments[i],
        filename: scrubbedFilename,
        content: textEncoder.encode(scrubbedAttachmentText),
      };
    } else if (entry?.kind === "eml") {
      const scrubbedEmlBytes = renderScrubbedEml(entry.node, scrubCtx, ownerDomain);
      attachments[i] = {
        ...attachments[i],
        filename: scrubbedFilename,
        content: scrubbedEmlBytes,
      };
    } else {
      attachments[i] = {
        ...attachments[i],
        filename: scrubbedFilename,
      };
    }
  }

  let scrubbedText =
    parsed.text !== undefined
      ? scrubOutboundTextBody(parsed.text, scrubCtx)
      : undefined;

  let scrubbedHtml =
    parsed.html !== undefined
      ? scrubOutboundHtmlBody(parsed.html, scrubCtx)
      : undefined;

  if (scrubbedText !== undefined && scrubbedText.trim().length === 0) {
    scrubbedText = undefined;
  }
  if (scrubbedHtml !== undefined && scrubbedHtml.trim().length === 0) {
    scrubbedHtml = undefined;
  }
  if (scrubbedText === undefined && scrubbedHtml === undefined) {
    scrubbedText = " ";
  }

  const scrubbedSubject = sanitizeSubject(
    scrubCommonOutboundContent(parsed.subject || "", scrubCtx, false),
  );

  const headers = enforceHeaderBudget(
    scrubOutboundHeaders({
      inReplyTo: parsed.inReplyTo,
      references: parsed.references,
      aliasDomain: config.aliasDomain,
      ownerDomain,
    }),
    DEFAULT_HEADER_BUDGET_BYTES,
  );

  const sendPayload: SendEmailPayload = {
    from: config.ownerDisplayName
      ? { email: alias.email, name: config.ownerDisplayName }
      : alias.email,
    to: reverseAlias.recipient_email,
    subject: scrubbedSubject,
    headers,
  };

  if (scrubbedText !== undefined) {
    sendPayload.text = scrubbedText;
  }
  if (scrubbedHtml !== undefined) {
    sendPayload.html = scrubbedHtml;
  }
  if (attachments.length > 0) {
    sendPayload.attachments = attachments;
  }

  try {
    await outboundSender.send(sendPayload);
  } catch (err) {
    logStructured("error", "outbound_send_failed", {
      aliasId: alias.id,
      reverseAliasId: reverseAlias.id,
      error: err instanceof Error ? err.message : String(err),
    });
    // Never forward outbound mail back to the owner; reject so Gmail surfaces a bounce notice.
    message.setReject("Outbound relay delivery failed");
    return;
  }

  ctx.waitUntil(
    repo.incrementOutbound(alias.id, reverseAlias.id).catch((err) => {
      logStructured("error", "outbound_stats_error", {
        aliasId: alias.id,
        reverseAliasId: reverseAlias.id,
        error: err instanceof Error ? err.message : String(err),
      });
    }),
  );
}

/**
 * Verifies cryptographic sender authenticity for outbound Flow B relays.
 *
 * Requires a single `From` header matching `OWNER_EMAIL`, a trusted `mx.cloudflare.net`
 * `Authentication-Results` header with aligned `dmarc=pass`, and at least one aligned DKIM
 * `pass` whose `header.i` (when carrying a local-part) also matches `OWNER_EMAIL`.
 */
function verifyOutboundSenderAuth(parsed: Email, config: AppConfig): boolean {
  const { fromHeaderCount, fromMailboxes } = extractFromHeadersAndMailboxes(parsed);
  if (fromHeaderCount !== 1 || fromMailboxes.length !== 1) {
    return false;
  }

  const headerFrom = normalizeEmailAddress(fromMailboxes[0]?.address || "");
  if (!headerFrom || !isOwnerEmail(headerFrom, config.ownerEmail)) {
    return false;
  }

  const ownerDomain = extractDomainFromEmail(config.ownerEmail);
  if (!ownerDomain) {
    return false;
  }

  const auth = parseTopAuthenticationResults(parsed.headers);
  if (!auth.trusted || auth.dmarc !== "pass") {
    return false;
  }
  if (auth.dmarcDomain && !isDomainAligned(auth.dmarcDomain, ownerDomain)) {
    return false;
  }

  return auth.dkim.some((entry) => {
    if (entry.result !== "pass" || !isDomainAligned(entry.domain, ownerDomain)) {
      return false;
    }
    if (entry.identity) {
      const atIdx = entry.identity.indexOf("@");
      if (atIdx > 0 && entry.identity.slice(0, atIdx).trim().length > 0) {
        return isOwnerEmail(entry.identity, config.ownerEmail);
      }
    }
    return true;
  });
}

function isGmailFamilyDomain(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, "");
  return (
    normalized === "gmail.com" ||
    normalized === "googlemail.com" ||
    normalized.endsWith(".gmail.com") ||
    normalized.endsWith(".googlemail.com")
  );
}

/**
 * Verifies inbound DKIM alignment against the visible `From` address and domain,
 * checking both `header.d` and (when present) `header.i` per `SECURITY.md` guarantees.
 */
function isInboundDkimAligned(
  entry: DkimAuthResult,
  fromAddress: string,
  fromDomain: string,
): boolean {
  if (entry.result !== "pass" || !isDomainAligned(entry.domain, fromDomain)) {
    return false;
  }

  if (!entry.identity) {
    return true;
  }

  const normId = normalizeEmailAddress(entry.identity);
  const atIdx = normId.indexOf("@");
  if (atIdx < 0 || atIdx !== normId.lastIndexOf("@")) {
    return false;
  }

  const idLocal = normId.slice(0, atIdx).trim();
  const idDomain = normId.slice(atIdx + 1).replace(/\.+$/, "");
  if (!isDomainAligned(idDomain, fromDomain)) {
    return false;
  }

  if (
    idLocal.length > 0 &&
    fromAddress &&
    (idDomain === fromDomain ||
      (isGmailFamilyDomain(idDomain) && isGmailFamilyDomain(fromDomain)))
  ) {
    return isOwnerEmail(normId, fromAddress);
  }

  return true;
}

function prependPlainNoticeBlock(
  existingText: string | undefined,
  line: string,
): string {
  const block = `[freelay-notice]\n${line}\n[/freelay-notice]`;
  return existingText && existingText.length > 0
    ? `${block}\n\n${existingText}`
    : block;
}

const HTML_BANNER_HEADER = "Freelay Notice";
const HTML_BANNER_FOOTER = "This notice is automatically removed when you reply.";

/**
 * Builds the styled HTML notice banner prepended to inbound emails.
 *
 * Uses visible, human-readable start and end markers (rather than `display:none`) so
 * mail clients' HTML-to-plaintext quote serializers preserve both delimiters for
 * deterministic outbound scrubbing without rendering raw bracket tags.
 */
function buildHtmlNoticeBanner(lines: string[]): string {
  const htmlItems = lines.map((line) => escapeHtml(line)).join("<br>");
  return `<div id="freelay-banner" data-freelay-banner="1" style="padding:10px 14px;margin:0 0 12px 0;border:1px solid #d97706;border-left:4px solid #d97706;border-radius:4px;background:#fef3c7;color:#1f2937;font-family:system-ui,-apple-system,sans-serif;font-size:13px;line-height:1.45"><strong style="display:block;margin-bottom:4px;color:#92400e">${HTML_BANNER_HEADER}</strong><div>${htmlItems}</div><div style="margin-top:6px;font-size:11px;color:#92400e">${HTML_BANNER_FOOTER}</div></div>`;
}

function prependHtmlNoticeBlock(existingHtml: string, line: string): string {
  return `${buildHtmlNoticeBanner([line])}\n${existingHtml}`;
}

function buildInboundDisplayName(opts: {
  rawFromName: string;
  fromAddress: string;
  replyTarget: string;
  aliasLocalPart: string;
  isUnverifiedSender: boolean;
}): string {
  const cleanFromName = sanitizeHeaderDisplayName(opts.rawFromName);
  const prefix = opts.isUnverifiedSender ? "[UNVERIFIED] " : "";

  let base: string;
  if (!opts.fromAddress) {
    base = `(null-sender via ${opts.aliasLocalPart})`;
  } else if (cleanFromName.length > 0) {
    base = `${cleanFromName} (${opts.fromAddress} via ${opts.aliasLocalPart})`;
  } else {
    base = `${opts.fromAddress} via ${opts.aliasLocalPart}`;
  }

  const replySuffix =
    opts.replyTarget && opts.replyTarget !== opts.fromAddress
      ? ` [Reply-To: ${opts.replyTarget}]`
      : "";

  return `${prefix}${base}${replySuffix}`.slice(0, MAX_FROM_DISPLAY_NAME_CHARS).trim();
}

function extractFromHeadersAndMailboxes(parsed: Email): {
  fromHeaderCount: number;
  fromMailboxes: Mailbox[];
} {
  const fromHeaders = parsed.headers.filter((h) => h.key.toLowerCase() === "from");
  // PostalMime's `parsed.from` keeps only the first mailbox; parse raw From headers directly
  // so multi-mailbox `From: a@x, b@y` headers cannot bypass singularity enforcement.
  const parsedMailboxes = fromHeaders.flatMap((h) =>
    flattenAddresses(addressParser(h.value)),
  );
  const fromMailboxes =
    parsedMailboxes.length > 0 ? parsedMailboxes : flattenAddresses(parsed.from);
  return {
    fromHeaderCount: fromHeaders.length,
    fromMailboxes,
  };
}

function flattenAddresses(input: Address | Address[] | undefined): Mailbox[] {
  if (!input) {
    return [];
  }
  const list = Array.isArray(input) ? input : [input];
  const flattened: Mailbox[] = [];

  for (const entry of list) {
    if (entry.group && Array.isArray(entry.group)) {
      for (const member of entry.group) {
        if (member.address) {
          flattened.push(member);
        }
      }
    } else if (entry.address) {
      flattened.push(entry);
    }
  }

  return flattened;
}

function sanitizeAttachmentFilename(raw: string | null | undefined): string {
  const cleaned = (raw ?? "")
    .replace(/[\x00-\x1f\x7f\\/]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_ATTACHMENT_FILENAME_CHARS)
    .trim();
  return cleaned || "attachment";
}

function sanitizeAttachmentMimeType(raw: string | undefined): string {
  const base = (raw ?? "").split(";")[0].trim().toLowerCase();
  return MIME_TYPE_TOKEN_REGEX.test(base) ? base : "application/octet-stream";
}

function sanitizeContentId(raw: string | undefined): string | undefined {
  if (!raw) {
    return undefined;
  }
  const stripped = raw.replace(/^<|>$/g, "").trim();
  if (
    !stripped ||
    stripped.length > 254 ||
    /[\x00-\x20\x7f<>]/.test(stripped)
  ) {
    return undefined;
  }
  return stripped;
}

function mapAttachments(attachments: Attachment[]): {
  attachments: OutboundAttachment[];
  omittedCount: number;
} {
  const capped = attachments.slice(0, MAX_ATTACHMENTS);
  const omittedCount = Math.max(0, attachments.length - capped.length);

  const mapped = capped.map((att) => {
    const cleanedCid = sanitizeContentId(att.contentId);
    const wantsInline = att.disposition === "inline" || Boolean(cleanedCid);
    const disposition: "inline" | "attachment" =
      wantsInline && cleanedCid ? "inline" : "attachment";

    const entry: OutboundAttachment = {
      filename: sanitizeAttachmentFilename(att.filename),
      content: toUint8Array(att.content),
      type: sanitizeAttachmentMimeType(att.mimeType),
      disposition,
    };

    if (disposition === "inline" && cleanedCid) {
      entry.contentId = cleanedCid;
    }

    return entry;
  });

  return { attachments: mapped, omittedCount };
}

type ScrubbableAttachmentKind = "eml" | "calendar_or_vcard";

function classifyScrubbableAttachment(
  att: Pick<OutboundAttachment, "type" | "filename">,
): ScrubbableAttachmentKind | null {
  const baseMime = att.type.split(";")[0].trim().toLowerCase();
  const lowerName = att.filename.trim().toLowerCase();
  if (baseMime === "message/rfc822" || lowerName.endsWith(".eml")) {
    return "eml";
  }
  if (
    SCRUBBABLE_CALENDAR_VCARD_MIME_TYPES.has(baseMime) ||
    SCRUBBABLE_CALENDAR_VCARD_EXT_REGEX.test(lowerName)
  ) {
    return "calendar_or_vcard";
  }
  return null;
}

function unfoldCalendarOrVcard(raw: string): string {
  return raw.replace(/\r?\n[ \t]/g, "");
}

interface ParsedEmlNode {
  depth: number;
  rawFallbackText?: string;
  parsed?: Email;
  attachments: OutboundAttachment[];
  nested: Map<
    number,
    | { kind: "calendar_or_vcard"; unfoldedText: string }
    | { kind: "eml"; node: ParsedEmlNode }
  >;
}

async function parseEmlTree(
  bytes: Uint8Array,
  depth: number,
): Promise<ParsedEmlNode> {
  const rawFallbackText = textDecoder.decode(bytes);
  if (depth >= MAX_EML_DEPTH) {
    return {
      depth,
      rawFallbackText,
      attachments: [],
      nested: new Map(),
    };
  }

  try {
    const parsed = await PostalMime.parse(bytes);
    const hasStructuredContent =
      Boolean(parsed.from?.address || parsed.subject || parsed.date) ||
      Boolean(parsed.to?.length || parsed.cc?.length || parsed.replyTo?.length) ||
      parsed.text !== undefined ||
      parsed.html !== undefined ||
      parsed.attachments.length > 0;

    if (!hasStructuredContent) {
      return {
        depth,
        rawFallbackText,
        attachments: [],
        nested: new Map(),
      };
    }

    const { attachments } = mapAttachments(parsed.attachments);
    const nested: ParsedEmlNode["nested"] = new Map();

    for (let i = 0; i < attachments.length; i++) {
      const att = attachments[i];
      const kind = classifyScrubbableAttachment(att);
      if (!kind) {
        continue;
      }
      const childBytes = toUint8Array(att.content as ArrayBuffer | Uint8Array | string);
      if (kind === "calendar_or_vcard") {
        nested.set(i, {
          kind,
          unfoldedText: unfoldCalendarOrVcard(textDecoder.decode(childBytes)),
        });
      } else {
        nested.set(i, {
          kind: "eml",
          node: await parseEmlTree(childBytes, depth + 1),
        });
      }
    }

    return {
      depth,
      parsed,
      attachments,
      nested,
    };
  } catch {
    return {
      depth,
      rawFallbackText,
      attachments: [],
      nested: new Map(),
    };
  }
}

function collectEmlNodeBodies(
  node: ParsedEmlNode,
  out: Array<string | undefined>,
): void {
  if (node.rawFallbackText !== undefined) {
    out.push(node.rawFallbackText);
    return;
  }
  const parsed = node.parsed;
  if (!parsed) {
    return;
  }
  out.push(parsed.subject, parsed.text, parsed.html);
  for (const mailbox of [
    ...flattenAddresses(parsed.from),
    ...flattenAddresses(parsed.to),
    ...flattenAddresses(parsed.cc),
    ...flattenAddresses(parsed.replyTo),
  ]) {
    out.push(mailbox.name, mailbox.address);
  }
  for (const att of node.attachments) {
    out.push(att.filename);
  }
  for (const child of node.nested.values()) {
    if (child.kind === "calendar_or_vcard") {
      out.push(child.unfoldedText);
    } else {
      collectEmlNodeBodies(child.node, out);
    }
  }
}

function formatScrubbedMailbox(
  mailbox: Mailbox,
  ctx: OutboundScrubContext,
): string | null {
  const addr = scrubCommonOutboundContent(mailbox.address || "", ctx, false).trim();
  if (!addr) {
    return null;
  }
  const rawName = mailbox.name
    ? sanitizeHeaderDisplayName(scrubCommonOutboundContent(mailbox.name, ctx, false))
    : "";
  return rawName ? `${rawName} <${addr}>` : addr;
}

function formatScrubbedAddressList(
  input: Address | Address[] | undefined,
  ctx: OutboundScrubContext,
): string | null {
  const mailboxes = flattenAddresses(input);
  const formatted = mailboxes
    .map((m) => formatScrubbedMailbox(m, ctx))
    .filter((entry): entry is string => Boolean(entry));
  return formatted.length > 0 ? formatted.join(", ") : null;
}

function buildMimeBoundary(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `freelay-eml-${hex}`;
}

function encodeBase64Lines(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  const encoded = btoa(binary);
  const lines: string[] = [];
  for (let i = 0; i < encoded.length; i += 76) {
    lines.push(encoded.slice(i, i + 76));
  }
  return lines.join("\r\n");
}

function stripSensitiveRawEmlHeaders(rawText: string): string {
  return rawText.replace(
    /^(?:List-Unsubscribe(?:-Post)?|Received|Delivered-To|Return-Path|Authentication-Results|DKIM-Signature|ARC-[A-Za-z-]+|X-Google-[A-Za-z-]+|X-Relay-[A-Za-z-]+):.*(?:\r?\n[ \t]+.*)*(?:\r?\n)?/gim,
    "",
  );
}

function renderScrubbedEml(
  node: ParsedEmlNode,
  ctx: OutboundScrubContext,
  ownerDomain: string | null,
): Uint8Array {
  if (node.rawFallbackText !== undefined || !node.parsed) {
    const cleaned = scrubOutboundTextBody(
      stripSensitiveRawEmlHeaders(node.rawFallbackText ?? ""),
      ctx,
    );
    return textEncoder.encode(cleaned);
  }

  const parsed = node.parsed;
  const headerLines: string[] = [];

  const fromLine = formatScrubbedAddressList(parsed.from, ctx);
  if (fromLine) {
    headerLines.push(`From: ${fromLine}`);
  }
  const toLine = formatScrubbedAddressList(parsed.to, ctx);
  if (toLine) {
    headerLines.push(`To: ${toLine}`);
  }
  const ccLine = formatScrubbedAddressList(parsed.cc, ctx);
  if (ccLine) {
    headerLines.push(`Cc: ${ccLine}`);
  }
  const replyToLine = formatScrubbedAddressList(parsed.replyTo, ctx);
  if (replyToLine) {
    headerLines.push(`Reply-To: ${replyToLine}`);
  }
  if (parsed.date) {
    const cleanDate = parsed.date.replace(/[\r\n\0]+/g, " ").trim();
    if (cleanDate) {
      headerLines.push(`Date: ${cleanDate}`);
    }
  }
  headerLines.push(
    `Subject: ${sanitizeSubject(scrubCommonOutboundContent(parsed.subject || "", ctx, false))}`,
  );

  const threadHeaders = scrubOutboundHeaders({
    inReplyTo: parsed.inReplyTo,
    references: parsed.references,
    aliasDomain: ctx.config.aliasDomain,
    ownerDomain,
  });
  if (threadHeaders["In-Reply-To"]) {
    headerLines.push(`In-Reply-To: ${threadHeaders["In-Reply-To"]}`);
  }
  if (threadHeaders["References"]) {
    headerLines.push(`References: ${threadHeaders["References"]}`);
  }
  headerLines.push("MIME-Version: 1.0");

  const cleanText =
    parsed.text !== undefined ? scrubOutboundTextBody(parsed.text, ctx) : undefined;
  const cleanHtml =
    parsed.html !== undefined ? scrubOutboundHtmlBody(parsed.html, ctx) : undefined;

  const preparedAttachments = node.attachments.map((att, idx) => {
    const cleanName = scrubAttachmentFilename(att.filename, ctx).replace(/"/g, "'");
    const child = node.nested.get(idx);
    let bytes: Uint8Array;
    if (child?.kind === "calendar_or_vcard") {
      bytes = textEncoder.encode(scrubOutboundTextBody(child.unfoldedText, ctx));
    } else if (child?.kind === "eml") {
      bytes = renderScrubbedEml(child.node, ctx, ownerDomain);
    } else {
      bytes = toUint8Array(att.content as ArrayBuffer | Uint8Array | string);
    }
    return {
      ...att,
      filename: cleanName,
      bytes,
    };
  });

  const renderBodyPart = (): string => {
    if (cleanText !== undefined && cleanHtml !== undefined) {
      const altBoundary = buildMimeBoundary();
      return [
        `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
        "",
        `--${altBoundary}`,
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        cleanText,
        `--${altBoundary}`,
        "Content-Type: text/html; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        cleanHtml,
        `--${altBoundary}--`,
      ].join("\r\n");
    }

    if (cleanHtml !== undefined) {
      return [
        "Content-Type: text/html; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        cleanHtml,
      ].join("\r\n");
    }

    return [
      "Content-Type: text/plain; charset=UTF-8",
      "Content-Transfer-Encoding: 8bit",
      "",
      cleanText ?? "",
    ].join("\r\n");
  };

  if (preparedAttachments.length === 0) {
    return textEncoder.encode(`${headerLines.join("\r\n")}\r\n${renderBodyPart()}\r\n`);
  }

  const mixedBoundary = buildMimeBoundary();
  headerLines.push(`Content-Type: multipart/mixed; boundary="${mixedBoundary}"`);
  const parts: string[] = [
    `--${mixedBoundary}`,
    renderBodyPart(),
  ];

  for (const att of preparedAttachments) {
    const partHeaders = [
      `Content-Type: ${att.type}; name="${att.filename}"`,
      `Content-Disposition: ${att.disposition}; filename="${att.filename}"`,
      ...(att.contentId ? [`Content-ID: <${att.contentId}>`] : []),
      "Content-Transfer-Encoding: base64",
    ];
    parts.push(
      `--${mixedBoundary}`,
      ...partHeaders,
      "",
      encodeBase64Lines(att.bytes),
    );
  }
  parts.push(`--${mixedBoundary}--`, "");

  return textEncoder.encode(`${headerLines.join("\r\n")}\r\n\r\n${parts.join("\r\n")}`);
}

function toUint8Array(content: ArrayBuffer | ArrayBufferView | string): Uint8Array {
  if (content instanceof Uint8Array) {
    return content;
  }
  if (content instanceof ArrayBuffer) {
    return new Uint8Array(content);
  }
  if (ArrayBuffer.isView(content)) {
    return new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  }
  return textEncoder.encode(content);
}

interface OutboundScrubContext {
  config: AppConfig;
  alias: AliasRecord;
  activeToken: string;
  activeRecipient: string;
  tokenMap: Map<string, { recipient_email: string }>;
}

function collectSecondaryReverseTokens(
  bodies: Array<string | undefined>,
  aliasDomain: string,
  activeToken: string,
): string[] {
  const regex = new RegExp(
    `(?<![a-z0-9._+-])ra_([a-z0-9]+)(?:@|%40)${escapeRegExp(aliasDomain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
    "gi",
  );
  const activeLower = activeToken.toLowerCase();
  const secondary = new Set<string>();

  for (const body of bodies) {
    if (!body) {
      continue;
    }
    regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(body)) !== null) {
      const tok = match[1].toLowerCase();
      if (tok && tok !== activeLower) {
        secondary.add(tok);
      }
    }
  }

  return Array.from(secondary);
}

const MAX_NOTICE_STRIP_PASSES = 32;

function scrubOutboundTextBody(input: string, ctx: OutboundScrubContext): string {
  let text = input;

  // Strip nested and `> `-quoted `[freelay-notice]...[/freelay-notice]` blocks innermost-first.
  const innermostNoticeRegex =
    /(?:^[ \t]*(?:>[ \t]*)*)?\[freelay-notice\](?:(?!\[freelay-notice\])[\s\S])*?(?:^[ \t]*(?:>[ \t]*)*)?\[\/freelay-notice\][ \t]*(?:\r?\n)?/gim;

  // Strip nested and `> `-quoted HTML-converted `Freelay Notice ... This notice is automatically removed when you reply.`
  // blocks innermost-first, tolerating line wrapping inside the quoted footer.
  const quoteWrapWs = String.raw`(?:[ \t]+|\r?\n[ \t]*(?:>[ \t]*)*)`;
  const wrappedFooter = [
    "This",
    "notice",
    "is",
    "automatically",
    "removed",
    "when",
    "you",
    "reply\\.",
  ].join(quoteWrapWs);
  const innermostHtmlTextNoticeRegex = new RegExp(
    String.raw`^[ \t]*(?:>[ \t]*)*Freelay Notice[ \t]*\r?\n(?:(?!(?:^[ \t]*(?:>[ \t]*)*Freelay Notice[ \t]*\r?\n))[\s\S])*?(?:^[ \t]*(?:>[ \t]*)*)?${wrappedFooter}[ \t]*(?:\r?\n)?`,
    "gim",
  );

  for (let pass = 0; pass < MAX_NOTICE_STRIP_PASSES; pass++) {
    const next = text
      .replace(innermostNoticeRegex, "")
      .replace(innermostHtmlTextNoticeRegex, "");
    if (next === text) {
      break;
    }
    text = next;
  }

  // Fallback for quoted HTML-to-plaintext conversions where a mail client dropped the closing delimiter.
  const orphanQuotedNoticeRegex =
    /^[ \t]*(?:>[ \t]*)*(?:\[freelay-notice\]|Freelay Notice)[ \t]*(?:\r?\n(?:[ \t]*(?:>[ \t]*)*(?:Warning: Sender failed SPF\/DKIM\/DMARC verification\.|Reply-To differs from From: [^\r\n]+|CC reverse-aliases: [^\r\n]+|Note: \d+ [^\r\n]*attachment\(s\)[^\r\n]*))[ \t]*)+(?:\r?\n)?/gim;
  text = text.replace(orphanQuotedNoticeRegex, "");

  text = scrubCommonOutboundContent(text, ctx, false);
  return text;
}

function scrubOutboundHtmlBody(input: string, ctx: OutboundScrubContext): string {
  let html = stripFreelayHtmlBanners(input);

  html = scrubCommonOutboundContent(html, ctx, true);
  return html;
}

/**
 * Removes inbound freelay HTML notice banners using balanced `<div>`/`</div>` depth tracking.
 *
 * Matches `data-freelay-banner="1"`, `id="[m_*]freelay-banner"`, or `<div><strong>[freelay-notice]|Freelay Notice[:]</strong>`
 * so banners are stripped cleanly even when Gmail strips `data-*` attributes or rewrites element IDs.
 */
function stripFreelayHtmlBanners(input: string): string {
  const openBannerRegex =
    /<div\b[^>]*?(?:(?<=\s)data-freelay-banner\s*=\s*(?:"1"|'1'|1)(?=[\s/>])[^>]*>|(?<=\s)id\s*=\s*(?:"(?:m_[^"]*)?freelay-banner"|'(?:m_[^']*)?freelay-banner'|(?:m_[^\s/>]*)?freelay-banner)(?=[\s/>])[^>]*>|(?=>\s*<(?:strong|b)\b[^>]*>(?:\[freelay-notice\]|freelay notice:?)<\/(?:strong|b)>)[^>]*>)/gi;
  const divTokenRegex = /<(?:(div)(?:\b[^>]*)?|\/(div)\s*)>/gi;

  let result = "";
  let cursor = 0;

  while (cursor < input.length) {
    openBannerRegex.lastIndex = cursor;
    const openMatch = openBannerRegex.exec(input);
    if (!openMatch) {
      result += input.slice(cursor);
      break;
    }

    const startIdx = openMatch.index;
    let scanPos = startIdx + openMatch[0].length;
    let depth = openMatch[0].endsWith("/>") ? 0 : 1;

    if (depth > 0) {
      divTokenRegex.lastIndex = scanPos;
      let tokenMatch: RegExpExecArray | null;
      while ((tokenMatch = divTokenRegex.exec(input)) !== null) {
        if (tokenMatch[1]) {
          if (!tokenMatch[0].endsWith("/>")) {
            depth += 1;
          }
        } else if (tokenMatch[2]) {
          depth -= 1;
          if (depth === 0) {
            scanPos = tokenMatch.index + tokenMatch[0].length;
            break;
          }
        }
      }
    }

    if (depth !== 0) {
      // Unclosed banner tag: preserve trailing content safely rather than truncating the email.
      result += input.slice(cursor, scanPos);
      cursor = scanPos;
      continue;
    }

    while (scanPos < input.length && /\s/.test(input[scanPos])) {
      scanPos += 1;
    }

    result += input.slice(cursor, startIdx);
    cursor = scanPos;
  }

  // Strip any residual notice blocks if a mail client unwrapped the outer `<div>`.
  return result
    .replace(/\[freelay-notice\][\s\S]*?\[\/freelay-notice\]/gi, "")
    .replace(
      /(?:<(?:strong|b)\b[^>]*>)?Freelay Notice(?:<\/(?:strong|b)>)?[\s\S]*?This notice is automatically removed when you reply\./gi,
      "",
    );
}

function scrubCommonOutboundContent(
  input: string,
  ctx: OutboundScrubContext,
  isHtml: boolean,
): string {
  let out = input;

  // 1. Replace OWNER_EMAIL variants (literal and percent-encoded, including Gmail dots/+tags/googlemail.com).
  out = out.replace(
    buildOwnerEmailRegex(ctx.config.ownerEmail),
    (_full, atToken: string) => {
      const replacement = formatEmailWithMatchedAt(ctx.alias.email, atToken);
      return isHtml ? escapeHtml(replacement) : replacement;
    },
  );

  // 2. Scrub `ra_<token>@<ALIAS_DOMAIN>` and `%40`-encoded forms (active -> recipient, secondary -> recipient, unknown -> alias).
  const raRegex = new RegExp(
    `(?<![a-z0-9._+-])ra_([a-z0-9]+)(@|%40)${escapeRegExp(ctx.config.aliasDomain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
    "gi",
  );
  const activeLower = ctx.activeToken.toLowerCase();
  out = out.replace(raRegex, (_full, rawToken: string, atToken: string) => {
    const tokLower = rawToken.toLowerCase();
    const targetEmail =
      tokLower === activeLower
        ? ctx.activeRecipient
        : (ctx.tokenMap.get(tokLower)?.recipient_email ?? ctx.alias.email);
    const replacement = formatEmailWithMatchedAt(targetEmail, atToken);
    return isHtml ? escapeHtml(replacement) : replacement;
  });

  // 2b. Redact any leaked RFC 8058 unsubscribe endpoints so live mute tokens never exit outbound.
  out = out.replace(
    /https?:\/\/[^\s<>"')]+\/api\/unsubscribe\/[a-z0-9._-]+|https?(?::|%3a)%2f%2f[^\s<>"')]+%2fapi%2funsubscribe%2f[a-z0-9._%-]+|\/api\/unsubscribe\/[a-z0-9._-]+\.\d+\.[0-9a-f]{64}/gi,
    "[redacted-unsubscribe-link]",
  );

  // 3. Scrub OWNER_REDACT_NAMES (sorted longest-first in `parseConfig`), skipping email
  //    addresses so names matching alias/recipient local-parts (e.g. `alex.shop@...`) stay intact.
  if (ctx.config.ownerRedactNames.length > 0) {
    out = replaceOutsideEmails(out, (segment) => {
      let cleaned = segment;
      for (const name of ctx.config.ownerRedactNames) {
        const namePattern = buildRedactNamePattern(name);
        if (!namePattern) {
          continue;
        }
        if (isHtml) {
          const htmlQuoteRegex = new RegExp(
            `(?<![a-z0-9_])(["']?)${namePattern}\\1[ \\t]*(?=&lt;|<)`,
            "gi",
          );
          cleaned = cleaned.replace(htmlQuoteRegex, "");
        } else {
          const textQuoteRegex = new RegExp(
            `(?<![a-z0-9_])(["']?)${namePattern}\\1[ \\t]*(?=<)`,
            "gi",
          );
          cleaned = cleaned.replace(textQuoteRegex, "");
        }

        const standaloneRegex = new RegExp(`(?<![a-z0-9_])${namePattern}(?![a-z0-9_])`, "gi");
        cleaned = cleaned.replace(standaloneRegex, "");
      }
      return cleaned;
    });
  }

  // 4. Strip `[UNVERIFIED]`, `[Reply-To: ...]`, `[via ...]`, and `via <alias>` attribution fragments.
  out = out.replace(/\[UNVERIFIED\]\s*/gi, "");
  out = out.replace(/[ \t]*\[Reply-To:\s*[^\]\r\n]+\]/gi, "");
  out = out.replace(/[ \t]*\[via\s+[^\]\r\n]+\]/gi, "");
  out = out.replace(
    new RegExp(`[ \\t]*\\bvia\\s+${escapeRegExp(ctx.alias.email)}\\b`, "gi"),
    "",
  );
  out = out.replace(
    new RegExp(`[ \\t]*\\bvia\\s+${escapeRegExp(ctx.alias.local_part)}(?![a-z0-9._+-]|@)`, "gi"),
    "",
  );

  return out;
}

/**
 * Applies `transform` only to substrings outside literal and `%2B`/`%40`-encoded email addresses
 * so standalone name redaction never corrupts alias or recipient email tokens.
 */
function replaceOutsideEmails(
  input: string,
  transform: (segment: string) => string,
): string {
  const emailTokenRegex =
    /(?:mailto:)?(?:[a-z0-9._+'!-]|%2b|&amp;|&(?!lt;|gt;|quot;|apos;|nbsp;|#))+(@|%40)[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi;
  let result = "";
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = emailTokenRegex.exec(input)) !== null) {
    if (match.index > lastIndex) {
      result += transform(input.slice(lastIndex, match.index));
    }
    result += match[0];
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < input.length) {
    result += transform(input.slice(lastIndex));
  }

  return result;
}

function scrubAttachmentFilename(
  rawFilename: string,
  ctx: OutboundScrubContext,
): string {
  const sanitized = sanitizeAttachmentFilename(rawFilename);
  // Split trailing file extension (e.g. `.eml`, `.ics`, `.pdf`) so `owner@gmail.com.eml`
  // is not blocked by domain-boundary lookaheads, and treat `-`/`_` separators as boundaries.
  const extMatch = /^(.*@[^.]+(?:\.[^.]+)+)(\.[a-z0-9]{1,10})$/i.exec(sanitized);
  const stem = extMatch ? extMatch[1] : sanitized;
  const ext = extMatch ? extMatch[2] : "";

  const ownerCore = buildOwnerEmailCorePattern(ctx.config.ownerEmail);
  const boundarySafeStem = stem.replace(
    new RegExp(`(^|[-_ ])${ownerCore}(?=$|[-_ .])`, "gi"),
    (_full, prefix: string, atToken: string) =>
      `${prefix}${formatEmailWithMatchedAt(ctx.alias.email, atToken)}`,
  );

  const scrubbedStem = scrubCommonOutboundContent(boundarySafeStem, ctx, false);
  return sanitizeAttachmentFilename(`${scrubbedStem}${ext}`);
}

function buildOwnerEmailCorePattern(ownerEmail: string): string {
  const normalized = normalizeEmailAddress(ownerEmail);
  const atIdx = normalized.indexOf("@");
  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);

  if (domain === "gmail.com" || domain === "googlemail.com") {
    const canonical = canonicalizeGmailAddress(normalized);
    const baseLocal = canonical.slice(0, canonical.indexOf("@"));
    const dottedLocal = baseLocal
      .split("")
      .map((ch) => escapeRegExp(ch))
      .join("\\.*");
    return `${dottedLocal}(?:(?:\\+|%2b)(?:(?!%40)[^@\\s<>"'&])*)?(@|%40)(?:gmail|googlemail)\\.com`;
  }

  return `${escapeRegExp(local)}(?:(?:\\+|%2b)(?:(?!%40)[^@\\s<>"'&])*)?(@|%40)${escapeRegExp(domain)}`;
}

function buildRedactNamePattern(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) {
    return "";
  }
  const encodedWords = words.map((word) =>
    word
      .split(/['\u2019]/)
      .map((part) => escapeRegExp(part))
      .join("(?:'|\\u2019|&#39;|&#x27;|&apos;)"),
  );
  return encodedWords.join("(?:[\\s>]|&nbsp;|&#160;|&#xa0;)+");
}

function formatEmailWithMatchedAt(email: string, matchedAt: string): string {
  return matchedAt.toLowerCase() === "%40" ? email.replace("@", "%40") : email;
}

function buildOwnerEmailRegex(ownerEmail: string): RegExp {
  const normalized = normalizeEmailAddress(ownerEmail);
  const atIdx = normalized.indexOf("@");
  const local = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);

  if (domain === "gmail.com" || domain === "googlemail.com") {
    const canonical = canonicalizeGmailAddress(normalized);
    const baseLocal = canonical.slice(0, canonical.indexOf("@"));
    const dottedLocal = baseLocal
      .split("")
      .map((ch) => escapeRegExp(ch))
      .join("\\.*");
    return new RegExp(
      `(?<![a-z0-9._+-])${dottedLocal}(?:(?:\\+|%2b)(?:(?!%40)[^@\\s<>"'&])*)?(@|%40)(?:gmail|googlemail)\\.com(?![a-z0-9-]|\\.[a-z0-9-])`,
      "gi",
    );
  }

  return new RegExp(
    `(?<![a-z0-9._+-])${escapeRegExp(local)}(?:(?:\\+|%2b)(?:(?!%40)[^@\\s<>"'&])*)?(@|%40)${escapeRegExp(domain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
    "gi",
  );
}

function extractDomainFromEmail(email: string | undefined | null): string | null {
  const normalized = normalizeEmailAddress(email ?? "");
  if (!normalized || normalized === "<>") {
    return null;
  }
  const atIdx = normalized.indexOf("@");
  if (
    atIdx <= 0 ||
    atIdx !== normalized.lastIndexOf("@") ||
    atIdx === normalized.length - 1
  ) {
    return null;
  }
  const domain = normalized.slice(atIdx + 1).replace(/\.+$/, "");
  return domain || null;
}

async function readBoundedHeaderBytes(
  stream: ReadableStream<Uint8Array>,
  maxBytes = MAX_OUTBOUND_HEADER_BYTES,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let prev1 = 0;
  let prev2 = 0;
  let prev3 = 0;

  try {
    while (totalBytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) {
        break;
      }

      const remaining = maxBytes - totalBytes;
      const candidate = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      let terminatorOffset = -1;

      for (let i = 0; i < candidate.byteLength; i++) {
        const b = candidate[i];
        if (b === 10 && (prev1 === 10 || (prev1 === 13 && prev2 === 10 && prev3 === 13))) {
          terminatorOffset = i + 1;
          break;
        }
        prev3 = prev2;
        prev2 = prev1;
        prev1 = b;
      }

      const slice =
        terminatorOffset >= 0 ? candidate.subarray(0, terminatorOffset) : candidate;
      chunks.push(slice);
      totalBytes += slice.byteLength;

      if (terminatorOffset >= 0) {
        break;
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }

  return concatUint8Arrays(chunks, totalBytes);
}

async function readBoundedStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; exceeded: boolean }> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let exceeded = false;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done || !value) {
        break;
      }
      if (totalBytes + value.byteLength > maxBytes) {
        exceeded = true;
        break;
      }
      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    if (exceeded) {
      await reader.cancel().catch(() => undefined);
    } else {
      reader.releaseLock();
    }
  }

  return { bytes: concatUint8Arrays(chunks, totalBytes), exceeded };
}

function concatUint8Arrays(chunks: Uint8Array[], totalBytes: number): Uint8Array {
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

function extractMessageIds(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  const matches = raw.match(/<[^<>\s]+>/g);
  if (!matches) {
    return [];
  }
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const id of matches) {
    if (!seen.has(id)) {
      seen.add(id);
      unique.push(id);
    }
  }
  return unique;
}

function normalizeMessageId(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const bracketed = trimmed.match(/<[^<>\s]+>/);
  if (bracketed) {
    return bracketed[0];
  }
  if (/\s/.test(trimmed)) {
    return null;
  }
  return `<${trimmed}>`;
}

function isInternalOrGmailMessageId(
  messageId: string,
  aliasDomain: string,
  ownerDomain?: string | null,
): boolean {
  const atIdx = messageId.lastIndexOf("@");
  if (atIdx < 0) {
    return false;
  }
  const domain = messageId
    .slice(atIdx + 1)
    .replace(/>+$/, "")
    .trim()
    .toLowerCase();
  return (
    domain === "mail.gmail.com" ||
    isDomainAligned(domain, aliasDomain) ||
    (Boolean(ownerDomain) && isDomainAligned(domain, ownerDomain))
  );
}

function measureHeadersBytes(headers: Record<string, string>): number {
  let total = 0;
  for (const [key, value] of Object.entries(headers)) {
    total += textEncoder.encode(`${key}: ${value}\r\n`).byteLength;
  }
  return total;
}

function findHeaderKey(headers: Record<string, string>, targetLower: string): string | undefined {
  const lower = targetLower.toLowerCase();
  return Object.keys(headers).find((k) => k.toLowerCase() === lower);
}

function truncateUtf8(value: string, maxBytes: number): string {
  const suffix = "...";
  const suffixBytes = textEncoder.encode(suffix).byteLength;
  if (maxBytes <= suffixBytes) {
    return "";
  }
  const targetBytes = maxBytes - suffixBytes;
  let usedBytes = 0;
  let endIndex = 0;

  for (const ch of value) {
    const chBytes = textEncoder.encode(ch).byteLength;
    if (usedBytes + chBytes > targetBytes) {
      break;
    }
    usedBytes += chBytes;
    endIndex += ch.length;
  }

  return endIndex > 0 ? `${value.slice(0, endIndex).trimEnd()}${suffix}` : "";
}

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
