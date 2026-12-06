import PostalMime, { type Address, type Attachment, type Mailbox } from "postal-mime";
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
  EmailRouteHandler,
  EmailSender,
  OutboundAttachment,
  SendEmailPayload,
} from "../types";
import { matchesCatchAllPattern, validateLocalPart } from "./alias-generator";
import { isDomainAligned, parseTopAuthenticationResults } from "./auth-headers";
import { CloudflareEmailSender } from "./cloudflare-sender";
import { generateReverseAliasToken, signUnsubscribeToken } from "./crypto";

const DEFAULT_HEADER_BUDGET_BYTES = 16_384;
const MAX_REFERENCES_IDS = 25;
const MAX_CC_PRECREATE = 20;
const MAX_FROM_DISPLAY_NAME_CHARS = 200;

const PROTECTED_HEADERS = new Set([
  "x-relay-processed",
  "list-unsubscribe",
  "list-unsubscribe-post",
  "in-reply-to",
]);

const textEncoder = new TextEncoder();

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
 * Constructs outbound relay headers while stripping internal `@mail.gmail.com` and
 * `@<ALIAS_DOMAIN>` Message-IDs and never copying `Received`, `DKIM-Signature`, `ARC-*`, or `X-Google-*`.
 */
export function scrubOutboundHeaders(opts: {
  inReplyTo?: string;
  references?: string;
  aliasDomain: string;
}): Record<string, string> {
  const headers: Record<string, string> = {
    "X-Relay-Processed": "outbound",
  };

  const externalInReplyToIds = extractMessageIds(opts.inReplyTo).filter(
    (id) => !isInternalOrGmailMessageId(id, opts.aliasDomain),
  );
  const externalReferenceIds = extractMessageIds(opts.references).filter(
    (id) => !isInternalOrGmailMessageId(id, opts.aliasDomain),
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
 * Protected headers (`X-Relay-Processed`, `List-Unsubscribe`, `List-Unsubscribe-Post`, `In-Reply-To`)
 * are never dropped. Over-budget payloads trim oldest non-root IDs from `References` first, then
 * truncate or drop `X-Original-Cc`.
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

  return result;
}

/**
 * Primary Cloudflare Email Routing entrypoint dispatching Flow A (inbound -> owner) and
 * Flow B (outbound `ra_<token>` -> external recipient).
 */
export const handleEmail: EmailRouteHandler = async (message, env, ctx, sender) => {
  const config = parseConfig(env);
  const activeSender = sender ?? new CloudflareEmailSender(env.EMAIL);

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
    await handleOutboundFlow(message, localPart, config, repo, activeSender, ctx);
    return;
  }

  await handleInboundFlow(
    message,
    recipientEmail,
    localPart,
    config,
    repo,
    activeSender,
    ctx,
  );
};

async function handleInboundFlow(
  message: ForwardableEmailMessage,
  recipientEmail: string,
  localPart: string,
  config: AppConfig,
  repo: FreelayRepository,
  sender: EmailSender,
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
  }

  // Pre-stream 15 MB size guard protects the Worker heap with a zero-loss forward fallback.
  if (message.rawSize > config.maxParseBytes) {
    logStructured("warn", "inbound_size_limit_fallback", {
      aliasId: alias.id,
      rawSize: message.rawSize,
      maxParseBytes: config.maxParseBytes,
    });
    await message.forward(
      config.ownerEmail,
      new Headers({
        "X-Relay-Fallback": "size-limit",
        "X-Relay-Alias": alias.email,
      }),
    );
    ctx.waitUntil(
      repo.incrementInbound(alias.id).catch((err) => {
        logStructured("error", "inbound_stats_error", {
          aliasId: alias.id,
          error: err instanceof Error ? err.message : String(err),
        });
      }),
    );
    return;
  }

  // Single-pass MIME parse (`message.raw` can only be read once).
  const rawBuffer = await new Response(message.raw).arrayBuffer();
  const parsed = await PostalMime.parse(rawBuffer);

  const auth = parseTopAuthenticationResults(parsed.headers);
  const isUnverifiedSender =
    !auth.trusted ||
    auth.dmarc === "fail" ||
    (auth.spf !== "pass" && !auth.dkim.some((entry) => entry.result === "pass"));

  const fromMailboxes = flattenAddresses(parsed.from);
  const primaryFrom = fromMailboxes[0];
  const rawFromAddr = normalizeEmailAddress(primaryFrom?.address || message.from || "");
  const fromAddress = rawFromAddr === "<>" ? "" : rawFromAddr;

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

  // Flatten nested group addresses across Cc and To, deduplicate, and pre-create up to 20 reverse-aliases.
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

  const ccEntries: Array<{ originalEmail: string; reverseEmail: string }> = [];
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

  const formattedFromName = buildInboundDisplayName({
    rawFromName: primaryFrom?.name || "",
    fromAddress,
    replyTarget,
    aliasLocalPart: alias.local_part,
    isUnverifiedSender,
  });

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

  let textBody = parsed.text;
  let htmlBody = parsed.html;

  if (bannerNotes.length > 0) {
    const textBanner = `[freelay-notice]\n${bannerNotes.join("\n")}\n[/freelay-notice]`;
    textBody = textBody && textBody.length > 0 ? `${textBanner}\n\n${textBody}` : textBanner;

    if (htmlBody && htmlBody.length > 0) {
      // Keep zero nested `<div>` elements inside the banner so Flow B's banner regex strips cleanly.
      const htmlItems = bannerNotes.map((line) => escapeHtml(line)).join("<br>");
      const htmlBanner = `<div data-freelay-banner="1" style="padding:10px 12px;margin:0 0 12px 0;border:1px solid #d97706;background:#fef3c7;color:#1f2937;font-family:system-ui,-apple-system,sans-serif;font-size:13px;line-height:1.4"><strong>freelay notice:</strong><br>${htmlItems}</div>`;
      htmlBody = `${htmlBanner}\n${htmlBody}`;
    }
  }

  if ((!textBody || textBody.length === 0) && (!htmlBody || htmlBody.length === 0)) {
    textBody = " ";
  }

  const rawHeaders: Record<string, string> = {
    "X-Relay-Processed": "inbound",
  };

  if (config.publicBaseUrl && config.adminApiKey) {
    const unsubToken = await signUnsubscribeToken(config.adminApiKey, alias.id);
    rawHeaders["List-Unsubscribe"] = `<${config.publicBaseUrl}/api/unsubscribe/${unsubToken}>`;
    rawHeaders["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click";
  }

  const inReplyTo = (parsed.inReplyTo || parsed.messageId || "").trim();
  if (inReplyTo) {
    rawHeaders["In-Reply-To"] = inReplyTo;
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
  const attachments = mapAttachments(parsed.attachments);

  const sendPayload: SendEmailPayload = {
    from: {
      email: reverseAliasEmail ?? `noreply@${config.aliasDomain}`,
      name: formattedFromName,
    },
    to: config.ownerEmail,
    subject: parsed.subject || "(No Subject)",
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

  try {
    await sender.send(sendPayload);
  } catch (err) {
    logStructured("warn", "inbound_send_fallback", {
      aliasId: alias.id,
      error: err instanceof Error ? err.message : String(err),
    });
    await message.forward(
      config.ownerEmail,
      new Headers({
        "X-Relay-Fallback": "send-error",
        "X-Relay-Alias": alias.email,
      }),
    );
  }

  // Isolate telemetry from delivery so a post-send D1 failure never causes duplicate forwarding.
  ctx.waitUntil(
    repo.incrementInbound(alias.id).catch((err) => {
      logStructured("error", "inbound_stats_error", {
        aliasId: alias.id,
        error: err instanceof Error ? err.message : String(err),
      });
    }),
  );
}

async function handleOutboundFlow(
  message: ForwardableEmailMessage,
  localPart: string,
  config: AppConfig,
  repo: FreelayRepository,
  sender: EmailSender,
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

  // Never fall back to `message.forward()` on Flow B; reject cleanly on size limit.
  if (message.rawSize > config.maxParseBytes) {
    message.setReject("Message exceeds 15 MB relay limit");
    return;
  }

  const rawBuffer = await new Response(message.raw).arrayBuffer();
  const parsed = await PostalMime.parse(rawBuffer);

  const fromMailboxes = flattenAddresses(parsed.from);
  const headerFrom = normalizeEmailAddress(fromMailboxes[0]?.address || "");
  if (!headerFrom || !isOwnerEmail(headerFrom, config.ownerEmail)) {
    logStructured("warn", "outbound_header_from_mismatch", {
      aliasId: alias.id,
    });
    message.setReject("Unauthorized sender");
    return;
  }

  const ownerAtIdx = config.ownerEmail.indexOf("@");
  const ownerDomain = ownerAtIdx >= 0 ? config.ownerEmail.slice(ownerAtIdx + 1) : "";
  const auth = parseTopAuthenticationResults(parsed.headers);
  const hasAlignedDkimPass = auth.dkim.some(
    (entry) => entry.result === "pass" && isDomainAligned(entry.domain, ownerDomain),
  );

  if (!auth.trusted || auth.dmarc !== "pass" || !hasAlignedDkimPass) {
    logStructured("warn", "outbound_auth_verification_failed", {
      aliasId: alias.id,
      trusted: auth.trusted,
      authservId: auth.authservId,
      dmarc: auth.dmarc,
      dkimCount: auth.dkim.length,
    });
    message.setReject("Unauthorized sender");
    return;
  }

  const secondaryTokens = collectSecondaryReverseTokens(
    [parsed.text, parsed.html],
    config.aliasDomain,
    reverseAlias.token,
  );
  const tokenMap =
    secondaryTokens.length > 0
      ? await repo.getReverseAliasesByTokens(secondaryTokens)
      : new Map();

  let scrubbedText =
    parsed.text !== undefined
      ? scrubOutboundTextBody(parsed.text, {
          config,
          alias,
          activeToken: reverseAlias.token,
          activeRecipient: reverseAlias.recipient_email,
          tokenMap,
        })
      : undefined;

  let scrubbedHtml =
    parsed.html !== undefined
      ? scrubOutboundHtmlBody(parsed.html, {
          config,
          alias,
          activeToken: reverseAlias.token,
          activeRecipient: reverseAlias.recipient_email,
          tokenMap,
        })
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

  const headers = enforceHeaderBudget(
    scrubOutboundHeaders({
      inReplyTo: parsed.inReplyTo,
      references: parsed.references,
      aliasDomain: config.aliasDomain,
    }),
    DEFAULT_HEADER_BUDGET_BYTES,
  );

  const attachments = mapAttachments(parsed.attachments);

  const sendPayload: SendEmailPayload = {
    from: config.ownerDisplayName
      ? { email: alias.email, name: config.ownerDisplayName }
      : alias.email,
    to: reverseAlias.recipient_email,
    subject: parsed.subject || "(No Subject)",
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
    await sender.send(sendPayload);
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

function mapAttachments(attachments: Attachment[]): OutboundAttachment[] {
  return attachments.map((att) => {
    const cleanedCid = att.contentId?.replace(/^<|>$/g, "").trim();
    const wantsInline = att.disposition === "inline" || Boolean(cleanedCid);
    const disposition: "inline" | "attachment" =
      wantsInline && cleanedCid && cleanedCid.length > 0 ? "inline" : "attachment";

    const mapped: OutboundAttachment = {
      filename: att.filename || "attachment",
      content: toUint8Array(att.content),
      type: att.mimeType || "application/octet-stream",
      disposition,
    };

    if (disposition === "inline" && cleanedCid) {
      mapped.contentId = cleanedCid;
    }

    return mapped;
  });
}

function toUint8Array(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (content instanceof Uint8Array) {
    return content;
  }
  if (content instanceof ArrayBuffer) {
    return new Uint8Array(content);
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
    `(?<![a-z0-9._+-])ra_([a-z0-9]+)@${escapeRegExp(aliasDomain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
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

  for (let pass = 0; pass < MAX_NOTICE_STRIP_PASSES; pass++) {
    const next = text.replace(innermostNoticeRegex, "");
    if (next === text) {
      break;
    }
    text = next;
  }

  text = scrubCommonOutboundContent(text, ctx, false);
  return text;
}

function scrubOutboundHtmlBody(input: string, ctx: OutboundScrubContext): string {
  let html = stripFreelayHtmlBanners(input);

  html = scrubCommonOutboundContent(html, ctx, true);
  return html;
}

/**
 * Removes `<div data-freelay-banner="1">...</div>` blocks using balanced `<div>`/`</div>` depth
 * tracking so mail clients that wrap banner lines in nested `<div>` elements cannot leak warnings.
 */
function stripFreelayHtmlBanners(input: string): string {
  const openBannerRegex =
    /<div\b[^>]*\bdata-freelay-banner\s*=\s*(?:"1"|'1'|1)(?=[\s>])[^>]*>/gi;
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

  return result;
}

function scrubCommonOutboundContent(
  input: string,
  ctx: OutboundScrubContext,
  isHtml: boolean,
): string {
  let out = input;

  // 1. Replace OWNER_EMAIL variants (including Gmail dots, +tags, googlemail.com, and mailto:).
  out = out.replace(buildOwnerEmailRegex(ctx.config.ownerEmail), ctx.alias.email);

  // 2. Scrub `ra_<token>@<ALIAS_DOMAIN>` addresses (active -> recipient, known secondary -> recipient, unknown -> alias).
  const raRegex = new RegExp(
    `(?<![a-z0-9._+-])ra_([a-z0-9]+)@${escapeRegExp(ctx.config.aliasDomain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
    "gi",
  );
  const activeLower = ctx.activeToken.toLowerCase();
  out = out.replace(raRegex, (_full, rawToken: string) => {
    const tokLower = rawToken.toLowerCase();
    if (tokLower === activeLower) {
      return ctx.activeRecipient;
    }
    const mapped = ctx.tokenMap.get(tokLower);
    return mapped ? mapped.recipient_email : ctx.alias.email;
  });

  // 3. Scrub OWNER_REDACT_NAMES (already sorted longest-first in `parseConfig`), skipping email
  //    addresses so names matching alias/recipient local-parts (e.g. `alex.shop@...`) stay intact.
  if (ctx.config.ownerRedactNames.length > 0) {
    out = replaceOutsideEmails(out, (segment) => {
      let cleaned = segment;
      for (const name of ctx.config.ownerRedactNames) {
        const escaped = escapeRegExp(name);
        if (isHtml) {
          const htmlQuoteRegex = new RegExp(
            `(?<![a-z0-9_])(["']?)${escaped}\\1[ \\t]*(?=&lt;|<)`,
            "gi",
          );
          cleaned = cleaned.replace(htmlQuoteRegex, "");
        } else {
          const textQuoteRegex = new RegExp(
            `(?<![a-z0-9_])(["']?)${escaped}\\1[ \\t]*(?=<)`,
            "gi",
          );
          cleaned = cleaned.replace(textQuoteRegex, "");
        }

        const standaloneRegex = new RegExp(`(?<![a-z0-9_])${escaped}(?![a-z0-9_])`, "gi");
        cleaned = cleaned.replace(standaloneRegex, "");
      }
      return cleaned;
    });
  }

  // 4. Strip `[via ...]` markers and `via <alias.email>` / `via <alias.local_part>` attribution fragments.
  out = out.replace(/[ \t]*\[via\s+[^\]\r\n]+\]/gi, "");
  out = out.replace(
    new RegExp(`[ \\t]*\\bvia\\s+${escapeRegExp(ctx.alias.email)}\\b`, "gi"),
    "",
  );
  out = out.replace(
    new RegExp(`[ \\t]*\\bvia\\s+${escapeRegExp(ctx.alias.local_part)}(?=\\))`, "gi"),
    "",
  );

  return out;
}

/**
 * Applies `transform` only to substrings outside email addresses (`local@domain` and `mailto:local@domain`)
 * so standalone name redaction never corrupts alias or recipient email addresses.
 */
function replaceOutsideEmails(
  input: string,
  transform: (segment: string) => string,
): string {
  const emailTokenRegex = /(?:mailto:)?[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*/gi;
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
      `(?<![a-z0-9._+-])${dottedLocal}(?:\\+[^@\\s<>"'&]*)?@(?:gmail|googlemail)\\.com(?![a-z0-9-]|\\.[a-z0-9-])`,
      "gi",
    );
  }

  return new RegExp(
    `(?<![a-z0-9._+-])${escapeRegExp(local)}(?:\\+[^@\\s<>"'&]*)?@${escapeRegExp(domain)}(?![a-z0-9-]|\\.[a-z0-9-])`,
    "gi",
  );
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

function isInternalOrGmailMessageId(messageId: string, aliasDomain: string): boolean {
  const atIdx = messageId.lastIndexOf("@");
  if (atIdx < 0) {
    return false;
  }
  const domain = messageId
    .slice(atIdx + 1)
    .replace(/>+$/, "")
    .trim()
    .toLowerCase();
  return domain === "mail.gmail.com" || domain === aliasDomain.trim().toLowerCase();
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
