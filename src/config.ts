import type { AliasPrefixMode, AppConfig, CatchAllMode } from "./types";

const DEFAULT_MAX_PARSE_BYTES = 15_728_640;

/**
 * Parses and validates Worker environment variables and secrets into a normalized `AppConfig`.
 *
 * Fails fast when mandatory single-tenant invariants (`ALIAS_DOMAIN`, `OWNER_EMAIL`) are absent
 * so misconfigured deployments cannot silently misroute or drop mail.
 */
export function parseConfig(env: Env): AppConfig {
  const aliasDomain = (env.ALIAS_DOMAIN || "").trim().toLowerCase();
  if (!aliasDomain) {
    throw new Error("ALIAS_DOMAIN must be configured");
  }

  const ownerEmail = normalizeEmailAddress(env.OWNER_EMAIL || "");
  if (!ownerEmail) {
    throw new Error("OWNER_EMAIL must be configured");
  }

  const rawCatchAll = (env.DEFAULT_CATCH_ALL_MODE || "").trim().toLowerCase();
  const defaultCatchAllMode: CatchAllMode =
    rawCatchAll === "rules" || rawCatchAll === "all" || rawCatchAll === "disabled"
      ? rawCatchAll
      : "disabled";

  const rawPrefixMode = (env.ALIAS_PREFIX_MODE || "").trim().toLowerCase();
  const aliasPrefixMode: AliasPrefixMode =
    rawPrefixMode === "random" || rawPrefixMode === "hostname"
      ? rawPrefixMode
      : "hostname";

  const rawMaxBytes = (env.MAX_PARSE_BYTES || "").trim();
  const parsedBytes = /^\d+$/.test(rawMaxBytes)
    ? Number.parseInt(rawMaxBytes, 10)
    : Number.NaN;
  const maxParseBytes =
    Number.isSafeInteger(parsedBytes) && parsedBytes > 0
      ? parsedBytes
      : DEFAULT_MAX_PARSE_BYTES;

  // Sort longest-first so multi-word names (e.g. "Alex Rivera") scrub before shorter substrings ("Alex").
  const ownerRedactNames = (env.OWNER_REDACT_NAMES || "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .sort((a, b) => b.length - a.length);

  return {
    aliasDomain,
    publicBaseUrl: parsePublicBaseUrl(env.PUBLIC_BASE_URL),
    defaultCatchAllMode,
    aliasPrefixMode,
    maxParseBytes,
    ownerEmail,
    ownerDisplayName: sanitizeHeaderDisplayName(env.OWNER_DISPLAY_NAME || ""),
    ownerRedactNames,
    adminApiKey: (env.ADMIN_API_KEY || "").trim(),
    bitwardenApiKey: (env.BITWARDEN_API_KEY || "").trim(),
  };
}

/**
 * Normalizes `PUBLIC_BASE_URL` to `https://host[:port]` without a trailing slash.
 *
 * Returns `null` when empty, unparseable, or non-HTTPS so `email()` skips emitting
 * insecure `List-Unsubscribe` endpoints rather than leaking HTTP links.
 */
export function parsePublicBaseUrl(raw: string | undefined): string | null {
  const trimmed = (raw || "").trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

/**
 * Trims surrounding whitespace and lowercases an email address for consistent comparison and storage.
 */
export function normalizeEmailAddress(raw: string): string {
  return raw.trim().toLowerCase();
}

/**
 * Canonicalizes Gmail / Googlemail addresses for owner identity equivalence checks.
 *
 * Gmail treats dots in the local-part, `+tag` suffixes, and `googlemail.com` as aliases
 * of the same inbox; normalizing those prevents owner replies from failing Flow B checks
 * or accidentally registering owner addresses as external reverse-aliases.
 */
export function canonicalizeGmailAddress(email: string): string {
  const normalized = normalizeEmailAddress(email);
  const atIdx = normalized.indexOf("@");
  if (atIdx <= 0 || atIdx !== normalized.lastIndexOf("@")) {
    return normalized;
  }

  const localPart = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);
  if (domain !== "gmail.com" && domain !== "googlemail.com") {
    return normalized;
  }

  const plusIdx = localPart.indexOf("+");
  const baseLocal = (plusIdx >= 0 ? localPart.slice(0, plusIdx) : localPart).replace(
    /\./g,
    "",
  );
  return `${baseLocal}@gmail.com`;
}

/**
 * Determines whether a candidate sender/recipient address belongs to the configured owner.
 *
 * Uses canonical Gmail matching when `ownerEmail` is a Gmail/Googlemail address, and
 * strict same-domain exact or `+tag` matching for custom domains (rejecting unrelated SRS
 * forwarders).
 */
export function isOwnerEmail(candidate: string, ownerEmail: string): boolean {
  const normCandidate = normalizeEmailAddress(candidate);
  const normOwner = normalizeEmailAddress(ownerEmail);
  if (!normCandidate || !normOwner) {
    return false;
  }

  const candAt = normCandidate.indexOf("@");
  const ownerAt = normOwner.indexOf("@");
  if (
    candAt <= 0 ||
    candAt !== normCandidate.lastIndexOf("@") ||
    ownerAt <= 0 ||
    ownerAt !== normOwner.lastIndexOf("@")
  ) {
    return false;
  }

  const ownerDomain = normOwner.slice(ownerAt + 1);
  if (ownerDomain === "gmail.com" || ownerDomain === "googlemail.com") {
    return canonicalizeGmailAddress(normCandidate) === canonicalizeGmailAddress(normOwner);
  }

  const candDomain = normCandidate.slice(candAt + 1);
  if (candDomain !== ownerDomain) {
    return false;
  }

  const candLocal = normCandidate.slice(0, candAt);
  const ownerLocal = normOwner.slice(0, ownerAt);
  return candLocal === ownerLocal || candLocal.startsWith(`${ownerLocal}+`);
}

/**
 * Checks whether an address is a valid external target eligible for `reverse_aliases` creation.
 *
 * Blocks empty/null senders (`<>`), malformed addresses, the owner's own address, internal
 * `@ALIAS_DOMAIN` addresses, and automated daemon senders (`mailer-daemon@`, `postmaster@`)
 * to prevent internal routing loops and self-addressed reverse-aliases.
 */
export function isRoutableExternalAddress(
  candidate: string,
  config: Pick<AppConfig, "ownerEmail" | "aliasDomain">,
): boolean {
  const normalized = normalizeEmailAddress(candidate);
  if (!normalized || /\s/.test(normalized)) {
    return false;
  }

  const atIdx = normalized.indexOf("@");
  if (
    atIdx <= 0 ||
    atIdx === normalized.length - 1 ||
    atIdx !== normalized.lastIndexOf("@")
  ) {
    return false;
  }

  if (isOwnerEmail(normalized, config.ownerEmail)) {
    return false;
  }

  const aliasDomain = config.aliasDomain.trim().toLowerCase();
  const domain = normalized.slice(atIdx + 1);
  if (domain === aliasDomain) {
    return false;
  }

  if (
    normalized.startsWith("mailer-daemon@") ||
    normalized.startsWith("postmaster@")
  ) {
    return false;
  }

  return true;
}

/**
 * Sanitizes an email display name for safe use in SMTP/MIME `From` or `Reply-To` headers.
 *
 * Strips CR/LF, angle brackets, and quotes to prevent header injection and display spoofing,
 * then collapses internal whitespace.
 */
export function sanitizeHeaderDisplayName(raw: string): string {
  return raw
    .replace(/[\r\n<>"]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Emits a structured JSON log line via Workers Observability without leaking secrets or raw mail bodies.
 */
export function logStructured(
  level: "log" | "warn" | "error",
  event: string,
  fields?: Record<string, unknown>,
): void {
  const payload = JSON.stringify({
    level,
    event,
    ...(fields ?? {}),
  });
  console[level](payload);
}
