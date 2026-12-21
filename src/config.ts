import type {
  AliasPrefixMode,
  AppConfig,
  CatchAllMode,
  TrackerStrippingMode,
} from "./types";

const DEFAULT_MAX_PARSE_BYTES = 15_728_640;

/** Minimum character length enforced on authentication and HMAC signing secrets. */
export const MIN_SECRET_LENGTH = 32;

const PLACEHOLDER_SECRET_PREFIXES = [
  "replace-with-",
  "<generate-",
  "your-",
  "changeme",
  "placeholder",
] as const;

const DOT_ATOM_LOCAL_PART_REGEX = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;

/**
 * Checks whether a secret matches a known documentation template placeholder or lacks
 * minimal character diversity (fewer than 4 distinct characters).
 *
 * Rejecting known placeholder strings prevents deployments from going live with publicly
 * committed template values that happen to satisfy the 32-character length floor.
 */
export function isWeakOrPlaceholderSecret(secret: string): boolean {
  const normalized = secret.trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  if (
    PLACEHOLDER_SECRET_PREFIXES.some((prefix) => normalized.startsWith(prefix))
  ) {
    return true;
  }
  return new Set(normalized).size < 4;
}

/**
 * Validates deployment secret invariants (minimum length, non-placeholder entropy, and admin/Bitwarden key separation).
 *
 * Enforces >=32-character entropy floors and distinct scopes so compromised least-privilege
 * Bitwarden tokens cannot mint admin sessions and weak/template secrets are rejected before comparison.
 */
export function validateSecretConfiguration(
  env: Pick<Env, "ADMIN_API_KEY" | "BITWARDEN_API_KEY" | "HMAC_SECRET">,
):
  | { valid: true; adminKey: string; bitwardenKey: string; hmacSecret: string }
  | { valid: false; reason: string } {
  const adminKey = (env.ADMIN_API_KEY || "").trim();
  const bitwardenKey = (env.BITWARDEN_API_KEY || "").trim();
  const rawHmacSecret = (env.HMAC_SECRET || "").trim();

  if (
    !adminKey ||
    adminKey.length < MIN_SECRET_LENGTH ||
    isWeakOrPlaceholderSecret(adminKey)
  ) {
    return {
      valid: false,
      reason: "ADMIN_API_KEY must be at least 32 non-placeholder characters",
    };
  }
  if (
    bitwardenKey &&
    (bitwardenKey.length < MIN_SECRET_LENGTH ||
      isWeakOrPlaceholderSecret(bitwardenKey))
  ) {
    return {
      valid: false,
      reason: "BITWARDEN_API_KEY must be at least 32 non-placeholder characters",
    };
  }
  if (bitwardenKey && adminKey === bitwardenKey) {
    return {
      valid: false,
      reason: "ADMIN_API_KEY and BITWARDEN_API_KEY must be distinct secrets",
    };
  }
  if (
    rawHmacSecret &&
    (rawHmacSecret.length < MIN_SECRET_LENGTH ||
      isWeakOrPlaceholderSecret(rawHmacSecret))
  ) {
    return {
      valid: false,
      reason: "HMAC_SECRET must be at least 32 non-placeholder characters",
    };
  }

  return {
    valid: true,
    adminKey,
    bitwardenKey,
    hmacSecret: rawHmacSecret || adminKey,
  };
}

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

  const rawTrackerMode = (env.DEFAULT_TRACKER_STRIPPING_MODE || "")
    .trim()
    .toLowerCase();
  const defaultTrackerStrippingMode: TrackerStrippingMode =
    rawTrackerMode === "disabled" ||
    rawTrackerMode === "pixels_only" ||
    rawTrackerMode === "full"
      ? rawTrackerMode
      : "full";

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

  const secretCheck = validateSecretConfiguration(env);
  if (!secretCheck.valid) {
    throw new Error(secretCheck.reason);
  }

  const rawFallback = ((env.ALLOW_RAW_FORWARD_FALLBACK as string | undefined) ?? "false")
    .trim()
    .toLowerCase();
  const allowRawForwardFallback = rawFallback === "true" || rawFallback === "1";

  return {
    aliasDomain,
    publicBaseUrl: parsePublicBaseUrl(env.PUBLIC_BASE_URL),
    defaultCatchAllMode,
    defaultTrackerStrippingMode,
    aliasPrefixMode,
    maxParseBytes,
    ownerEmail,
    ownerDisplayName: sanitizeHeaderDisplayName(env.OWNER_DISPLAY_NAME || ""),
    ownerRedactNames,
    adminApiKey: secretCheck.adminKey,
    bitwardenApiKey: secretCheck.bitwardenKey,
    hmacSecret: secretCheck.hmacSecret,
    allowRawForwardFallback,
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
 * Blocks empty/null senders (`<>`), control characters, oversized addresses, malformed domains,
 * the owner's own address, internal `@ALIAS_DOMAIN` (or subdomain) addresses, and automated
 * daemon/bounce senders to prevent internal routing loops and self-addressed reverse-aliases.
 */
export function isRoutableExternalAddress(
  candidate: string,
  config: Pick<AppConfig, "ownerEmail" | "aliasDomain">,
): boolean {
  const normalized = normalizeEmailAddress(candidate);
  if (
    !normalized ||
    normalized.length > 254 ||
    /[\x00-\x1f\x7f\s]/.test(normalized)
  ) {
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

  const localPart = normalized.slice(0, atIdx);
  if (
    localPart.length > 64 ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..") ||
    !DOT_ATOM_LOCAL_PART_REGEX.test(localPart)
  ) {
    return false;
  }

  if (isOwnerEmail(normalized, config.ownerEmail)) {
    return false;
  }

  const aliasDomain = config.aliasDomain.trim().toLowerCase();
  const domain = normalized.slice(atIdx + 1);
  if (domain === aliasDomain || domain.endsWith(`.${aliasDomain}`)) {
    return false;
  }

  if (
    !domain.includes(".") ||
    !/^[a-z0-9.-]+$/.test(domain) ||
    domain.startsWith(".") ||
    domain.endsWith(".") ||
    domain.includes("..")
  ) {
    return false;
  }

  const labels = domain.split(".");
  if (
    labels.some(
      (label) =>
        label.length === 0 || label.startsWith("-") || label.endsWith("-"),
    )
  ) {
    return false;
  }

  if (
    normalized.startsWith("mailer-daemon@") ||
    normalized.startsWith("postmaster@") ||
    normalized.startsWith("bounce-alert@") ||
    normalized.startsWith("cf-bounce@")
  ) {
    return false;
  }

  return true;
}

/**
 * Sanitizes an email display name for safe use in SMTP/MIME `From` or `Reply-To` headers.
 *
 * Strips CR/LF, NUL bytes, angle brackets, and quotes to prevent header injection and display
 * spoofing, collapses internal whitespace, and caps length to bound header size.
 */
export function sanitizeHeaderDisplayName(raw: string, maxChars = 200): string {
  return raw
    .replace(/[\r\n\0<>"]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxChars)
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
