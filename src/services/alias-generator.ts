import type { AliasPrefixMode } from "../types";
import { generateRandomLocalPart } from "./crypto";

/**
 * Reserved operational local-parts that must never be randomly generated, user-created,
 * or auto-created by catch-all rules.
 */
export const RESERVED_LOCAL_PARTS: ReadonlySet<string> = new Set([
  "postmaster",
  "abuse",
  "hostmaster",
  "webmaster",
  "mailer-daemon",
  "dmarc",
  "noreply",
  "no-reply",
  "bounce-alert",
  "cf-bounce",
]);

const LOCAL_PART_CHAR_REGEX = /^[a-z0-9._+-]+$/;
const CATCH_ALL_PATTERN_REGEX = /^[a-z0-9._+\-*?]+$/;
const ALLOWED_LOCAL_CHAR_SINGLE_REGEX = /^[a-z0-9._+-]$/;
const IPV4_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const REVERSE_DNS_ROOTS: ReadonlySet<string> = new Set([
  "com",
  "org",
  "net",
  "io",
  "app",
  "co",
  "gov",
  "edu",
]);

const MULTI_PART_PUBLIC_SUFFIXES: readonly string[] = [
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "ne.jp",
  "co.nz",
  "com.br",
  "co.in",
  "com.sg",
  "com.mx",
  "co.za",
];

/**
 * Returns `true` when `localPart` falls into the reserved `ra_` reverse-alias namespace
 * or matches a reserved infrastructure local-part.
 */
export function isReservedLocalPart(localPart: string): boolean {
  const normalized = localPart.trim().toLowerCase();
  return normalized.startsWith("ra_") || RESERVED_LOCAL_PARTS.has(normalized);
}

/**
 * Validates an alias local-part against RFC 5321 constraints, the `ra_` reverse-alias prefix ban,
 * reserved infrastructure names, and the 254-character total email length limit.
 *
 * Note: `"ra.x8k2m9"` is valid because it begins with `"ra."`, not `"ra_"`.
 */
export function validateLocalPart(
  localPart: string,
  domain: string,
): { valid: true; normalized: string } | { valid: false; reason: string } {
  const normalized = localPart.trim().toLowerCase();
  const normalizedDomain = domain.trim().toLowerCase();

  if (normalized.length < 1 || normalized.length > 64) {
    return { valid: false, reason: "Local-part must be between 1 and 64 characters" };
  }

  if (!LOCAL_PART_CHAR_REGEX.test(normalized)) {
    return {
      valid: false,
      reason: "Local-part may only contain a-z, 0-9, '.', '_', '+', and '-'",
    };
  }

  if (normalized.startsWith(".") || normalized.endsWith(".")) {
    return { valid: false, reason: "Local-part must not start or end with a dot" };
  }

  if (normalized.includes("..")) {
    return { valid: false, reason: "Local-part must not contain consecutive dots" };
  }

  if (normalized.startsWith("ra_")) {
    return { valid: false, reason: "Local-part must not start with reserved prefix 'ra_'" };
  }

  if (RESERVED_LOCAL_PARTS.has(normalized)) {
    return { valid: false, reason: "Local-part is a reserved operational address" };
  }

  if (!normalizedDomain || normalized.length + 1 + normalizedDomain.length > 254) {
    return { valid: false, reason: "Full email address exceeds 254 characters" };
  }

  return { valid: true, normalized };
}

/**
 * Validates a wildcard catch-all rule pattern (`[a-z0-9._+-*?]`, length `1..64`).
 *
 * Rejects the `ra_` prefix, direct matches to reserved infrastructure names, and
 * leading, trailing, or consecutive dots outside wildcards.
 */
export function validateCatchAllPattern(
  pattern: string,
): { valid: true; normalized: string } | { valid: false; reason: string } {
  const normalized = pattern.trim().toLowerCase();

  if (normalized.length < 1 || normalized.length > 64) {
    return { valid: false, reason: "Pattern must be between 1 and 64 characters" };
  }

  if (!CATCH_ALL_PATTERN_REGEX.test(normalized)) {
    return {
      valid: false,
      reason: "Pattern may only contain a-z, 0-9, '.', '_', '+', '-', '*', and '?'",
    };
  }

  if (normalized.startsWith("ra_")) {
    return { valid: false, reason: "Pattern must not start with reserved prefix 'ra_'" };
  }

  if (RESERVED_LOCAL_PARTS.has(normalized)) {
    return { valid: false, reason: "Pattern must not match a reserved operational address" };
  }

  if (normalized.startsWith(".") || normalized.endsWith(".")) {
    return { valid: false, reason: "Pattern must not start or end with a dot" };
  }

  if (normalized.includes("..")) {
    return { valid: false, reason: "Pattern must not contain consecutive dots" };
  }

  return { valid: true, normalized };
}

/**
 * ReDoS-safe, case-insensitive glob matcher for catch-all local-part rules.
 *
 * Equivalent to `^(?:...)$` where `*` matches `[a-z0-9._+-]*` and `?` matches `[a-z0-9._+-]`,
 * implemented iteratively in bounded O(N * M) time without regex backtracking.
 */
export function matchesCatchAllPattern(localPart: string, pattern: string): boolean {
  const normLocal = localPart.trim().toLowerCase();
  const rawPattern = pattern.trim().toLowerCase();

  if (!normLocal || !rawPattern) {
    return false;
  }

  // Collapse adjacent '*' wildcards to keep backtracking bounded.
  const normPattern = rawPattern.replace(/\*+/g, "*");

  let li = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (li < normLocal.length) {
    const pChar = pi < normPattern.length ? normPattern[pi] : "";
    const lChar = normLocal[li];

    if (
      pi < normPattern.length &&
      (pChar === lChar || (pChar === "?" && ALLOWED_LOCAL_CHAR_SINGLE_REGEX.test(lChar)))
    ) {
      li += 1;
      pi += 1;
    } else if (pi < normPattern.length && pChar === "*") {
      starIdx = pi;
      matchIdx = li;
      pi += 1;
    } else if (starIdx !== -1 && ALLOWED_LOCAL_CHAR_SINGLE_REGEX.test(normLocal[matchIdx])) {
      pi = starIdx + 1;
      matchIdx += 1;
      li = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < normPattern.length && normPattern[pi] === "*") {
    pi += 1;
  }

  return pi === normPattern.length;
}

/**
 * Extracts a sanitized `[a-z0-9]` brand label (max 20 chars) from an `androidapp://` URI,
 * HTTP(S) URL, or bare hostname.
 *
 * Ignores `localhost`, IPv4/IPv6 addresses, and arbitrary non-domain prose.
 */
export function extractBrandFromInput(input: string): string | null {
  const raw = input.trim();
  if (!raw) {
    return null;
  }

  if (raw.toLowerCase().startsWith("androidapp://")) {
    const pkg = raw
      .slice("androidapp://".length)
      .split(/[/?#]/)[0]
      .trim()
      .toLowerCase();
    if (!pkg) {
      return null;
    }

    const segments = pkg.split(".").filter(Boolean);
    if (segments.length >= 2 && REVERSE_DNS_ROOTS.has(segments[0])) {
      if (segments[1].length < 2) {
        return null;
      }
      return sanitizeBrandLabel(segments[1]);
    }

    if (segments.length >= 1 && !REVERSE_DNS_ROOTS.has(segments[0])) {
      return sanitizeBrandLabel(segments[0]);
    }
    return null;
  }

  const host = parseHostnameCandidate(raw);
  if (!host) {
    return null;
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    IPV4_REGEX.test(host) ||
    host.includes(":") ||
    host.startsWith("[")
  ) {
    return null;
  }

  if (!host.includes(".")) {
    return null;
  }

  let normalizedHost = host;
  while (normalizedHost.startsWith("www.")) {
    normalizedHost = normalizedHost.slice(4);
  }
  if (!normalizedHost.includes(".")) {
    return null;
  }

  let registrablePrefix: string | null = null;
  for (const suffix of MULTI_PART_PUBLIC_SUFFIXES) {
    if (normalizedHost.endsWith(`.${suffix}`)) {
      registrablePrefix = normalizedHost.slice(0, -(suffix.length + 1));
      break;
    }
  }

  if (registrablePrefix === null) {
    const lastDot = normalizedHost.lastIndexOf(".");
    if (lastDot <= 0) {
      return null;
    }
    registrablePrefix = normalizedHost.slice(0, lastDot);
  }

  const labels = registrablePrefix.split(".").filter(Boolean);
  if (labels.length === 0) {
    return null;
  }

  return sanitizeBrandLabel(labels[labels.length - 1]);
}

/**
 * Extracts a brand prefix from a Bitwarden `note` / `description` string by inspecting
 * `Website: <target>` lines or explicit URL/domain tokens while ignoring arbitrary prose.
 */
export function extractNoteSource(note: string | undefined): string | null {
  if (!note) {
    return null;
  }

  const trimmed = note.trim();
  if (!trimmed) {
    return null;
  }

  const websiteMatch = trimmed.match(/website\s*:\s*([^\s,;<>"]+)/i);
  if (websiteMatch?.[1]) {
    const brand = extractBrandFromInput(websiteMatch[1]);
    if (brand) {
      return brand;
    }
  }

  const uriMatches = trimmed.match(/(?:https?|androidapp):\/\/[^\s<>"')]+/gi);
  if (uriMatches) {
    for (const uri of uriMatches) {
      const brand = extractBrandFromInput(uri);
      if (brand) {
        return brand;
      }
    }
  }

  // Require an alphabetic TLD so numeric sequences (IPv4, version strings, prices) are ignored.
  const domainMatches = trimmed.match(/(?<![@\w])(?:[a-z0-9-]+\.)+[a-z]{2,24}(?![\w])/gi);
  if (domainMatches) {
    for (const candidate of domainMatches) {
      const brand = extractBrandFromInput(candidate);
      if (brand) {
        return brand;
      }
    }
  }

  return null;
}

/**
 * Builds a candidate alias local-part according to `ALIAS_PREFIX_MODE` and an optional brand prefix.
 */
export function buildCandidateLocalPart(opts: {
  brand?: string | null;
  prefixMode: AliasPrefixMode;
  randomSuffixLength?: number;
}): string {
  const cleanBrand = opts.brand ? sanitizeBrandLabel(opts.brand) : null;
  if (opts.prefixMode === "hostname" && cleanBrand) {
    const suffixLength = opts.randomSuffixLength ?? 6;
    return `${cleanBrand}.${generateRandomLocalPart(suffixLength)}`;
  }

  const randomLength = opts.randomSuffixLength ?? 8;
  return generateRandomLocalPart(randomLength);
}

function parseHostnameCandidate(raw: string): string | null {
  if (/\s/.test(raw)) {
    return null;
  }

  if (raw.includes("://")) {
    try {
      const url = new URL(raw);
      if (url.protocol !== "http:" && url.protocol !== "https:") {
        return null;
      }
      return url.hostname.toLowerCase().replace(/\.+$/, "");
    } catch {
      return null;
    }
  }

  const authorityPart = raw.split(/[/?#]/)[0];
  if (!authorityPart || authorityPart.includes("@") || !authorityPart.includes(".")) {
    return null;
  }

  try {
    const url = new URL(`https://${raw}`);
    return url.hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return null;
  }
}

function sanitizeBrandLabel(raw: string): string | null {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20);
  return cleaned.length > 0 ? cleaned : null;
}
