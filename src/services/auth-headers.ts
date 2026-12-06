import type { AuthHeaderResult, DkimAuthResult } from "../types";

const TRUSTED_AUTHSERV_ID = "mx.cloudflare.net";

/**
 * Iteratively strips RFC 5322 parenthesized comments `( ... )` from a header value.
 *
 * Handles nested parentheses, backslash escapes (`\(`, `\)`, `\\`), and double-quoted strings
 * so spoofed sub-results hidden inside comments (e.g. `dkim=fail (dkim=pass header.d=gmail.com)`)
 * cannot fool downstream tokenizers.
 */
export function stripRfc5322Comments(input: string): string {
  if (!input) {
    return "";
  }

  let out = "";
  let commentDepth = 0;
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];

    if (commentDepth > 0) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === "(") {
        commentDepth += 1;
        continue;
      }
      if (ch === ")") {
        commentDepth -= 1;
        if (commentDepth === 0) {
          // Insert a single separator space so adjacent tokens around a comment cannot merge.
          out += " ";
        }
      }
      continue;
    }

    if (inQuotes) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      out += ch;
      continue;
    }

    if (ch === "(") {
      commentDepth = 1;
      continue;
    }

    out += ch;
  }

  return out.replace(/\s+/g, " ").trim();
}

/**
 * Checks whether a DKIM signing domain aligns with an expected sender domain.
 *
 * Normalizes leading `@` and trailing `.` characters, equates `gmail.com` and `googlemail.com`
 * strictly when `expectedDomain` is one of those two domains, and requires either an exact match
 * or a dot-anchored subdomain match (never unanchored `.endsWith()`).
 */
export function isDomainAligned(
  candidateDomain: string | null | undefined,
  expectedDomain: string | null | undefined,
): boolean {
  const candidate = normalizeDomain(candidateDomain);
  const expected = normalizeDomain(expectedDomain);
  if (!candidate || !expected) {
    return false;
  }

  if (expected === "gmail.com" || expected === "googlemail.com") {
    return (
      candidate === "gmail.com" ||
      candidate === "googlemail.com" ||
      candidate.endsWith(".gmail.com") ||
      candidate.endsWith(".googlemail.com")
    );
  }

  return candidate === expected || candidate.endsWith(`.${expected}`);
}

/**
 * Parses the topmost `Authentication-Results` header from `PostalMime`'s ordered header array.
 *
 * Inspects only the first `authentication-results` header top-to-bottom (appended by Cloudflare MX
 * at ingress) and requires an exact case-insensitive `authserv-id` match with `mx.cloudflare.net`
 * so pre-existing sender-injected `Authentication-Results` headers are never trusted.
 */
export function parseTopAuthenticationResults(
  headers: Array<{ key: string; value: string }>,
): AuthHeaderResult {
  const untrusted: AuthHeaderResult = {
    trusted: false,
    authservId: null,
    spf: "none",
    spfDomain: null,
    dkim: [],
    dmarc: "none",
    dmarcDomain: null,
  };

  const firstHeader = headers.find(
    (entry) => entry.key.toLowerCase() === "authentication-results",
  );
  if (!firstHeader) {
    return untrusted;
  }

  const stripped = stripRfc5322Comments(firstHeader.value);
  if (!stripped) {
    return untrusted;
  }

  const segments = splitOnUnquotedSemicolons(stripped);
  const authservSegment = (segments[0] ?? "").trim();
  const authservToken = authservSegment.split(/\s+/)[0]?.toLowerCase() || null;

  if (!authservToken || authservToken !== TRUSTED_AUTHSERV_ID) {
    return {
      ...untrusted,
      authservId: authservToken,
    };
  }

  let spf = "none";
  let spfDomain: string | null = null;
  let spfCount = 0;
  let dmarc = "none";
  let dmarcDomain: string | null = null;
  let dmarcCount = 0;
  const dkim: DkimAuthResult[] = [];

  for (let i = 1; i < segments.length; i++) {
    const clause = segments[i].trim();
    if (!clause || clause.toLowerCase() === "none") {
      continue;
    }

    const tokens = tokenizeWhitespaceRespectingQuotes(clause);
    if (tokens.length === 0) {
      continue;
    }

    const firstEq = tokens[0].indexOf("=");
    if (firstEq <= 0) {
      continue;
    }

    const rawMethod = tokens[0].slice(0, firstEq).toLowerCase();
    // Strip optional RFC 8601 `/version` suffix on method names (e.g. `dkim/1=pass`).
    const method = rawMethod.split("/")[0];
    const result = unquote(tokens[0].slice(firstEq + 1)).toLowerCase();
    if (!result) {
      continue;
    }

    if (method === "spf") {
      spfCount += 1;
      if (spfCount > 1) {
        // Fail closed if duplicate spf= clauses appear in the same header.
        spf = "fail";
        spfDomain = null;
        continue;
      }

      spf = result;
      let mailfromDomain: string | null = null;
      let heloDomain: string | null = null;

      for (let j = 1; j < tokens.length; j++) {
        const eqIdx = tokens[j].indexOf("=");
        if (eqIdx <= 0) {
          continue;
        }
        const propName = tokens[j].slice(0, eqIdx).toLowerCase();
        const propVal = unquote(tokens[j].slice(eqIdx + 1)).toLowerCase();
        if (!propVal || propVal === "<>") {
          continue;
        }
        if (propName === "smtp.mailfrom") {
          // RFC 8601 allows either a full address or bare domain; normalize to the domain for alignment checks.
          const atIdx = propVal.lastIndexOf("@");
          const rawDomain = atIdx >= 0 ? propVal.slice(atIdx + 1) : propVal;
          mailfromDomain = normalizeDomain(rawDomain) || null;
        } else if (propName === "smtp.helo") {
          heloDomain = normalizeDomain(propVal) || null;
        }
      }

      // Prefer smtp.mailfrom over smtp.helo because MAIL FROM is the primary DMARC SPF alignment identity.
      spfDomain = mailfromDomain ?? heloDomain;
    } else if (method === "dmarc") {
      dmarcCount += 1;
      if (dmarcCount > 1) {
        // Fail closed if duplicate dmarc= clauses appear in the same header.
        dmarc = "fail";
        dmarcDomain = null;
        continue;
      }

      dmarc = result;
      dmarcDomain = null;

      for (let j = 1; j < tokens.length; j++) {
        const eqIdx = tokens[j].indexOf("=");
        if (eqIdx <= 0) {
          continue;
        }
        const propName = tokens[j].slice(0, eqIdx).toLowerCase();
        const propVal = unquote(tokens[j].slice(eqIdx + 1)).toLowerCase();
        if (!propVal) {
          continue;
        }
        if (propName === "header.from") {
          dmarcDomain = normalizeDomain(propVal) || null;
        }
      }
    } else if (method === "dkim") {
      let domain: string | null = null;
      let identity: string | null = null;

      for (let j = 1; j < tokens.length; j++) {
        const eqIdx = tokens[j].indexOf("=");
        if (eqIdx <= 0) {
          continue;
        }
        const propName = tokens[j].slice(0, eqIdx).toLowerCase();
        const propVal = unquote(tokens[j].slice(eqIdx + 1)).toLowerCase();
        if (!propVal) {
          continue;
        }
        if (propName === "header.d") {
          domain = normalizeDomain(propVal) || null;
        } else if (propName === "header.i") {
          identity = propVal;
        }
      }

      dkim.push({ result, domain, identity });
    }
  }

  return {
    trusted: true,
    authservId: authservToken,
    spf,
    spfDomain,
    dkim,
    dmarc,
    dmarcDomain,
  };
}

function normalizeDomain(raw: string | null | undefined): string {
  return (raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/^@+/, "")
    .replace(/\.+$/, "");
}

function unquote(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/\\(.)/g, "$1").trim();
  }
  return trimmed;
}

function splitOnUnquotedSemicolons(input: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuotes) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      current += ch;
    } else if (ch === ";") {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }

  parts.push(current);
  return parts;
}

function tokenizeWhitespaceRespectingQuotes(input: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuotes) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      current += ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}
