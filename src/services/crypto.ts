import { RESERVED_LOCAL_PARTS } from "./alias-generator";

const textEncoder = new TextEncoder();
const LOCAL_PART_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
// Largest multiple of 36 <= 256 so modulo reduction has zero modulo bias.
const REJECTION_LIMIT = 256 - (256 % LOCAL_PART_ALPHABET.length);
const DEFAULT_SESSION_TTL_SECONDS = 2_592_000; // 30 days
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

/**
 * Compares two strings in constant time by hashing both with SHA-256 and calling
 * `crypto.subtle.timingSafeEqual`.
 *
 * Hashing normalizes variable-length secrets to fixed 32-byte digests so neither
 * string length nor prefix similarity leaks over timing channels.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  if (!a || !b) {
    return false;
  }

  const [digestA, digestB] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(a)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(b)),
  ]);

  return crypto.subtle.timingSafeEqual(digestA, digestB);
}

/**
 * Computes a domain-separated HMAC-SHA256 digest and returns lowercase hexadecimal.
 */
export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  if (!secret) {
    throw new Error("HMAC secret must not be empty");
  }

  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(message),
  );

  return bytesToHex(new Uint8Array(signature));
}

/**
 * Generates a 128-bit CSPRNG reverse-alias token formatted as 32 lowercase hex characters.
 */
export function generateReverseAliasToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Generates an unbiased random alias local-part over `[a-z0-9]` using CSPRNG rejection sampling.
 *
 * Retries automatically if a candidate collides with reserved infrastructure names or the
 * `ra_` reverse-alias namespace prefix.
 */
export function generateRandomLocalPart(length = 8): string {
  if (!Number.isInteger(length) || length < 1 || length > 64) {
    throw new RangeError("Local-part length must be an integer between 1 and 64");
  }

  for (;;) {
    let candidate = "";
    // Request a slight surplus of random bytes to minimize extra CSPRNG calls on rejection.
    const batchSize = Math.max(16, length * 2);
    while (candidate.length < length) {
      const bytes = new Uint8Array(batchSize);
      crypto.getRandomValues(bytes);
      for (const byte of bytes) {
        if (byte >= REJECTION_LIMIT) {
          continue;
        }
        candidate += LOCAL_PART_ALPHABET[byte % LOCAL_PART_ALPHABET.length];
        if (candidate.length === length) {
          break;
        }
      }
    }

    if (candidate.startsWith("ra_") || RESERVED_LOCAL_PARTS.has(candidate)) {
      continue;
    }

    return candidate;
  }
}

/**
 * Generates a 128-bit Base64 nonce for per-response Content-Security-Policy headers.
 */
export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/**
 * Signs a domain-separated session cookie token (`freelay-session-v1:<expires_unix>`).
 */
export async function signSessionToken(
  adminKey: string,
  ttlSeconds = DEFAULT_SESSION_TTL_SECONDS,
): Promise<{ token: string; expiresAt: number }> {
  const ttl =
    Number.isFinite(ttlSeconds) && ttlSeconds > 0
      ? Math.floor(ttlSeconds)
      : DEFAULT_SESSION_TTL_SECONDS;
  const expiresAt = Math.floor(Date.now() / 1000) + ttl;
  const signature = await hmacSha256Hex(
    adminKey,
    `freelay-session-v1:${expiresAt}`,
  );
  return {
    token: `${expiresAt}.${signature}`,
    expiresAt,
  };
}

/**
 * Verifies a session cookie token's expiration and domain-separated HMAC-SHA256 signature.
 */
export async function verifySessionToken(
  adminKey: string,
  token: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  if (!adminKey || !token) {
    return false;
  }

  const parts = token.split(".");
  if (parts.length !== 2) {
    return false;
  }

  const [expiresStr, providedSig] = parts;
  if (!/^\d+$/.test(expiresStr) || !SHA256_HEX_REGEX.test(providedSig)) {
    return false;
  }

  const expiresUnix = Number.parseInt(expiresStr, 10);
  if (!Number.isSafeInteger(expiresUnix) || expiresUnix <= nowSeconds) {
    return false;
  }

  const expectedSig = await hmacSha256Hex(
    adminKey,
    `freelay-session-v1:${expiresStr}`,
  );
  return constantTimeEqual(providedSig, expectedSig);
}

/**
 * Signs a domain-separated RFC 8058 one-click unsubscribe token (`freelay-unsub-v1:<alias_id>`).
 */
export async function signUnsubscribeToken(
  adminKey: string,
  aliasId: string,
): Promise<string> {
  if (!aliasId) {
    throw new Error("aliasId must not be empty");
  }
  const signature = await hmacSha256Hex(adminKey, `freelay-unsub-v1:${aliasId}`);
  return `${aliasId}.${signature}`;
}

/**
 * Verifies an RFC 8058 unsubscribe token and returns the embedded `aliasId`, or `null` if invalid.
 */
export async function verifyUnsubscribeToken(
  adminKey: string,
  token: string,
): Promise<string | null> {
  if (!adminKey || !token) {
    return null;
  }

  const dotIdx = token.lastIndexOf(".");
  if (dotIdx <= 0) {
    return null;
  }

  const aliasId = token.slice(0, dotIdx);
  const providedSig = token.slice(dotIdx + 1);
  if (!aliasId || !SHA256_HEX_REGEX.test(providedSig)) {
    return null;
  }

  const expectedSig = await hmacSha256Hex(
    adminKey,
    `freelay-unsub-v1:${aliasId}`,
  );
  const valid = await constantTimeEqual(providedSig, expectedSig);
  return valid ? aliasId : null;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}
