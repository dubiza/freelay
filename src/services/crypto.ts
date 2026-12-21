import { RESERVED_LOCAL_PARTS } from "./alias-generator";

const textEncoder = new TextEncoder();
const LOCAL_PART_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
// Largest multiple of 36 <= 256 so modulo reduction has zero modulo bias.
const REJECTION_LIMIT = 256 - (256 % LOCAL_PART_ALPHABET.length);
const DEFAULT_SESSION_TTL_SECONDS = 2_592_000; // 30 days
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const JTI_HEX_REGEX = /^[0-9a-f]{16}$/;
const HKDF_SALT = "freelay-hkdf-salt-v1";
const SESSION_HKDF_INFO = "freelay-session-key-v2";
const UNSUB_HKDF_INFO = "freelay-unsub-key-v2";

/**
 * Compares two strings in constant time by hashing both with SHA-256 and comparing
 * the fixed 32-byte digests without early exit.
 *
 * Uses Cloudflare's `crypto.subtle.timingSafeEqual` when available and falls back to
 * a constant-time XOR accumulator in standard Node.js Web Crypto runtimes.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  if (!a || !b) {
    return false;
  }

  const [digestA, digestB] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(a)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(b)),
  ]);

  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(digestA, digestB);
  }

  const bytesA = new Uint8Array(digestA);
  const bytesB = new Uint8Array(digestB);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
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
 * Derives an HKDF-SHA256 subkey scoped by `info` and signs `message` with HMAC-SHA256.
 *
 * Isolates cryptographic subkeys per purpose (`session` vs `unsubscribe`) so sharing a root
 * `ADMIN_API_KEY` never exposes cross-protocol signature reuse.
 */
export async function hmacHkdfHex(
  secret: string,
  info: string,
  message: string,
): Promise<string> {
  if (!secret) {
    throw new Error("HMAC secret must not be empty");
  }

  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    "HKDF",
    false,
    ["deriveBits"],
  );

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: textEncoder.encode(HKDF_SALT),
      info: textEncoder.encode(info),
    },
    baseKey,
    256,
  );

  const signingKey = await crypto.subtle.importKey(
    "raw",
    derivedBits,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    signingKey,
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
 * Signs a versioned, epoch-bound session cookie token (`v2.<epoch>.<expiresAt>.<jti>.<sig>`)
 * using an HKDF-SHA256 derived session key.
 */
export async function signSessionToken(
  secret: string,
  ttlSeconds = DEFAULT_SESSION_TTL_SECONDS,
  epoch = 1,
): Promise<{ token: string; expiresAt: number; epoch: number }> {
  const ttl =
    Number.isFinite(ttlSeconds) && ttlSeconds > 0
      ? Math.floor(ttlSeconds)
      : DEFAULT_SESSION_TTL_SECONDS;
  const normalizedEpoch =
    Number.isSafeInteger(epoch) && epoch >= 1 ? epoch : 1;
  const expiresAt = Math.floor(Date.now() / 1000) + ttl;
  const jtiBytes = new Uint8Array(8);
  crypto.getRandomValues(jtiBytes);
  const jti = bytesToHex(jtiBytes);

  const sig = await hmacHkdfHex(
    secret,
    SESSION_HKDF_INFO,
    `freelay-session-v2:${normalizedEpoch}:${expiresAt}:${jti}`,
  );
  return {
    token: `v2.${normalizedEpoch}.${expiresAt}.${jti}.${sig}`,
    expiresAt,
    epoch: normalizedEpoch,
  };
}

/**
 * Verifies a `v2` session cookie token's format, expiration, HKDF-derived signature, and
 * optional server-side `expectedEpoch` (revoking older cookies after logout).
 */
export async function verifySessionToken(
  secret: string,
  token: string,
  opts?: { nowSeconds?: number; expectedEpoch?: number } | number,
): Promise<boolean> {
  if (!secret || !token) {
    return false;
  }

  const normalizedOpts =
    typeof opts === "number" ? { nowSeconds: opts } : (opts ?? {});
  const nowSeconds = normalizedOpts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expectedEpoch = normalizedOpts.expectedEpoch;

  const parts = token.split(".");
  if (parts.length !== 5) {
    return false;
  }

  const [version, epochStr, expiresStr, jti, sig] = parts;
  if (
    version !== "v2" ||
    !/^\d+$/.test(epochStr) ||
    !/^\d+$/.test(expiresStr) ||
    !JTI_HEX_REGEX.test(jti) ||
    !SHA256_HEX_REGEX.test(sig)
  ) {
    return false;
  }

  const epoch = Number.parseInt(epochStr, 10);
  const expiresUnix = Number.parseInt(expiresStr, 10);
  if (
    !Number.isSafeInteger(epoch) ||
    epoch < 1 ||
    !Number.isSafeInteger(expiresUnix) ||
    expiresUnix <= nowSeconds
  ) {
    return false;
  }

  const expectedSig = await hmacHkdfHex(
    secret,
    SESSION_HKDF_INFO,
    `freelay-session-v2:${epochStr}:${expiresStr}:${jti}`,
  );
  const signatureMatches = await constantTimeEqual(sig, expectedSig);
  return (
    signatureMatches &&
    (expectedEpoch === undefined || epoch === expectedEpoch)
  );
}

/**
 * Signs a versioned RFC 8058 one-click unsubscribe token (`<aliasId>.<version>.<sig>`)
 * using an HKDF-SHA256 derived unsubscribe key so re-enabling an alias invalidates old links.
 */
export async function signUnsubscribeToken(
  secret: string,
  aliasId: string,
  unsubVersion = 1,
): Promise<string> {
  if (!aliasId) {
    throw new Error("aliasId must not be empty");
  }
  const ver =
    Number.isSafeInteger(unsubVersion) && unsubVersion >= 1 ? unsubVersion : 1;
  const sig = await hmacHkdfHex(
    secret,
    UNSUB_HKDF_INFO,
    `freelay-unsub-v2:${aliasId}:${ver}`,
  );
  return `${aliasId}.${ver}.${sig}`;
}

/**
 * Parses and verifies a versioned RFC 8058 unsubscribe token (`<aliasId>.<version>.<sig>`),
 * returning `{ aliasId, version }` or `null` if malformed or invalid.
 */
export async function parseAndVerifyUnsubscribeToken(
  secret: string,
  token: string,
): Promise<{ aliasId: string; version: number } | null> {
  if (!secret || !token) {
    return null;
  }

  const lastDot = token.lastIndexOf(".");
  if (lastDot <= 0) {
    return null;
  }
  const secondLastDot = token.lastIndexOf(".", lastDot - 1);
  if (secondLastDot <= 0) {
    return null;
  }

  const aliasId = token.slice(0, secondLastDot);
  const verStr = token.slice(secondLastDot + 1, lastDot);
  const sig = token.slice(lastDot + 1);
  if (
    aliasId.length === 0 ||
    !/^\d+$/.test(verStr) ||
    !SHA256_HEX_REGEX.test(sig)
  ) {
    return null;
  }

  const version = Number.parseInt(verStr, 10);
  if (!Number.isSafeInteger(version) || version < 1) {
    return null;
  }

  const expectedSig = await hmacHkdfHex(
    secret,
    UNSUB_HKDF_INFO,
    `freelay-unsub-v2:${aliasId}:${version}`,
  );
  const valid = await constantTimeEqual(sig, expectedSig);
  return valid ? { aliasId, version } : null;
}

/**
 * Verifies an RFC 8058 unsubscribe token (optionally enforcing `expectedVersion`) and returns
 * the embedded `aliasId`, or `null` if invalid or superseded.
 */
export async function verifyUnsubscribeToken(
  secret: string,
  token: string,
  expectedVersion?: number,
): Promise<string | null> {
  const parsed = await parseAndVerifyUnsubscribeToken(secret, token);
  if (!parsed) {
    return null;
  }
  if (expectedVersion !== undefined && parsed.version !== expectedVersion) {
    return null;
  }
  return parsed.aliasId;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}
