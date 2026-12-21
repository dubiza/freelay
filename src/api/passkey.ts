import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { Hono } from "hono";
import { logStructured, parseConfig, validateSecretConfiguration } from "../config";
import { FreelayRepository } from "../db/repository";
import { signSessionToken } from "../services/crypto";
import {
  PayloadTooLargeError,
  authenticateRequest,
  buildSessionCookie,
  checkAuthRateLimit,
  jsonError,
  readBoundedBodyText,
  verifyCsrf,
} from "./middleware";
import type { AdminEnv } from "./tailscale";

const CHALLENGE_TTL_SECONDS = 300; // 5 minutes
const MAX_PASSKEY_LABEL_LENGTH = 80;

interface PasskeyRow {
  id: string;
  public_key: string;
  counter: number;
  device_type: string;
  backed_up: number;
  transports: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
}

interface ChallengeRow {
  id: string;
  challenge: string;
  kind: "registration" | "authentication";
  expires_at: number;
}

/** Encodes raw bytes as unpadded base64url (works in both Workers and Node.js). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decodes an unpadded or padded base64url string back into a `Uint8Array`. */
export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const binary = atob(normalized + "=".repeat(padLen));
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function parseTransports(raw: string): AuthenticatorTransport[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is AuthenticatorTransport => typeof v === "string");
    }
  } catch {
    // Ignore malformed transport metadata; browser falls back cleanly.
  }
  return [];
}

function resolveWebAuthnRp(requestUrl: string, env: AdminEnv): {
  rpID: string;
  expectedOrigin: string;
} {
  const url = new URL(requestUrl);
  const rpID = (env.WEBAUTHN_RP_ID ?? "").trim() || url.hostname;
  const expectedOrigin = (env.WEBAUTHN_ORIGIN ?? "").trim() || url.origin;
  return { rpID, expectedOrigin };
}

async function listPasskeys(db: D1Database): Promise<PasskeyRow[]> {
  const result = await db
    .prepare(
      "SELECT id, public_key, counter, device_type, backed_up, transports, label, created_at, last_used_at FROM passkeys ORDER BY created_at ASC",
    )
    .all<PasskeyRow>();
  return result.results ?? [];
}

async function storeChallenge(
  db: D1Database,
  challenge: string,
  kind: "registration" | "authentication",
): Promise<string> {
  const id = crypto.randomUUID();
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = nowSec + CHALLENGE_TTL_SECONDS;

  // Prune expired challenges opportunistically alongside inserting the new one.
  await db.batch([
    db.prepare("DELETE FROM webauthn_challenges WHERE expires_at <= ?").bind(nowSec),
    db
      .prepare(
        "INSERT INTO webauthn_challenges (id, challenge, kind, expires_at) VALUES (?, ?, ?, ?)",
      )
      .bind(id, challenge, kind, expiresAt),
  ]);
  return id;
}

async function consumeChallenge(
  db: D1Database,
  challengeId: string,
  expectedKind: "registration" | "authentication",
): Promise<string | null> {
  const nowSec = Math.floor(Date.now() / 1000);
  const [selectRes] = await db.batch([
    db
      .prepare(
        "SELECT id, challenge, kind, expires_at FROM webauthn_challenges WHERE id = ? AND kind = ? AND expires_at > ?",
      )
      .bind(challengeId, expectedKind, nowSec),
    db.prepare("DELETE FROM webauthn_challenges WHERE id = ?").bind(challengeId),
  ]);

  const rows = (selectRes?.results ?? []) as ChallengeRow[];
  return rows[0]?.challenge ?? null;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown> | null> {
  const text = await readBoundedBodyText(request);
  if (!text.trim()) {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Registers WebAuthn Passkey registration, authentication, and credential management routes
 * for the private Tailscale admin server.
 */
export function registerPasskeyRoutes(app: Hono<{ Bindings: AdminEnv }>): void {
  app.get("/api/auth/passkey/status", async (c) => {
    const passkeys = await listPasskeys(c.env.DB);
    return c.json({
      passkeyCount: passkeys.length,
      bootstrapMode: passkeys.length === 0,
      tailscaleUser: c.req.header("Tailscale-User-Login") ?? null,
    });
  });

  app.post("/api/auth/passkey/register/options", async (c) => {
    if (!verifyCsrf(c.req.raw)) {
      return jsonError(403, "Cross-origin request blocked");
    }

    const secretCheck = validateSecretConfiguration(c.env);
    if (!secretCheck.valid) {
      return jsonError(500, "Server authentication misconfigured");
    }

    const existing = await listPasskeys(c.env.DB);
    if (existing.length > 0) {
      // Once at least one passkey exists, enrolling additional passkeys requires an active admin session.
      const auth = await authenticateRequest(c.req.raw, c.env, "admin");
      if (!auth.ok) {
        return auth.response;
      }
    }

    const config = parseConfig(c.env);
    const { rpID } = resolveWebAuthnRp(c.req.url, c.env);

    const options = await generateRegistrationOptions({
      rpName: "freelay",
      rpID,
      userName: config.ownerEmail,
      userDisplayName: "FreeLay Admin",
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      excludeCredentials: existing.map((pk) => ({
        id: pk.id,
        transports: parseTransports(pk.transports),
      })),
    });

    const challengeId = await storeChallenge(
      c.env.DB,
      options.challenge,
      "registration",
    );

    return c.json({ challengeId, options }, 200);
  });

  app.post("/api/auth/passkey/register/verify", async (c) => {
    if (!verifyCsrf(c.req.raw)) {
      return jsonError(403, "Cross-origin request blocked");
    }

    const secretCheck = validateSecretConfiguration(c.env);
    if (!secretCheck.valid) {
      return jsonError(500, "Server authentication misconfigured");
    }

    const existing = await listPasskeys(c.env.DB);
    if (existing.length > 0) {
      const auth = await authenticateRequest(c.req.raw, c.env, "admin");
      if (!auth.ok) {
        return auth.response;
      }
    }

    let body: Record<string, unknown> | null;
    try {
      body = await readJsonBody(c.req.raw);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonError(413, "Request body too large");
      }
      throw err;
    }

    const challengeId = typeof body?.challengeId === "string" ? body.challengeId.trim() : "";
    const response = body?.response as RegistrationResponseJSON | undefined;
    const rawLabel = typeof body?.label === "string" ? body.label.trim() : "";
    const label = rawLabel.slice(0, MAX_PASSKEY_LABEL_LENGTH) || "Passkey";

    if (!challengeId || !response || typeof response !== "object") {
      return jsonError(400, "challengeId and WebAuthn registration response are required");
    }

    const expectedChallenge = await consumeChallenge(
      c.env.DB,
      challengeId,
      "registration",
    );
    if (!expectedChallenge) {
      return jsonError(400, "Registration challenge expired or invalid");
    }

    const { rpID, expectedOrigin } = resolveWebAuthnRp(c.req.url, c.env);

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response,
        expectedChallenge,
        expectedOrigin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch (err) {
      logStructured("warn", "passkey_registration_verify_failed", {
        message: err instanceof Error ? err.message : String(err),
      });
      return jsonError(400, "Passkey registration verification failed");
    }

    if (!verification.verified || !verification.registrationInfo) {
      return jsonError(400, "Passkey registration could not be verified");
    }

    const { credential, credentialDeviceType, credentialBackedUp } =
      verification.registrationInfo;

    const transports = JSON.stringify(credential.transports ?? []);
    const publicKeyB64 = bytesToBase64Url(credential.publicKey);

    await c.env.DB.prepare(
      `INSERT INTO passkeys (id, public_key, counter, device_type, backed_up, transports, label)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        credential.id,
        publicKeyB64,
        credential.counter,
        credentialDeviceType,
        credentialBackedUp ? 1 : 0,
        transports,
        label,
      )
      .run();

    const repo = new FreelayRepository(c.env.DB);
    const epoch = await repo.getSessionEpoch();
    const session = await signSessionToken(secretCheck.hmacSecret, undefined, epoch);

    logStructured("log", "passkey_registered", {
      credentialId: credential.id.slice(0, 12),
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
    });

    const headers = new Headers({
      "Content-Type": "application/json",
      "Set-Cookie": buildSessionCookie(session.token, c.req.url),
    });
    return new Response(
      JSON.stringify({
        verified: true,
        credential: {
          id: credential.id,
          label,
          deviceType: credentialDeviceType,
          backedUp: credentialBackedUp,
        },
      }),
      { status: 201, headers },
    );
  });

  app.post("/api/auth/passkey/login/options", async (c) => {
    if (!verifyCsrf(c.req.raw)) {
      return jsonError(403, "Cross-origin request blocked");
    }

    const existing = await listPasskeys(c.env.DB);
    if (existing.length === 0) {
      return jsonError(400, "No passkeys registered yet. Register your first passkey first.");
    }

    const { rpID } = resolveWebAuthnRp(c.req.url, c.env);
    const options = await generateAuthenticationOptions({
      rpID,
      userVerification: "required",
      allowCredentials: existing.map((pk) => ({
        id: pk.id,
        transports: parseTransports(pk.transports),
      })),
    });

    const challengeId = await storeChallenge(
      c.env.DB,
      options.challenge,
      "authentication",
    );

    return c.json({ challengeId, options }, 200);
  });

  app.post("/api/auth/passkey/login/verify", async (c) => {
    if (!verifyCsrf(c.req.raw)) {
      return jsonError(403, "Cross-origin request blocked");
    }

    const secretCheck = validateSecretConfiguration(c.env);
    if (!secretCheck.valid) {
      return jsonError(500, "Server authentication misconfigured");
    }

    let body: Record<string, unknown> | null;
    try {
      body = await readJsonBody(c.req.raw);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonError(413, "Request body too large");
      }
      throw err;
    }

    const challengeId = typeof body?.challengeId === "string" ? body.challengeId.trim() : "";
    const response = body?.response as AuthenticationResponseJSON | undefined;
    if (!challengeId || !response || typeof response !== "object" || typeof response.id !== "string") {
      return jsonError(400, "challengeId and WebAuthn authentication response are required");
    }

    const expectedChallenge = await consumeChallenge(
      c.env.DB,
      challengeId,
      "authentication",
    );
    if (!expectedChallenge) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return jsonError(401, "Authentication challenge expired or invalid");
    }

    const passkey = await c.env.DB.prepare(
      "SELECT id, public_key, counter, device_type, backed_up, transports, label, created_at, last_used_at FROM passkeys WHERE id = ?",
    )
      .bind(response.id)
      .first<PasskeyRow>();

    if (!passkey) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return jsonError(401, "Unknown passkey credential");
    }

    const { rpID, expectedOrigin } = resolveWebAuthnRp(c.req.url, c.env);

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge,
        expectedOrigin,
        expectedRPID: rpID,
        requireUserVerification: true,
        credential: {
          id: passkey.id,
          publicKey: base64UrlToBytes(passkey.public_key),
          counter: passkey.counter,
          transports: parseTransports(passkey.transports),
        },
      });
    } catch (err) {
      logStructured("warn", "passkey_login_verify_failed", {
        credentialId: passkey.id.slice(0, 12),
        message: err instanceof Error ? err.message : String(err),
      });
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return jsonError(401, "Passkey verification failed");
    }

    if (!verification.verified) {
      const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
      if (rateLimited) {
        return rateLimited;
      }
      return jsonError(401, "Passkey verification failed");
    }

    await c.env.DB.prepare(
      "UPDATE passkeys SET counter = ?, last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
    )
      .bind(verification.authenticationInfo.newCounter, passkey.id)
      .run();

    const repo = new FreelayRepository(c.env.DB);
    const epoch = await repo.getSessionEpoch();
    const session = await signSessionToken(secretCheck.hmacSecret, undefined, epoch);

    const headers = new Headers({
      "Content-Type": "application/json",
      "Set-Cookie": buildSessionCookie(session.token, c.req.url),
    });
    return new Response(JSON.stringify({ authenticated: true }), {
      status: 200,
      headers,
    });
  });

  app.get("/api/manage/passkeys", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const passkeys = await listPasskeys(c.env.DB);
    return c.json({
      passkeys: passkeys.map((pk) => ({
        id: pk.id,
        label: pk.label,
        device_type: pk.device_type,
        backed_up: pk.backed_up === 1,
        created_at: pk.created_at,
        last_used_at: pk.last_used_at,
      })),
    });
  });

  app.delete("/api/manage/passkeys/:id", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const id = c.req.param("id");
    const existing = await listPasskeys(c.env.DB);
    if (!existing.some((pk) => pk.id === id)) {
      return jsonError(404, "Passkey not found");
    }
    if (existing.length <= 1) {
      return jsonError(
        409,
        "Cannot delete your last passkey. Register a replacement passkey first.",
      );
    }

    await c.env.DB.prepare("DELETE FROM passkeys WHERE id = ?").bind(id).run();
    return c.json({ ok: true, deleted: id }, 200);
  });
}
