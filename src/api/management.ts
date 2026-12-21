import type { Hono } from "hono";
import {
  isRoutableExternalAddress,
  logStructured,
  normalizeEmailAddress,
  parseConfig,
  validateSecretConfiguration,
} from "../config";
import {
  AliasConflictError,
  CatchAllRuleConflictError,
  FreelayRepository,
} from "../db/repository";
import {
  validateCatchAllPattern,
  validateLocalPart,
} from "../services/alias-generator";
import {
  constantTimeEqual,
  generateRandomLocalPart,
  generateReverseAliasToken,
  signSessionToken,
  verifySessionToken,
} from "../services/crypto";
import type { AliasRecord, CatchAllMode, TrackerStrippingMode } from "../types";
import {
  MAX_HTTP_BODY_BYTES,
  PayloadTooLargeError,
  authenticateRequest,
  buildClearSessionCookie,
  buildSessionCookie,
  checkAuthRateLimit,
  isCrossOriginBrowserRequest,
  jsonError,
  parseSessionCookie,
  readBoundedBodyText,
  verifyCsrf,
} from "./middleware";

const MAX_NOTE_LENGTH = 500;
const MAX_RANDOM_ALIAS_RETRIES = 5;

/**
 * Parses a strict bounded JSON object body, returning `null` if malformed or non-object.
 *
 * Re-throws `PayloadTooLargeError` so callers reject oversized bodies with `413`.
 */
async function readJsonObject(
  request: Request,
): Promise<Record<string, unknown> | null> {
  try {
    const raw = await readBoundedBodyText(request, MAX_HTTP_BODY_BYTES);
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      throw err;
    }
    return null;
  }
}

/**
 * Parses a bounded JSON body and maps `PayloadTooLargeError` directly to a `413` response.
 */
async function tryReadJsonObject(
  request: Request,
): Promise<
  | { ok: true; body: Record<string, unknown> | null }
  | { ok: false; response: Response }
> {
  try {
    return { ok: true, body: await readJsonObject(request) };
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return { ok: false, response: jsonError(413, "Request body too large") };
    }
    throw err;
  }
}

/**
 * Parses bounded login request payloads (`form` vs `json`) without failing on empty bodies.
 */
async function readAuthPayload(request: Request): Promise<{
  isForm: boolean;
  apiKey: string;
}> {
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  const isForm =
    contentType.includes("application/x-www-form-urlencoded") ||
    contentType.includes("multipart/form-data");

  if (isForm) {
    try {
      const text = await readBoundedBodyText(request, MAX_HTTP_BODY_BYTES);
      if (contentType.includes("application/x-www-form-urlencoded")) {
        const params = new URLSearchParams(text);
        return { isForm: true, apiKey: (params.get("api_key") ?? "").trim() };
      }
      // Fallback for multipart/form-data via cloned FormData parsing if ever sent.
      const formData = await new Request(request.url, {
        method: "POST",
        headers: request.headers,
        body: text,
      }).formData();
      const value = formData.get("api_key");
      return {
        isForm: true,
        apiKey: typeof value === "string" ? value.trim() : "",
      };
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        throw err;
      }
      return { isForm: true, apiKey: "" };
    }
  }

  const body = await readJsonObject(request);
  const apiKey =
    body && typeof body.api_key === "string" ? body.api_key.trim() : "";
  return { isForm: false, apiKey };
}

/**
 * Clamps pagination query parameters consistently with `FreelayRepository.listAliases`.
 */
function parsePagination(
  rawLimit: string | undefined,
  rawOffset: string | undefined,
): { limit: number; offset: number } {
  const parsedLimit = Number.parseInt(rawLimit ?? "50", 10);
  const limit = Number.isFinite(parsedLimit)
    ? Math.min(100, Math.max(1, parsedLimit))
    : 50;

  const parsedOffset = Number.parseInt(rawOffset ?? "0", 10);
  const offset = Number.isFinite(parsedOffset) ? Math.max(0, parsedOffset) : 0;

  return { limit, offset };
}

/**
 * Registers authentication (`/login`, `/logout`) and admin management (`/api/manage/*`) routes.
 */
export function registerManagementRoutes(app: Hono<{ Bindings: Env }>): void {
  app.post("/login", async (c) => {
    // Reject cross-origin browser requests before consuming AUTH_LIMITER so third-party
    // pages cannot exhaust the owner's IP rate-limit quota.
    if (isCrossOriginBrowserRequest(c.req.raw)) {
      return jsonError(403, "CSRF validation failed");
    }

    // Rate-limit login attempts BEFORE verifying credentials to prevent brute-forcing.
    const rateLimited = await checkAuthRateLimit(c.req.raw, c.env);
    if (rateLimited) {
      return rateLimited;
    }

    const secretCheck = validateSecretConfiguration(c.env);
    if (!secretCheck.valid) {
      logStructured("error", "auth_misconfigured", {
        reason: secretCheck.reason,
        path: "/login",
      });
      return c.json({ error: "Server authentication misconfigured" }, 500);
    }

    let isForm: boolean;
    let apiKey: string;
    try {
      ({ isForm, apiKey } = await readAuthPayload(c.req.raw));
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json({ error: "Request body too large" }, 413);
      }
      throw err;
    }

    const { adminKey, bitwardenKey, hmacSecret } = secretCheck;

    if (!(await constantTimeEqual(apiKey, adminKey))) {
      if (bitwardenKey && (await constantTimeEqual(apiKey, bitwardenKey))) {
        return c.json({ error: "Insufficient key scope" }, 403);
      }
      return c.json({ error: "Unauthorized" }, 401);
    }

    const epoch = await new FreelayRepository(c.env.DB).getSessionEpoch();
    const { token } = await signSessionToken(hmacSecret, undefined, epoch);
    const setCookie = buildSessionCookie(token, c.req.url);

    if (isForm) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": setCookie,
        },
      });
    }

    return c.json(
      { ok: true },
      200,
      { "Set-Cookie": setCookie },
    );
  });

  app.post("/logout", async (c) => {
    if (!verifyCsrf(c.req.raw)) {
      return c.json({ error: "CSRF validation failed" }, 403);
    }

    // Increment server-side session_epoch when logging out with a valid cookie so stolen tokens
    // cannot be replayed after logout.
    const sessionToken = parseSessionCookie(
      c.req.header("Cookie") ?? null,
      c.req.url,
    );
    if (sessionToken) {
      const secretCheck = validateSecretConfiguration(c.env);
      if (secretCheck.valid) {
        const repo = new FreelayRepository(c.env.DB);
        const expectedEpoch = await repo.getSessionEpoch();
        if (
          await verifySessionToken(secretCheck.hmacSecret, sessionToken, {
            expectedEpoch,
          })
        ) {
          await repo.incrementSessionEpoch();
        }
      }
    }

    const contentType = (c.req.header("Content-Type") || "").toLowerCase();
    const isForm =
      contentType.includes("application/x-www-form-urlencoded") ||
      contentType.includes("multipart/form-data");
    const clearCookie = buildClearSessionCookie(c.req.url);

    if (isForm) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": clearCookie,
        },
      });
    }

    return c.json(
      { ok: true },
      200,
      { "Set-Cookie": clearCookie },
    );
  });

  app.get("/api/manage/aliases", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const repo = new FreelayRepository(c.env.DB);
    const search = (c.req.query("search") ?? "").trim();
    const { limit, offset } = parsePagination(
      c.req.query("limit"),
      c.req.query("offset"),
    );

    const { aliases, total } = await repo.listAliases({ search, limit, offset });
    return c.json({ aliases, total, limit, offset }, 200);
  });

  app.get("/api/manage/aliases/:id/reverse-aliases", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const repo = new FreelayRepository(c.env.DB);
    const aliasId = c.req.param("id");
    const alias = await repo.getAliasById(aliasId);
    if (!alias) {
      return c.json({ error: "Alias not found" }, 404);
    }

    const reverseAliases = await repo.listReverseAliasesForAlias(alias.id);
    return c.json({ reverse_aliases: reverseAliases }, 200);
  });

  app.post("/api/manage/aliases", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 422);
    }

    if (body.note !== undefined && typeof body.note !== "string") {
      return c.json({ error: "note must be a string" }, 422);
    }
    const note = typeof body.note === "string" ? body.note.trim() : "";
    if (note.length > MAX_NOTE_LENGTH) {
      return c.json(
        { error: `note must be at most ${MAX_NOTE_LENGTH} characters` },
        422,
      );
    }

    if (body.local_part !== undefined && typeof body.local_part !== "string") {
      return c.json({ error: "local_part must be a string" }, 422);
    }
    const rawLocalPart =
      typeof body.local_part === "string" ? body.local_part.trim() : "";

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);

    if (rawLocalPart) {
      const check = validateLocalPart(rawLocalPart, config.aliasDomain);
      if (!check.valid) {
        return c.json({ error: check.reason }, 422);
      }

      try {
        const alias = await repo.createAlias({
          localPart: check.normalized,
          domain: config.aliasDomain,
          note,
          sourceHostname: "custom",
          enabled: true,
          clearTombstone: true,
        });
        return c.json({ alias }, 201);
      } catch (err) {
        if (err instanceof AliasConflictError) {
          return c.json({ error: "Alias already exists" }, 409);
        }
        throw err;
      }
    }

    let created: AliasRecord | null = null;
    for (let attempt = 0; attempt < MAX_RANDOM_ALIAS_RETRIES; attempt += 1) {
      const localPart = generateRandomLocalPart(8);
      if (await repo.isLocalPartBlocked(localPart)) {
        continue;
      }
      try {
        created = await repo.createAlias({
          localPart,
          domain: config.aliasDomain,
          note,
          sourceHostname: "custom",
          enabled: true,
          clearTombstone: false,
        });
        break;
      } catch (err) {
        if (err instanceof AliasConflictError) {
          continue;
        }
        throw err;
      }
    }

    if (!created) {
      return c.json({ error: "Failed to allocate unique alias" }, 409);
    }

    return c.json({ alias: created }, 201);
  });

  app.patch("/api/manage/aliases/:id", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 422);
    }

    const patch: { enabled?: boolean; note?: string } = {};
    if (body.enabled !== undefined) {
      if (typeof body.enabled !== "boolean") {
        return c.json({ error: "enabled must be a boolean" }, 422);
      }
      patch.enabled = body.enabled;
    }
    if (body.note !== undefined) {
      if (typeof body.note !== "string") {
        return c.json({ error: "note must be a string" }, 422);
      }
      const trimmedNote = body.note.trim();
      if (trimmedNote.length > MAX_NOTE_LENGTH) {
        return c.json(
          { error: `note must be at most ${MAX_NOTE_LENGTH} characters` },
          422,
        );
      }
      patch.note = trimmedNote;
    }

    if (patch.enabled === undefined && patch.note === undefined) {
      return c.json(
        { error: "At least one of enabled or note must be provided" },
        422,
      );
    }

    const repo = new FreelayRepository(c.env.DB);
    const updated = await repo.updateAlias(c.req.param("id"), patch);
    if (!updated) {
      return c.json({ error: "Alias not found" }, 404);
    }

    return c.json({ alias: updated }, 200);
  });

  app.delete("/api/manage/aliases/:id", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const repo = new FreelayRepository(c.env.DB);
    const result = await repo.deleteAliasAndBlock(c.req.param("id"));
    if (!result.deleted) {
      return c.json({ error: "Alias not found" }, 404);
    }

    return c.json(
      {
        ok: true,
        deleted: true,
        blocked_local_part: result.localPart,
      },
      200,
    );
  });

  app.get("/api/manage/tracker-protection", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    const trackerConfig = await repo.getTrackerProtectionConfig(
      config.defaultTrackerStrippingMode,
    );
    return c.json(trackerConfig, 200);
  });

  app.put("/api/manage/tracker-protection", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const mode = parsedBody.body?.mode;
    if (mode !== "disabled" && mode !== "pixels_only" && mode !== "full") {
      return c.json(
        { error: "mode must be one of disabled, pixels_only, or full" },
        422,
      );
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    await repo.setTrackerStrippingMode(mode as TrackerStrippingMode);
    const updated = await repo.getTrackerProtectionConfig(
      config.defaultTrackerStrippingMode,
    );
    return c.json(updated, 200);
  });

  app.get("/api/manage/catch-all", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    const catchAll = await repo.getCatchAllConfig(config.defaultCatchAllMode);
    return c.json(catchAll, 200);
  });

  app.put("/api/manage/catch-all", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    const mode = body?.mode;
    if (mode !== "disabled" && mode !== "rules" && mode !== "all") {
      return c.json(
        { error: "mode must be one of disabled, rules, or all" },
        422,
      );
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    await repo.setCatchAllMode(mode as CatchAllMode);
    const updated = await repo.getCatchAllConfig(config.defaultCatchAllMode);
    return c.json(updated, 200);
  });

  app.post("/api/manage/catch-all/rules", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    if (!body || typeof body.pattern !== "string") {
      return c.json({ error: "pattern must be a string" }, 422);
    }

    if (body.note !== undefined && typeof body.note !== "string") {
      return c.json({ error: "note must be a string" }, 422);
    }
    const note = typeof body.note === "string" ? body.note.trim() : "";
    if (note.length > MAX_NOTE_LENGTH) {
      return c.json(
        { error: `note must be at most ${MAX_NOTE_LENGTH} characters` },
        422,
      );
    }

    const check = validateCatchAllPattern(body.pattern);
    if (!check.valid) {
      return c.json({ error: check.reason }, 422);
    }

    const repo = new FreelayRepository(c.env.DB);
    try {
      const rule = await repo.createCatchAllRule({
        pattern: check.normalized,
        note,
      });
      return c.json({ rule }, 201);
    } catch (err) {
      if (err instanceof CatchAllRuleConflictError) {
        return c.json({ error: "Catch-all rule already exists" }, 409);
      }
      throw err;
    }
  });

  app.patch("/api/manage/catch-all/rules/:id", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    if (!body) {
      return c.json({ error: "Invalid JSON body" }, 422);
    }

    const patch: { enabled?: boolean; note?: string } = {};
    if (body.enabled !== undefined) {
      if (typeof body.enabled !== "boolean") {
        return c.json({ error: "enabled must be a boolean" }, 422);
      }
      patch.enabled = body.enabled;
    }
    if (body.note !== undefined) {
      if (typeof body.note !== "string") {
        return c.json({ error: "note must be a string" }, 422);
      }
      const trimmedNote = body.note.trim();
      if (trimmedNote.length > MAX_NOTE_LENGTH) {
        return c.json(
          { error: `note must be at most ${MAX_NOTE_LENGTH} characters` },
          422,
        );
      }
      patch.note = trimmedNote;
    }

    if (patch.enabled === undefined && patch.note === undefined) {
      return c.json(
        { error: "At least one of enabled or note must be provided" },
        422,
      );
    }

    const repo = new FreelayRepository(c.env.DB);
    const rule = await repo.updateCatchAllRule(c.req.param("id"), patch);
    if (!rule) {
      return c.json({ error: "Catch-all rule not found" }, 404);
    }

    return c.json({ rule }, 200);
  });

  app.delete("/api/manage/catch-all/rules/:id", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const repo = new FreelayRepository(c.env.DB);
    const deleted = await repo.deleteCatchAllRule(c.req.param("id"));
    if (!deleted) {
      return c.json({ error: "Catch-all rule not found" }, 404);
    }

    return c.json({ ok: true }, 200);
  });

  app.delete("/api/manage/catch-all/blocked/:localPart", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    let localPart: string;
    try {
      localPart = decodeURIComponent(c.req.param("localPart"))
        .trim()
        .toLowerCase();
    } catch {
      return c.json({ error: "Invalid local_part encoding" }, 422);
    }
    if (!localPart) {
      return c.json({ error: "Invalid local-part" }, 422);
    }

    const repo = new FreelayRepository(c.env.DB);
    const unblocked = await repo.unblockLocalPart(localPart);
    if (!unblocked) {
      return c.json({ error: "Local-part is not blocked" }, 404);
    }

    return c.json({ ok: true, unblocked: localPart }, 200);
  });

  app.post("/api/manage/reverse-alias", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "admin");
    if (!auth.ok) {
      return auth.response;
    }

    const parsedBody = await tryReadJsonObject(c.req.raw);
    if (!parsedBody.ok) {
      return parsedBody.response;
    }
    const body = parsedBody.body;
    if (
      !body ||
      typeof body.alias_id !== "string" ||
      !body.alias_id.trim() ||
      typeof body.recipient_email !== "string"
    ) {
      return c.json(
        { error: "alias_id and recipient_email must be non-empty strings" },
        422,
      );
    }

    if (body.subject !== undefined && typeof body.subject !== "string") {
      return c.json({ error: "subject must be a string" }, 422);
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    const alias = await repo.getAliasById(body.alias_id.trim());
    if (!alias) {
      return c.json({ error: "Alias not found" }, 404);
    }

    const recipientEmail = normalizeEmailAddress(body.recipient_email);
    if (!isRoutableExternalAddress(recipientEmail, config)) {
      return c.json(
        { error: "recipient_email must be a valid external email address" },
        422,
      );
    }

    const reverseAlias = await repo.upsertReverseAlias({
      aliasId: alias.id,
      recipientEmail,
      tokenGenerator: generateReverseAliasToken,
    });

    const reverseAliasEmail = `ra_${reverseAlias.token}@${config.aliasDomain}`;
    const subject = typeof body.subject === "string" ? body.subject.trim() : "";
    const mailtoUrl = subject
      ? `mailto:${reverseAliasEmail}?subject=${encodeURIComponent(subject)}`
      : `mailto:${reverseAliasEmail}`;

    return c.json(
      {
        reverse_alias: reverseAliasEmail,
        alias_email: alias.email,
        recipient_email: reverseAlias.recipient_email,
        mailto_url: mailtoUrl,
      },
      200,
    );
  });
}
