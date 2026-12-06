import type { Hono, MiddlewareHandler } from "hono";
import { parseConfig } from "../config";
import { AliasConflictError, FreelayRepository } from "../db/repository";
import {
  buildCandidateLocalPart,
  extractBrandFromInput,
  extractNoteSource,
  validateLocalPart,
} from "../services/alias-generator";
import { generateRandomLocalPart } from "../services/crypto";
import type { AliasRecord } from "../types";
import {
  MAX_HTTP_BODY_BYTES,
  PayloadTooLargeError,
  applyBitwardenCorsHeaders,
  authenticateRequest,
  checkAliasCreateRateLimit,
  readBoundedBodyText,
} from "./middleware";

const MAX_COLLISION_RETRIES = 5;
const MAX_NOTE_LENGTH = 500;

/**
 * Parses an optional bounded JSON request body without failing on empty payloads or missing `Content-Type`.
 *
 * Re-throws `PayloadTooLargeError` so oversized requests fail explicitly with `413`.
 */
async function readOptionalJsonBody(
  request: Request,
): Promise<Record<string, unknown>> {
  let raw: string;
  try {
    raw = await readBoundedBodyText(request, MAX_HTTP_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      throw err;
    }
    return {};
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return {};
  }

  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

/**
 * Attempts to build a collision-free suffixed variant (`<localPart>.<6-char>`) within RFC 5321 bounds.
 */
function buildSuffixedLocalPart(baseLocalPart: string, domain: string): string {
  const suffix = generateRandomLocalPart(6);
  const maxPrefixLen = 64 - 1 - suffix.length;
  const trimmedBase = baseLocalPart.slice(0, Math.max(1, maxPrefixLen)).replace(/\.+$/, "");
  const candidate = trimmedBase ? `${trimmedBase}.${suffix}` : generateRandomLocalPart(8);
  const check = validateLocalPart(candidate, domain);
  return check.valid ? check.normalized : generateRandomLocalPart(8);
}

/**
 * Registers SimpleLogin (`POST /api/alias/random/new`) and addy.io (`POST /api/v1/aliases`)
 * Bitwarden-compatible alias creation endpoints with scoped CORS.
 */
export function registerBitwardenRoutes(app: Hono<{ Bindings: Env }>): void {
  const bitwardenCors: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
    if (c.req.method === "OPTIONS") {
      const headers = new Headers();
      applyBitwardenCorsHeaders(headers);
      return new Response(null, { status: 204, headers });
    }
    await next();
    applyBitwardenCorsHeaders(c.res.headers);
  };

  app.use("/api/alias/random/new", bitwardenCors);
  app.use("/api/v1/aliases", bitwardenCors);

  app.options("/api/alias/random/new", (c) => {
    const headers = new Headers();
    applyBitwardenCorsHeaders(headers);
    return new Response(null, { status: 204, headers });
  });

  app.options("/api/v1/aliases", (c) => {
    const headers = new Headers();
    applyBitwardenCorsHeaders(headers);
    return new Response(null, { status: 204, headers });
  });

  app.post("/api/alias/random/new", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "bitwarden");
    if (!auth.ok) {
      return auth.response;
    }

    const aliasLimited = await checkAliasCreateRateLimit(c.req.raw, c.env);
    if (aliasLimited) {
      return aliasLimited;
    }

    let body: Record<string, unknown>;
    try {
      body = await readOptionalJsonBody(c.req.raw);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json({ error: "Request body too large" }, 413);
      }
      throw err;
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    const isAdmin = auth.scope === "admin";

    const queryHostname = (c.req.query("hostname") ?? "").trim();
    const bodyHostname =
      typeof body.hostname === "string" ? body.hostname.trim() : "";
    const note =
      typeof body.note === "string"
        ? body.note.trim().slice(0, MAX_NOTE_LENGTH)
        : "";

    const brand =
      (queryHostname ? extractBrandFromInput(queryHostname) : null) ??
      (bodyHostname ? extractBrandFromInput(bodyHostname) : null) ??
      extractNoteSource(note);

    let created: AliasRecord | null = null;
    for (let attempt = 0; attempt < MAX_COLLISION_RETRIES; attempt += 1) {
      const candidate = buildCandidateLocalPart({
        brand,
        prefixMode: config.aliasPrefixMode,
      });
      const check = validateLocalPart(candidate, config.aliasDomain);
      const localPart = check.valid
        ? check.normalized
        : generateRandomLocalPart(8);

      // Least-privilege Bitwarden keys must never resurrect or clear deleted-alias tombstones.
      if (!isAdmin && (await repo.isLocalPartBlocked(localPart))) {
        continue;
      }

      try {
        created = await repo.createAlias({
          localPart,
          domain: config.aliasDomain,
          note,
          sourceHostname: brand ?? "bitwarden",
          enabled: true,
          clearTombstone: isAdmin,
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

    return c.json(
      {
        alias: created.email,
        email: created.email,
        enabled: created.enabled,
        note: created.note,
      },
      201,
    );
  });

  app.post("/api/v1/aliases", async (c) => {
    const auth = await authenticateRequest(c.req.raw, c.env, "bitwarden");
    if (!auth.ok) {
      return auth.response;
    }

    const aliasLimited = await checkAliasCreateRateLimit(c.req.raw, c.env);
    if (aliasLimited) {
      return aliasLimited;
    }

    let body: Record<string, unknown>;
    try {
      body = await readOptionalJsonBody(c.req.raw);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json({ error: "Request body too large" }, 413);
      }
      throw err;
    }

    const config = parseConfig(c.env);
    const repo = new FreelayRepository(c.env.DB);
    const isAdmin = auth.scope === "admin";

    const requestedDomain =
      typeof body.domain === "string" ? body.domain.trim().toLowerCase() : "";
    if (requestedDomain && requestedDomain !== config.aliasDomain) {
      return c.json(
        { error: `Domain must match configured alias domain (${config.aliasDomain})` },
        422,
      );
    }

    const description =
      typeof body.description === "string"
        ? body.description.trim().slice(0, MAX_NOTE_LENGTH)
        : "";
    const format =
      typeof body.format === "string" ? body.format.trim().toLowerCase() : "";
    const rawLocalPart =
      typeof body.local_part === "string" ? body.local_part.trim() : "";

    let created: AliasRecord | null = null;

    if (format === "custom") {
      if (!rawLocalPart) {
        return c.json(
          { error: "local_part is required when format is custom" },
          422,
        );
      }

      const check = validateLocalPart(rawLocalPart, config.aliasDomain);
      if (!check.valid) {
        return c.json({ error: check.reason }, 422);
      }

      if (!isAdmin && (await repo.isLocalPartBlocked(check.normalized))) {
        return c.json({ error: "Alias already exists" }, 409);
      }

      try {
        created = await repo.createAlias({
          localPart: check.normalized,
          domain: config.aliasDomain,
          note: description,
          sourceHostname: "bitwarden",
          enabled: true,
          clearTombstone: isAdmin,
        });
      } catch (err) {
        if (err instanceof AliasConflictError) {
          return c.json({ error: "Alias already exists" }, 409);
        }
        throw err;
      }
    } else if (rawLocalPart) {
      const check = validateLocalPart(rawLocalPart, config.aliasDomain);
      if (!check.valid) {
        return c.json({ error: check.reason }, 422);
      }

      const isBlocked =
        !isAdmin && (await repo.isLocalPartBlocked(check.normalized));
      if (!isBlocked) {
        try {
          created = await repo.createAlias({
            localPart: check.normalized,
            domain: config.aliasDomain,
            note: description,
            sourceHostname: "bitwarden",
            enabled: true,
            clearTombstone: isAdmin,
          });
        } catch (err) {
          if (!(err instanceof AliasConflictError)) {
            throw err;
          }
        }
      }

      if (!created) {
        // When format !== "custom" and requested local_part collides or is tombstoned for non-admin keys,
        // disambiguate with a random suffix without clearing any deleted-alias tombstone.
        for (let attempt = 0; attempt < MAX_COLLISION_RETRIES; attempt += 1) {
          const suffixed = buildSuffixedLocalPart(
            check.normalized,
            config.aliasDomain,
          );
          if (!isAdmin && (await repo.isLocalPartBlocked(suffixed))) {
            continue;
          }
          try {
            created = await repo.createAlias({
              localPart: suffixed,
              domain: config.aliasDomain,
              note: description,
              sourceHostname: "bitwarden",
              enabled: true,
              clearTombstone: isAdmin,
            });
            break;
          } catch (retryErr) {
            if (retryErr instanceof AliasConflictError) {
              continue;
            }
            throw retryErr;
          }
        }
      }
    } else {
      const brand = extractNoteSource(description);

      for (let attempt = 0; attempt < MAX_COLLISION_RETRIES; attempt += 1) {
        const candidate = buildCandidateLocalPart({
          brand,
          prefixMode: config.aliasPrefixMode,
        });
        const check = validateLocalPart(candidate, config.aliasDomain);
        const localPart = check.valid
          ? check.normalized
          : generateRandomLocalPart(8);

        if (!isAdmin && (await repo.isLocalPartBlocked(localPart))) {
          continue;
        }

        try {
          created = await repo.createAlias({
            localPart,
            domain: config.aliasDomain,
            note: description,
            sourceHostname: brand ?? "bitwarden",
            enabled: true,
            clearTombstone: isAdmin,
          });
          break;
        } catch (err) {
          if (err instanceof AliasConflictError) {
            continue;
          }
          throw err;
        }
      }
    }

    if (!created) {
      return c.json({ error: "Failed to allocate unique alias" }, 409);
    }

    return c.json(
      {
        data: {
          id: created.id,
          email: created.email,
          alias: created.email,
          aliased_email: created.email,
          local_part: created.local_part,
          domain: created.domain,
          active: created.enabled,
          description: created.note,
        },
      },
      201,
    );
  });
}
