import type {
  AliasRecord,
  CatchAllConfig,
  CatchAllMode,
  CatchAllRuleRecord,
  ReverseAliasRecord,
  ReverseAliasWithAlias,
  TrackerProtectionConfig,
  TrackerStrippingMode,
  TrackerStripResultStats,
} from "../types";

interface AliasRow {
  id: string;
  local_part: string;
  domain: string;
  email: string;
  enabled: number;
  unsub_version: number;
  note: string;
  source_hostname: string;
  inbound_count: number;
  outbound_count: number;
  pixels_stripped_count: number;
  links_cleaned_count: number;
  last_used_at: string | null;
  created_at: string;
}

interface ReverseAliasRow {
  id: string;
  token: string;
  alias_id: string;
  recipient_email: string;
  recipient_name: string;
  created_at: string;
  last_used_at: string | null;
}

interface JoinedReverseAliasRow {
  ra_id: string;
  ra_token: string;
  ra_alias_id: string;
  ra_recipient_email: string;
  ra_recipient_name: string;
  ra_created_at: string;
  ra_last_used_at: string | null;
  a_id: string;
  a_local_part: string;
  a_domain: string;
  a_email: string;
  a_enabled: number;
  a_unsub_version: number;
  a_note: string;
  a_source_hostname: string;
  a_inbound_count: number;
  a_outbound_count: number;
  a_pixels_stripped_count: number;
  a_links_cleaned_count: number;
  a_last_used_at: string | null;
  a_created_at: string;
}

interface CatchAllRuleRow {
  id: string;
  pattern: string;
  enabled: number;
  note: string;
  created_at: string;
}

/**
 * Raised when creating an alias whose normalized email already exists in `aliases`.
 */
export class AliasConflictError extends Error {
  constructor(message = "Alias already exists") {
    super(message);
    this.name = "AliasConflictError";
  }
}

/**
 * Raised when creating a catch-all wildcard rule whose pattern already exists.
 */
export class CatchAllRuleConflictError extends Error {
  constructor(message = "Catch-all rule already exists") {
    super(message);
    this.name = "CatchAllRuleConflictError";
  }
}

/**
 * Parameterized D1 persistence layer for `freelay` aliases, reverse-aliases,
 * catch-all rules, and deleted-alias tombstones.
 */
export class FreelayRepository {
  constructor(private readonly db: D1Database) {}

  /**
   * Fetches a single alias by its UUID primary key.
   */
  async getAliasById(id: string): Promise<AliasRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM aliases WHERE id = ?")
      .bind(id)
      .first<AliasRow>();
    return row ? mapAliasRow(row) : null;
  }

  /**
   * Fetches a single alias by its full email address (case-insensitive via `COLLATE NOCASE`).
   */
  async getAliasByEmail(email: string): Promise<AliasRecord | null> {
    const normalized = email.trim().toLowerCase();
    const row = await this.db
      .prepare("SELECT * FROM aliases WHERE email = ?")
      .bind(normalized)
      .first<AliasRow>();
    return row ? mapAliasRow(row) : null;
  }

  /**
   * Fetches a single alias by `(localPart, domain)`.
   */
  async getAliasByLocalPart(
    localPart: string,
    domain: string,
  ): Promise<AliasRecord | null> {
    const normalizedLocal = localPart.trim().toLowerCase();
    const normalizedDomain = domain.trim().toLowerCase();
    return this.getAliasByEmail(`${normalizedLocal}@${normalizedDomain}`);
  }

  /**
   * Lists aliases ordered newest-first with optional search filtering across email, note,
   * and source hostname.
   */
  async listAliases(opts?: {
    search?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ aliases: AliasRecord[]; total: number }> {
    const rawLimit = opts?.limit ?? 50;
    const limit = Number.isFinite(rawLimit)
      ? Math.min(100, Math.max(1, Math.trunc(rawLimit)))
      : 50;

    const rawOffset = opts?.offset ?? 0;
    const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;

    const search = opts?.search?.trim() ?? "";

    if (search.length > 0) {
      // Escape LIKE wildcards in order (\ first) so user input cannot broaden pattern matching.
      const escaped = search
        .replace(/\\/g, "\\\\")
        .replace(/%/g, "\\%")
        .replace(/_/g, "\\_");
      const pattern = `%${escaped}%`;

      const countStmt = this.db
        .prepare(
          "SELECT COUNT(*) AS total FROM aliases WHERE email LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\' OR source_hostname LIKE ? ESCAPE '\\'",
        )
        .bind(pattern, pattern, pattern);
      const listStmt = this.db
        .prepare(
          "SELECT * FROM aliases WHERE email LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\' OR source_hostname LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT ? OFFSET ?",
        )
        .bind(pattern, pattern, pattern, limit, offset);

      const [countRes, listRes] = await this.db.batch([countStmt, listStmt]);
      const countRow = countRes.results[0] as { total: number } | undefined;
      const rows = listRes.results as AliasRow[];

      return {
        aliases: rows.map(mapAliasRow),
        total: Number(countRow?.total ?? 0),
      };
    }

    const countStmt = this.db.prepare("SELECT COUNT(*) AS total FROM aliases");
    const listStmt = this.db
      .prepare("SELECT * FROM aliases ORDER BY created_at DESC LIMIT ? OFFSET ?")
      .bind(limit, offset);

    const [countRes, listRes] = await this.db.batch([countStmt, listStmt]);
    const countRow = countRes.results[0] as { total: number } | undefined;
    const rows = listRes.results as AliasRow[];

    return {
      aliases: rows.map(mapAliasRow),
      total: Number(countRow?.total ?? 0),
    };
  }

  /**
   * Creates a new alias record and atomically clears any matching deleted-alias tombstone
   * unless `clearTombstone` is explicitly `false`.
   *
   * Throws `AliasConflictError` when the normalized email already exists.
   */
  async createAlias(input: {
    localPart: string;
    domain: string;
    note?: string;
    sourceHostname?: string;
    enabled?: boolean;
    clearTombstone?: boolean;
  }): Promise<AliasRecord> {
    const id = crypto.randomUUID();
    const localPart = input.localPart.trim().toLowerCase();
    const domain = input.domain.trim().toLowerCase();
    const email = `${localPart}@${domain}`;
    const enabled = input.enabled === false ? 0 : 1;
    const note = input.note ?? "";
    const sourceHostname = input.sourceHostname ?? "";

    const insertStmt = this.db
      .prepare(
        "INSERT INTO aliases (id, local_part, domain, email, enabled, note, source_hostname) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(id, localPart, domain, email, enabled, note, sourceHostname);

    try {
      if (input.clearTombstone !== false) {
        const clearStmt = this.db
          .prepare("DELETE FROM blocked_local_parts WHERE local_part = ?")
          .bind(localPart);
        await this.db.batch([clearStmt, insertStmt]);
      } else {
        await insertStmt.run();
      }
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new AliasConflictError(`Alias already exists: ${email}`);
      }
      throw error;
    }

    const created = await this.getAliasById(id);
    if (!created) {
      throw new Error(`Failed to reload created alias: ${id}`);
    }
    return created;
  }

  /**
   * Race-safely auto-creates an enabled catch-all alias or returns the existing row
   * if a concurrent delivery created it first, while atomically honoring deleted-alias
   * tombstones in `blocked_local_parts`.
   */
  async getOrCreateCatchAllAlias(input: {
    localPart: string;
    domain: string;
    note: string;
    sourceHostname: string;
  }): Promise<AliasRecord | null> {
    const id = crypto.randomUUID();
    const localPart = input.localPart.trim().toLowerCase();
    const domain = input.domain.trim().toLowerCase();
    const email = `${localPart}@${domain}`;

    const insertStmt = this.db
      .prepare(
        `INSERT INTO aliases (id, local_part, domain, email, enabled, note, source_hostname)
         SELECT ?, ?, ?, ?, 1, ?, ?
         WHERE NOT EXISTS (SELECT 1 FROM blocked_local_parts WHERE local_part = ?)
         ON CONFLICT(email) DO NOTHING`,
      )
      .bind(id, localPart, domain, email, input.note, input.sourceHostname, localPart);
    const selectStmt = this.db
      .prepare(
        `SELECT * FROM aliases
         WHERE email = ?
           AND NOT EXISTS (SELECT 1 FROM blocked_local_parts WHERE local_part = ?)`,
      )
      .bind(email, localPart);

    const [, selectRes] = await this.db.batch([insertStmt, selectStmt]);
    const row = selectRes.results[0] as AliasRow | undefined;
    return row ? mapAliasRow(row) : null;
  }

  /**
   * Updates `enabled` and/or `note` on an alias, returning `null` if the alias does not exist.
   */
  async updateAlias(
    id: string,
    patch: { enabled?: boolean; note?: string },
  ): Promise<AliasRecord | null> {
    const assignments: string[] = [];
    const values: unknown[] = [];

    if (patch.enabled !== undefined) {
      assignments.push("enabled = ?");
      values.push(patch.enabled ? 1 : 0);
      if (patch.enabled === true) {
        // Rotate unsub_version only on disabled -> enabled transitions so prior RFC 8058 links stop working.
        assignments.push(
          "unsub_version = CASE WHEN enabled = 0 THEN unsub_version + 1 ELSE unsub_version END",
        );
      }
    }
    if (patch.note !== undefined) {
      assignments.push("note = ?");
      values.push(patch.note);
    }

    if (assignments.length === 0) {
      return this.getAliasById(id);
    }

    values.push(id);
    const result = await this.db
      .prepare(`UPDATE aliases SET ${assignments.join(", ")} WHERE id = ?`)
      .bind(...values)
      .run();

    if ((result.meta.changes ?? 0) === 0) {
      return null;
    }

    return this.getAliasById(id);
  }

  /**
   * Atomically deletes an alias (and its child `reverse_aliases`) and records its `local_part`
   * in `blocked_local_parts` so active catch-all modes never resurrect deleted addresses.
   */
  async deleteAliasAndBlock(
    id: string,
  ): Promise<{ deleted: boolean; localPart: string | null }> {
    const existing = await this.getAliasById(id);
    if (!existing) {
      return { deleted: false, localPart: null };
    }

    const deleteReverseStmt = this.db
      .prepare("DELETE FROM reverse_aliases WHERE alias_id = ?")
      .bind(id);
    const deleteStmt = this.db
      .prepare("DELETE FROM aliases WHERE id = ?")
      .bind(id);
    const blockStmt = this.db
      .prepare("INSERT OR IGNORE INTO blocked_local_parts (local_part) VALUES (?)")
      .bind(existing.local_part);

    const [, deleteRes] = await this.db.batch([
      deleteReverseStmt,
      deleteStmt,
      blockStmt,
    ]);
    if ((deleteRes.meta.changes ?? 0) === 0) {
      return { deleted: false, localPart: null };
    }

    return { deleted: true, localPart: existing.local_part };
  }

  /**
   * Increments the inbound delivery counter and refreshes `last_used_at` on an alias.
   *
   * When tracker stripping removed at least one pixel/param/redirect, atomically records
   * per-alias counters and the lifetime single-row `tracker_stats` rollup in a single D1 batch.
   */
  async incrementInbound(
    aliasId: string,
    trackerStats?: TrackerStripResultStats,
  ): Promise<void> {
    const hasTrackerMetrics =
      trackerStats !== undefined &&
      (trackerStats.pixelsStripped > 0 ||
        trackerStats.paramsStripped > 0 ||
        trackerStats.redirectsUnwrapped > 0 ||
        trackerStats.linksCleaned > 0);

    if (!hasTrackerMetrics) {
      await this.db
        .prepare(
          "UPDATE aliases SET inbound_count = inbound_count + 1, last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
        )
        .bind(aliasId)
        .run();
      return;
    }

    const updateAliasStmt = this.db
      .prepare(
        `UPDATE aliases
         SET inbound_count = inbound_count + 1,
             pixels_stripped_count = pixels_stripped_count + ?,
             links_cleaned_count = links_cleaned_count + ?,
             last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?`,
      )
      .bind(trackerStats.pixelsStripped, trackerStats.linksCleaned, aliasId);

    const updateStatsStmt = this.db
      .prepare(
        `INSERT INTO tracker_stats (id, emails_cleaned, pixels_stripped, params_stripped, redirects_unwrapped, updated_at)
         VALUES (1, 1, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
         ON CONFLICT(id) DO UPDATE SET
           emails_cleaned = tracker_stats.emails_cleaned + 1,
           pixels_stripped = tracker_stats.pixels_stripped + excluded.pixels_stripped,
           params_stripped = tracker_stats.params_stripped + excluded.params_stripped,
           redirects_unwrapped = tracker_stats.redirects_unwrapped + excluded.redirects_unwrapped,
           updated_at = excluded.updated_at`,
      )
      .bind(
        trackerStats.pixelsStripped,
        trackerStats.paramsStripped,
        trackerStats.redirectsUnwrapped,
      );

    await this.db.batch([updateAliasStmt, updateStatsStmt]);
  }

  /**
   * Atomically increments the outbound counter on an alias and refreshes `last_used_at` on
   * both the alias and reverse-alias record.
   */
  async incrementOutbound(aliasId: string, reverseAliasId: string): Promise<void> {
    const updateAliasStmt = this.db
      .prepare(
        "UPDATE aliases SET outbound_count = outbound_count + 1, last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
      )
      .bind(aliasId);
    const updateReverseStmt = this.db
      .prepare(
        "UPDATE reverse_aliases SET last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
      )
      .bind(reverseAliasId);

    await this.db.batch([updateAliasStmt, updateReverseStmt]);
  }

  /**
   * Resolves a `ra_<token>` token together with its owning alias record.
   */
  async getReverseAliasByToken(
    token: string,
  ): Promise<ReverseAliasWithAlias | null> {
    const normalized = token.trim().toLowerCase();
    const row = await this.db
      .prepare(
        `SELECT
          ra.id AS ra_id,
          ra.token AS ra_token,
          ra.alias_id AS ra_alias_id,
          ra.recipient_email AS ra_recipient_email,
          ra.recipient_name AS ra_recipient_name,
          ra.created_at AS ra_created_at,
          ra.last_used_at AS ra_last_used_at,
          a.id AS a_id,
          a.local_part AS a_local_part,
          a.domain AS a_domain,
          a.email AS a_email,
          a.enabled AS a_enabled,
          a.unsub_version AS a_unsub_version,
          a.note AS a_note,
          a.source_hostname AS a_source_hostname,
          a.inbound_count AS a_inbound_count,
          a.outbound_count AS a_outbound_count,
          a.pixels_stripped_count AS a_pixels_stripped_count,
          a.links_cleaned_count AS a_links_cleaned_count,
          a.last_used_at AS a_last_used_at,
          a.created_at AS a_created_at
        FROM reverse_aliases ra
        INNER JOIN aliases a ON a.id = ra.alias_id
        WHERE ra.token = ?`,
      )
      .bind(normalized)
      .first<JoinedReverseAliasRow>();

    if (!row) {
      return null;
    }

    return {
      reverseAlias: {
        id: row.ra_id,
        token: row.ra_token,
        alias_id: row.ra_alias_id,
        recipient_email: row.ra_recipient_email,
        recipient_name: row.ra_recipient_name,
        created_at: row.ra_created_at,
        last_used_at: row.ra_last_used_at ?? null,
      },
      alias: {
        id: row.a_id,
        local_part: row.a_local_part,
        domain: row.a_domain,
        email: row.a_email,
        enabled: row.a_enabled === 1,
        unsub_version: Number(row.a_unsub_version ?? 1),
        note: row.a_note,
        source_hostname: row.a_source_hostname,
        inbound_count: Number(row.a_inbound_count),
        outbound_count: Number(row.a_outbound_count),
        pixels_stripped_count: Number(row.a_pixels_stripped_count ?? 0),
        links_cleaned_count: Number(row.a_links_cleaned_count ?? 0),
        last_used_at: row.a_last_used_at ?? null,
        created_at: row.a_created_at,
      },
    };
  }

  /**
   * Lists known external contacts for an alias ordered by most recent activity first.
   */
  async listReverseAliasesForAlias(
    aliasId: string,
    limit = 200,
  ): Promise<ReverseAliasRecord[]> {
    const boundedLimit = Number.isFinite(limit)
      ? Math.min(500, Math.max(1, Math.trunc(limit)))
      : 200;
    const result = await this.db
      .prepare(
        "SELECT * FROM reverse_aliases WHERE alias_id = ? ORDER BY COALESCE(last_used_at, created_at) DESC LIMIT ?",
      )
      .bind(aliasId, boundedLimit)
      .all<ReverseAliasRow>();

    return result.results.map(mapReverseAliasRow);
  }

  /**
   * Inserts or retrieves a stable reverse-alias mapping for `(aliasId, recipientEmail)`.
   *
   * Existing tokens are always preserved on conflict so active reply threads remain valid;
   * non-empty `recipientName` updates replace blank or older names.
   */
  async upsertReverseAlias(input: {
    aliasId: string;
    recipientEmail: string;
    recipientName?: string;
    tokenGenerator: () => string;
  }): Promise<ReverseAliasRecord> {
    const recipientEmail = input.recipientEmail.trim().toLowerCase();
    const recipientName = input.recipientName ?? "";
    const id = crypto.randomUUID();
    const token = input.tokenGenerator().trim().toLowerCase();

    const upsertStmt = this.db
      .prepare(
        `INSERT INTO reverse_aliases (id, token, alias_id, recipient_email, recipient_name)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(alias_id, recipient_email) DO UPDATE SET
           recipient_name = CASE
             WHEN excluded.recipient_name != '' THEN excluded.recipient_name
             ELSE reverse_aliases.recipient_name
           END`,
      )
      .bind(id, token, input.aliasId, recipientEmail, recipientName);

    const selectStmt = this.db
      .prepare(
        "SELECT * FROM reverse_aliases WHERE alias_id = ? AND recipient_email = ?",
      )
      .bind(input.aliasId, recipientEmail);

    const [, selectRes] = await this.db.batch([upsertStmt, selectStmt]);
    const row = selectRes.results[0] as ReverseAliasRow | undefined;
    if (!row) {
      throw new Error(
        `Failed to resolve reverse-alias for alias ${input.aliasId} and ${recipientEmail}`,
      );
    }

    return mapReverseAliasRow(row);
  }

  /**
   * Batch-resolves multiple reverse-alias tokens (used to scrub secondary `ra_` tokens
   * appearing in quoted outbound replies).
   */
  async getReverseAliasesByTokens(
    tokens: string[],
  ): Promise<Map<string, ReverseAliasRecord>> {
    const uniqueTokens = Array.from(
      new Set(tokens.map((t) => t.trim().toLowerCase()).filter(Boolean)),
    );
    const map = new Map<string, ReverseAliasRecord>();
    if (uniqueTokens.length === 0) {
      return map;
    }

    // Chunk beneath SQLite's bind-parameter limit to avoid query compilation errors on large threads.
    const chunkSize = 90;
    for (let i = 0; i < uniqueTokens.length; i += chunkSize) {
      const chunk = uniqueTokens.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const result = await this.db
        .prepare(`SELECT * FROM reverse_aliases WHERE token IN (${placeholders})`)
        .bind(...chunk)
        .all<ReverseAliasRow>();

      for (const row of result.results) {
        const record = mapReverseAliasRow(row);
        map.set(record.token.toLowerCase(), record);
      }
    }

    return map;
  }

  /**
   * Checks whether `localPart` has a deleted-alias tombstone preventing catch-all resurrection.
   */
  async isLocalPartBlocked(localPart: string): Promise<boolean> {
    const normalized = localPart.trim().toLowerCase();
    const row = await this.db
      .prepare("SELECT 1 AS blocked FROM blocked_local_parts WHERE local_part = ?")
      .bind(normalized)
      .first<{ blocked: number }>();
    return row !== null;
  }

  /**
   * Lists deleted-alias tombstones stored in `blocked_local_parts` up to `limit`.
   */
  async listBlockedLocalParts(limit = 500): Promise<string[]> {
    const boundedLimit = Number.isFinite(limit)
      ? Math.min(1000, Math.max(1, Math.trunc(limit)))
      : 500;
    const result = await this.db
      .prepare(
        "SELECT local_part FROM blocked_local_parts ORDER BY blocked_at DESC, local_part ASC LIMIT ?",
      )
      .bind(boundedLimit)
      .all<{ local_part: string }>();
    return result.results.map((row) => row.local_part);
  }

  /**
   * Removes a tombstone from `blocked_local_parts`, returning `true` if a row was deleted.
   */
  async unblockLocalPart(localPart: string): Promise<boolean> {
    const normalized = localPart.trim().toLowerCase();
    const result = await this.db
      .prepare("DELETE FROM blocked_local_parts WHERE local_part = ?")
      .bind(normalized)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  /**
   * Reads the current server-side `session_epoch` from D1 `settings`, defaulting to `1`.
   */
  async getSessionEpoch(): Promise<number> {
    const row = await this.db
      .prepare("SELECT value FROM settings WHERE key = 'session_epoch'")
      .first<{ value: string }>();
    if (!row) {
      return 1;
    }
    const parsed = /^\d+$/.test(row.value)
      ? Number.parseInt(row.value, 10)
      : Number.NaN;
    return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : 1;
  }

  /**
   * Atomically increments `session_epoch` in D1 `settings` so all previously issued session
   * cookies are invalidated immediately upon logout.
   */
  async incrementSessionEpoch(): Promise<number> {
    await this.db
      .prepare(
        `INSERT INTO settings (key, value, updated_at)
         VALUES ('session_epoch', '2', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
         ON CONFLICT(key) DO UPDATE SET
           value = CAST(MAX(1, CAST(settings.value AS INTEGER)) + 1 AS TEXT),
           updated_at = excluded.updated_at`,
      )
      .run();
    return this.getSessionEpoch();
  }

  /**
   * Returns the live tracker stripping mode from D1 `settings`, falling back to `defaultMode`.
   */
  async getTrackerStrippingMode(
    defaultMode: TrackerStrippingMode,
  ): Promise<TrackerStrippingMode> {
    const row = await this.db
      .prepare("SELECT value FROM settings WHERE key = 'tracker_stripping_mode'")
      .first<{ value: string }>();
    return parseTrackerStrippingMode(row?.value, defaultMode);
  }

  /**
   * Persists the active tracker stripping mode in D1 `settings`.
   */
  async setTrackerStrippingMode(
    mode: TrackerStrippingMode,
  ): Promise<TrackerStrippingMode> {
    await this.db
      .prepare(
        `INSERT INTO settings (key, value, updated_at)
         VALUES ('tracker_stripping_mode', ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
         ON CONFLICT(key) DO UPDATE SET
           value = excluded.value,
           updated_at = excluded.updated_at`,
      )
      .bind(mode)
      .run();
    return mode;
  }

  /**
   * Reads the live tracker protection mode and lifetime aggregate counters in a single batch.
   */
  async getTrackerProtectionConfig(
    defaultMode: TrackerStrippingMode,
  ): Promise<TrackerProtectionConfig> {
    const modeStmt = this.db.prepare(
      "SELECT value FROM settings WHERE key = 'tracker_stripping_mode'",
    );
    const statsStmt = this.db.prepare(
      "SELECT emails_cleaned, pixels_stripped, params_stripped, redirects_unwrapped, updated_at FROM tracker_stats WHERE id = 1",
    );

    const [modeRes, statsRes] = await this.db.batch([modeStmt, statsStmt]);
    const modeRow = modeRes.results[0] as { value: string } | undefined;
    const statsRow = statsRes.results[0] as
      | {
          emails_cleaned: number;
          pixels_stripped: number;
          params_stripped: number;
          redirects_unwrapped: number;
          updated_at: string | null;
        }
      | undefined;

    return {
      mode: parseTrackerStrippingMode(modeRow?.value, defaultMode),
      stats: {
        emails_cleaned: Number(statsRow?.emails_cleaned ?? 0),
        pixels_stripped: Number(statsRow?.pixels_stripped ?? 0),
        params_stripped: Number(statsRow?.params_stripped ?? 0),
        redirects_unwrapped: Number(statsRow?.redirects_unwrapped ?? 0),
        updated_at: statsRow?.updated_at ?? null,
      },
    };
  }

  /**
   * Returns the live catch-all mode from D1 `settings`, falling back to `defaultMode`.
   */
  async getCatchAllMode(defaultMode: CatchAllMode): Promise<CatchAllMode> {
    const row = await this.db
      .prepare("SELECT value FROM settings WHERE key = 'catch_all_mode'")
      .first<{ value: string }>();
    return parseCatchAllMode(row?.value, defaultMode);
  }

  /**
   * Persists the active catch-all mode in D1 `settings`.
   */
  async setCatchAllMode(mode: CatchAllMode): Promise<CatchAllMode> {
    await this.db
      .prepare(
        `INSERT INTO settings (key, value, updated_at)
         VALUES ('catch_all_mode', ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
         ON CONFLICT(key) DO UPDATE SET
           value = excluded.value,
           updated_at = excluded.updated_at`,
      )
      .bind(mode)
      .run();
    return mode;
  }

  /**
   * Lists catch-all wildcard rules ordered newest-first.
   */
  async listCatchAllRules(enabledOnly = false): Promise<CatchAllRuleRecord[]> {
    const query = enabledOnly
      ? "SELECT * FROM catch_all_rules WHERE enabled = 1 ORDER BY created_at DESC"
      : "SELECT * FROM catch_all_rules ORDER BY created_at DESC";
    const result = await this.db.prepare(query).all<CatchAllRuleRow>();
    return result.results.map(mapCatchAllRuleRow);
  }

  /**
   * Creates a new enabled catch-all wildcard rule, throwing `CatchAllRuleConflictError`
   * if the pattern already exists.
   */
  async createCatchAllRule(input: {
    pattern: string;
    note?: string;
  }): Promise<CatchAllRuleRecord> {
    const id = crypto.randomUUID();
    const pattern = input.pattern.trim().toLowerCase();
    const note = input.note ?? "";

    try {
      await this.db
        .prepare(
          "INSERT INTO catch_all_rules (id, pattern, enabled, note) VALUES (?, ?, 1, ?)",
        )
        .bind(id, pattern, note)
        .run();
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new CatchAllRuleConflictError(
          `Catch-all rule already exists: ${pattern}`,
        );
      }
      throw error;
    }

    const row = await this.db
      .prepare("SELECT * FROM catch_all_rules WHERE id = ?")
      .bind(id)
      .first<CatchAllRuleRow>();
    if (!row) {
      throw new Error(`Failed to reload created catch-all rule: ${id}`);
    }
    return mapCatchAllRuleRow(row);
  }

  /**
   * Updates `enabled` and/or `note` on a catch-all rule, returning `null` if not found.
   */
  async updateCatchAllRule(
    id: string,
    patch: { enabled?: boolean; note?: string },
  ): Promise<CatchAllRuleRecord | null> {
    const assignments: string[] = [];
    const values: unknown[] = [];

    if (patch.enabled !== undefined) {
      assignments.push("enabled = ?");
      values.push(patch.enabled ? 1 : 0);
    }
    if (patch.note !== undefined) {
      assignments.push("note = ?");
      values.push(patch.note);
    }

    if (assignments.length > 0) {
      values.push(id);
      const result = await this.db
        .prepare(
          `UPDATE catch_all_rules SET ${assignments.join(", ")} WHERE id = ?`,
        )
        .bind(...values)
        .run();

      if ((result.meta.changes ?? 0) === 0) {
        return null;
      }
    }

    const row = await this.db
      .prepare("SELECT * FROM catch_all_rules WHERE id = ?")
      .bind(id)
      .first<CatchAllRuleRow>();
    return row ? mapCatchAllRuleRow(row) : null;
  }

  /**
   * Deletes a catch-all rule by ID, returning `true` if a row was removed.
   */
  async deleteCatchAllRule(id: string): Promise<boolean> {
    const result = await this.db
      .prepare("DELETE FROM catch_all_rules WHERE id = ?")
      .bind(id)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  /**
   * Reads the combined catch-all configuration (mode, rules, blocked tombstones) in a single batch.
   */
  async getCatchAllConfig(defaultMode: CatchAllMode): Promise<CatchAllConfig> {
    const modeStmt = this.db.prepare(
      "SELECT value FROM settings WHERE key = 'catch_all_mode'",
    );
    const rulesStmt = this.db.prepare(
      "SELECT * FROM catch_all_rules ORDER BY created_at DESC",
    );
    const blockedStmt = this.db.prepare(
      "SELECT local_part FROM blocked_local_parts ORDER BY blocked_at DESC, local_part ASC LIMIT 500",
    );

    const [modeRes, rulesRes, blockedRes] = await this.db.batch([
      modeStmt,
      rulesStmt,
      blockedStmt,
    ]);

    const modeRow = modeRes.results[0] as { value: string } | undefined;
    const ruleRows = rulesRes.results as CatchAllRuleRow[];
    const blockedRows = blockedRes.results as Array<{ local_part: string }>;

    return {
      mode: parseCatchAllMode(modeRow?.value, defaultMode),
      rules: ruleRows.map(mapCatchAllRuleRow),
      blocked_local_parts: blockedRows.map((row) => row.local_part),
    };
  }
}

function mapAliasRow(row: AliasRow): AliasRecord {
  return {
    id: row.id,
    local_part: row.local_part,
    domain: row.domain,
    email: row.email,
    enabled: row.enabled === 1,
    unsub_version: Number(row.unsub_version ?? 1),
    note: row.note,
    source_hostname: row.source_hostname,
    inbound_count: Number(row.inbound_count),
    outbound_count: Number(row.outbound_count),
    pixels_stripped_count: Number(row.pixels_stripped_count ?? 0),
    links_cleaned_count: Number(row.links_cleaned_count ?? 0),
    last_used_at: row.last_used_at ?? null,
    created_at: row.created_at,
  };
}

function mapReverseAliasRow(row: ReverseAliasRow): ReverseAliasRecord {
  return {
    id: row.id,
    token: row.token,
    alias_id: row.alias_id,
    recipient_email: row.recipient_email,
    recipient_name: row.recipient_name,
    created_at: row.created_at,
    last_used_at: row.last_used_at ?? null,
  };
}

function mapCatchAllRuleRow(row: CatchAllRuleRow): CatchAllRuleRecord {
  return {
    id: row.id,
    pattern: row.pattern,
    enabled: row.enabled === 1,
    note: row.note,
    created_at: row.created_at,
  };
}

function parseCatchAllMode(
  raw: string | undefined,
  fallback: CatchAllMode,
): CatchAllMode {
  if (raw === "disabled" || raw === "rules" || raw === "all") {
    return raw;
  }
  return fallback;
}

function parseTrackerStrippingMode(
  raw: string | undefined,
  fallback: TrackerStrippingMode,
): TrackerStrippingMode {
  if (raw === "disabled" || raw === "pixels_only" || raw === "full") {
    return raw;
  }
  return fallback;
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!(error instanceof Error)) {
    return false;
  }
  const msg = error.message.toLowerCase();
  const causeMsg =
    error.cause instanceof Error ? error.cause.message.toLowerCase() : "";
  return (
    msg.includes("unique constraint failed") ||
    msg.includes("sqlite_constraint_unique") ||
    causeMsg.includes("unique constraint failed") ||
    causeMsg.includes("sqlite_constraint_unique")
  );
}
