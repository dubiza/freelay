/**
 * Cloudflare D1 HTTP Query API adapter implementing the `D1Database` interface.
 *
 * Allows the private Tailscale-hosted admin server to run `FreelayRepository` and Passkey
 * storage against the production Cloudflare D1 database over HTTPS without duplicating SQL.
 */

export interface D1RestAdapterConfig {
  /** Cloudflare Account ID owning the D1 database. */
  accountId: string;
  /** Target D1 database UUID. */
  databaseId: string;
  /** Scoped Cloudflare API token with `D1:Edit` permission on this database. */
  apiToken: string;
  /** Optional Cloudflare API base URL override (defaults to `https://api.cloudflare.com/client/v4`). */
  apiBaseUrl?: string;
  /** Request timeout in milliseconds (defaults to 15000). */
  timeoutMs?: number;
  /** Optional fetch implementation override for testing. */
  fetchImpl?: typeof fetch;
}

interface CloudflareD1ApiMeta {
  changed_db?: boolean;
  changes?: number;
  duration?: number;
  last_row_id?: number;
  rows_read?: number;
  rows_written?: number;
  size_after?: number;
}

interface CloudflareD1StatementResult {
  results?: Record<string, unknown>[];
  success: boolean;
  meta?: CloudflareD1ApiMeta;
}

interface CloudflareD1Envelope {
  success: boolean;
  result?: CloudflareD1StatementResult[];
  errors?: Array<{ code?: number; message?: string }>;
}

interface InternalStatementSpec {
  sql: string;
  params: unknown[];
}

function normalizeMeta(meta?: CloudflareD1ApiMeta): D1Meta & Record<string, unknown> {
  return {
    duration: meta?.duration ?? 0,
    size_after: meta?.size_after ?? 0,
    rows_read: meta?.rows_read ?? 0,
    rows_written: meta?.rows_written ?? 0,
    last_row_id: meta?.last_row_id ?? 0,
    changed_db: meta?.changed_db ?? false,
    changes: meta?.changes ?? 0,
  };
}

class D1RestPreparedStatement implements D1PreparedStatement {
  readonly #executor: (specs: InternalStatementSpec[]) => Promise<CloudflareD1StatementResult[]>;
  readonly #sql: string;
  readonly #params: unknown[];

  constructor(
    executor: (specs: InternalStatementSpec[]) => Promise<CloudflareD1StatementResult[]>,
    sql: string,
    params: unknown[] = [],
  ) {
    this.#executor = executor;
    this.#sql = sql;
    this.#params = params;
  }

  /** Returns the internal SQL + bound parameters for batch serialization. */
  toSpec(): InternalStatementSpec {
    return { sql: this.#sql, params: this.#params };
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new D1RestPreparedStatement(this.#executor, this.#sql, [...values]);
  }

  async first<T = unknown>(colName: string): Promise<T | null>;
  async first<T = Record<string, unknown>>(): Promise<T | null>;
  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const [stmtRes] = await this.#executor([this.toSpec()]);
    const rows = stmtRes?.results ?? [];
    if (rows.length === 0) {
      return null;
    }
    const firstRow = rows[0];
    if (colName !== undefined) {
      return (colName in firstRow ? firstRow[colName] : null) as T | null;
    }
    return firstRow as T;
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const [stmtRes] = await this.#executor([this.toSpec()]);
    return {
      results: (stmtRes?.results ?? []) as T[],
      success: true,
      meta: normalizeMeta(stmtRes?.meta),
    };
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const [stmtRes] = await this.#executor([this.toSpec()]);
    return {
      results: (stmtRes?.results ?? []) as T[],
      success: true,
      meta: normalizeMeta(stmtRes?.meta),
    };
  }

  async raw<T = unknown[]>(options: { columnNames: true }): Promise<[string[], ...T[]]>;
  async raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[] | [string[], ...T[]]> {
    const [stmtRes] = await this.#executor([this.toSpec()]);
    const rows = stmtRes?.results ?? [];
    if (rows.length === 0) {
      return [] as T[];
    }
    const columns = Object.keys(rows[0]);
    const values = rows.map((row) => columns.map((col) => row[col])) as T[];
    if (options?.columnNames) {
      return [columns, ...values];
    }
    return values;
  }
}

/**
 * Creates a `D1Database`-compatible client backed by Cloudflare's D1 HTTP Query API.
 */
export function createD1RestAdapter(config: D1RestAdapterConfig): D1Database {
  const accountId = config.accountId.trim();
  const databaseId = config.databaseId.trim();
  const apiToken = config.apiToken.trim();
  if (!accountId || !databaseId || !apiToken) {
    throw new Error(
      "D1 REST adapter requires non-empty accountId, databaseId, and apiToken",
    );
  }

  const baseUrl = (config.apiBaseUrl ?? "https://api.cloudflare.com/client/v4").replace(
    /\/+$/,
    "",
  );
  const queryUrl = `${baseUrl}/accounts/${encodeURIComponent(accountId)}/d1/database/${encodeURIComponent(databaseId)}/query`;
  const timeoutMs = config.timeoutMs ?? 15_000;
  const fetchFn = config.fetchImpl ?? fetch;

  async function execute(specs: InternalStatementSpec[]): Promise<CloudflareD1StatementResult[]> {
    if (specs.length === 0) {
      return [];
    }

    const payload =
      specs.length === 1
        ? { sql: specs[0].sql, params: specs[0].params }
        : { batch: specs.map((s) => ({ sql: s.sql, params: s.params })) };

    const response = await fetchFn(queryUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });

    let envelope: CloudflareD1Envelope;
    try {
      envelope = (await response.json()) as CloudflareD1Envelope;
    } catch {
      throw new Error(`D1 HTTP API returned non-JSON response (status ${response.status})`);
    }

    if (!response.ok || !envelope.success) {
      const errorMsg =
        envelope.errors
          ?.map((e) => e.message)
          .filter(Boolean)
          .join("; ") || `D1 HTTP API request failed with status ${response.status}`;
      throw new Error(errorMsg);
    }

    const results = envelope.result ?? [];
    if (results.length !== specs.length) {
      throw new Error(
        `D1 HTTP API returned ${results.length} result(s) for ${specs.length} statement(s)`,
      );
    }
    return results;
  }

  const adapter: D1Database = {
    prepare(query: string): D1PreparedStatement {
      return new D1RestPreparedStatement(execute, query);
    },

    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      if (statements.length === 0) {
        return [];
      }
      const specs = statements.map((stmt) => {
        if (!(stmt instanceof D1RestPreparedStatement)) {
          throw new Error("D1RestAdapter.batch only accepts statements prepared by the same adapter");
        }
        return stmt.toSpec();
      });
      const rawResults = await execute(specs);
      return rawResults.map((stmtRes) => ({
        results: (stmtRes.results ?? []) as T[],
        success: true,
        meta: normalizeMeta(stmtRes.meta),
      }));
    },

    async exec(query: string): Promise<D1ExecResult> {
      const start = Date.now();
      await execute([{ sql: query, params: [] }]);
      return { count: 1, duration: Date.now() - start };
    },

    withSession(): D1DatabaseSession {
      throw new Error("D1DatabaseSession is not supported over the D1 HTTP REST adapter");
    },

    async dump(): Promise<ArrayBuffer> {
      throw new Error("D1Database.dump is not supported over the D1 HTTP REST adapter");
    },
  };

  return adapter;
}
