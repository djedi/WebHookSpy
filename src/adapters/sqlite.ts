import { Database } from "bun:sqlite";
import fs from "fs";
import path from "path";
import type { StorageAdapter, EndpointRow, RequestRecord, NewRequestData } from "../storage";
import { EXPIRATION_MS, MAX_REQUESTS_PER_ENDPOINT, EndpointMissingError } from "../storage";

export class SqliteAdapter implements StorageAdapter {
  private db: Database;

  constructor(dbPath: string) {
    const dataDir = path.dirname(dbPath);
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

    this.db = new Database(dbPath, { create: true });
    this.db.run("PRAGMA journal_mode = WAL;");
    this.db.run("PRAGMA foreign_keys = ON;");
    this.db.run("PRAGMA busy_timeout = 5000;");
    this.db.run(
      `CREATE TABLE IF NOT EXISTS endpoints (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        password_hash TEXT,
        generation TEXT
      );`
    );
    try {
      this.db.run("ALTER TABLE endpoints ADD COLUMN password_hash TEXT");
    } catch {
      // Column already exists
    }
    try {
      this.db.run("ALTER TABLE endpoints ADD COLUMN generation TEXT");
    } catch {
      // Column already exists
    }
    this.db.run(
      `CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        endpoint_id TEXT NOT NULL,
        method TEXT NOT NULL,
        headers TEXT NOT NULL,
        body TEXT,
        truncated INTEGER DEFAULT 0,
        query TEXT,
        created_at TEXT NOT NULL,
        path TEXT NOT NULL,
        ip TEXT,
        generation TEXT,
        FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
      );`
    );
    try {
      this.db.run("ALTER TABLE requests ADD COLUMN generation TEXT");
    } catch {
      // Column already exists
    }
    this.db.run(
      `CREATE TABLE IF NOT EXISTS quarantined_requests (
        id INTEGER NOT NULL,
        endpoint_id TEXT NOT NULL,
        method TEXT NOT NULL,
        headers TEXT NOT NULL,
        body TEXT,
        truncated INTEGER DEFAULT 0,
        query TEXT,
        created_at TEXT NOT NULL,
        path TEXT NOT NULL,
        ip TEXT,
        quarantined_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );`
    );
    this.db.run("CREATE INDEX IF NOT EXISTS idx_requests_endpoint ON requests(endpoint_id);");

    // One-time upgrade migration for legacy rows lacking generation provenance:
    // - Delete orphaned requests with no parent endpoint.
    // - Quarantine ambiguous legacy requests (generation IS NULL) on legacy public endpoints
    //   (endpoints.generation IS NULL AND password_hash IS NULL) or predating endpoint creation
    //   into quarantined_requests for the remainder of their endpoint TTL, then remove from requests.
    // - Backfill generation on legacy endpoints so future restarts never re-trigger this heuristic.
    const migrateLegacy = this.db.transaction(() => {
      const nowIso = new Date().toISOString();
      this.db.run("DELETE FROM requests WHERE endpoint_id NOT IN (SELECT id FROM endpoints);");
      this.db.run(
        `INSERT INTO quarantined_requests
           (id, endpoint_id, method, headers, body, truncated, query, created_at, path, ip, quarantined_at, expires_at)
         SELECT r.id, r.endpoint_id, r.method, r.headers, r.body, r.truncated, r.query, r.created_at, r.path, r.ip, ?, e.expires_at
         FROM requests r
         JOIN endpoints e ON e.id = r.endpoint_id
         WHERE r.generation IS NULL
           AND (
             r.created_at < e.created_at
             OR (e.generation IS NULL AND e.password_hash IS NULL)
           );`,
        [nowIso]
      );
      this.db.run(
        `DELETE FROM requests
         WHERE generation IS NULL
           AND EXISTS (
             SELECT 1 FROM endpoints e
             WHERE e.id = requests.endpoint_id
               AND (
                 requests.created_at < e.created_at
                 OR (e.generation IS NULL AND e.password_hash IS NULL)
               )
           );`
      );
      const legacyEndpoints = this.db
        .prepare<{ id: string }, []>("SELECT id FROM endpoints WHERE generation IS NULL")
        .all();
      for (const ep of legacyEndpoints) {
        const gen = crypto.randomUUID();
        this.db.run("UPDATE endpoints SET generation = ? WHERE id = ?", [gen, ep.id]);
        this.db.run("UPDATE requests SET generation = ? WHERE endpoint_id = ? AND generation IS NULL", [
          gen,
          ep.id,
        ]);
      }
    });
    migrateLegacy.immediate();
  }

  async getEndpoint(id: string): Promise<EndpointRow | undefined> {
    const isoNow = new Date().toISOString();
    const stmt = this.db.prepare<EndpointRow, [string, string]>(
      "SELECT * FROM endpoints WHERE id = ? AND expires_at > ? LIMIT 1"
    );
    const row = (stmt.get(id, isoNow) as EndpointRow | null) ?? undefined;
    if (!row) return undefined;
    return {
      ...row,
      generation: row.generation ?? row.created_at,
    };
  }

  async createEndpoint(id: string, passwordHash: string | null): Promise<EndpointRow> {
    const now = new Date();
    const isoNow = now.toISOString();
    const expiresAt = new Date(now.getTime() + EXPIRATION_MS);
    const generation = crypto.randomUUID();
    const createTx = this.db.transaction(() => {
      // Remove any expired row with the same ID before inserting a fresh generation
      this.db.run("DELETE FROM endpoints WHERE id = ? AND expires_at <= ?", [id, isoNow]);
      this.db.run(
        "INSERT OR IGNORE INTO endpoints (id, created_at, expires_at, password_hash, generation) VALUES (?, ?, ?, ?, ?)",
        [id, isoNow, expiresAt.toISOString(), passwordHash, generation]
      );
    });
    createTx.immediate();
    return (await this.getEndpoint(id))!;
  }

  async refreshExpiration(id: string): Promise<void> {
    const now = Date.now();
    const isoNow = new Date(now).toISOString();
    const newExpiresAt = new Date(now + EXPIRATION_MS).toISOString();
    this.db.run("UPDATE endpoints SET expires_at = ? WHERE id = ? AND expires_at > ?", [
      newExpiresAt,
      id,
      isoNow,
    ]);
  }

  private assertGeneration(id: string, expectedGeneration?: string): void {
    if (expectedGeneration === undefined) return;
    const isoNow = new Date().toISOString();
    const existing = this.db
      .prepare<{ created_at: string; generation: string | null }, [string, string]>(
        "SELECT created_at, generation FROM endpoints WHERE id = ? AND expires_at > ? LIMIT 1"
      )
      .get(id, isoNow);
    const currentGeneration = existing ? (existing.generation ?? existing.created_at) : undefined;
    if (!existing || currentGeneration !== expectedGeneration) {
      throw new EndpointMissingError(id);
    }
  }

  async deleteEndpoint(id: string, expectedGeneration?: string): Promise<void> {
    const deleteTx = this.db.transaction(() => {
      this.assertGeneration(id, expectedGeneration);
      this.db.run("DELETE FROM requests WHERE endpoint_id = ?", [id]);
      this.db.run("DELETE FROM endpoints WHERE id = ?", [id]);
    });
    deleteTx.immediate();
  }

  async cleanupExpired(): Promise<void> {
    const isoNow = new Date().toISOString();
    this.db.run(
      "DELETE FROM requests WHERE endpoint_id IN (SELECT id FROM endpoints WHERE expires_at <= ?)",
      [isoNow]
    );
    this.db.run("DELETE FROM endpoints WHERE expires_at <= ?", [isoNow]);
    this.db.run("DELETE FROM quarantined_requests WHERE expires_at <= ?", [isoNow]);
  }

  async saveRequest(data: NewRequestData): Promise<RequestRecord> {
    const insertTx = this.db.transaction(() => {
      if (data.expected_generation !== undefined) {
        this.assertGeneration(data.endpoint_id, data.expected_generation);
      }
      const stmt = this.db.prepare(
        `INSERT INTO requests (endpoint_id, method, headers, body, truncated, query, created_at, path, ip, generation)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      let insertedId: number;
      try {
        const result = stmt.run(
          data.endpoint_id,
          data.method,
          data.headers,
          data.body,
          data.truncated ? 1 : 0,
          data.query,
          data.created_at,
          data.path,
          data.ip,
          data.expected_generation ?? null
        );
        insertedId = Number(result.lastInsertRowid);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (message.includes("FOREIGN KEY constraint failed")) {
          throw new EndpointMissingError(data.endpoint_id);
        }
        throw error;
      }

      if (data.expected_generation !== undefined) {
        const newExpiresAt = new Date(Date.now() + EXPIRATION_MS).toISOString();
        this.db.run("UPDATE endpoints SET expires_at = ? WHERE id = ?", [
          newExpiresAt,
          data.endpoint_id,
        ]);
        this.db.run(
          `DELETE FROM requests WHERE endpoint_id = ? AND id NOT IN (
            SELECT id FROM requests WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?
          )`,
          [data.endpoint_id, data.endpoint_id, MAX_REQUESTS_PER_ENDPOINT]
        );
      }
      return insertedId;
    });

    const id = insertTx.immediate();
    return {
      id,
      endpoint_id: data.endpoint_id,
      method: data.method,
      headers: data.headers,
      body: data.body,
      truncated: data.truncated ? 1 : 0,
      query: data.query,
      created_at: data.created_at,
      path: data.path,
      ip: data.ip,
    };
  }

  async getRequests(
    endpointId: string,
    limit = 100,
    expectedGeneration?: string
  ): Promise<RequestRecord[]> {
    const readTx = this.db.transaction(() => {
      this.assertGeneration(endpointId, expectedGeneration);
      const stmt = this.db.prepare<RequestRecord, [string, number]>(
        `SELECT * FROM requests WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?`
      );
      return stmt.all(endpointId, limit) as RequestRecord[];
    });
    return readTx();
  }

  async getRequestIds(
    endpointId: string,
    limit = 100,
    expectedGeneration?: string
  ): Promise<number[]> {
    const readTx = this.db.transaction(() => {
      this.assertGeneration(endpointId, expectedGeneration);
      const stmt = this.db.prepare<{ id: number }, [string, number]>(
        `SELECT id FROM requests WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?`
      );
      return stmt.all(endpointId, limit).map((row) => row.id);
    });
    return readTx();
  }

  async getRequest(
    endpointId: string,
    requestId: number,
    expectedGeneration?: string
  ): Promise<RequestRecord | undefined> {
    const readTx = this.db.transaction(() => {
      this.assertGeneration(endpointId, expectedGeneration);
      const stmt = this.db.prepare<RequestRecord, [string, number]>(
        "SELECT * FROM requests WHERE endpoint_id = ? AND id = ? LIMIT 1"
      );
      return (stmt.get(endpointId, requestId) as RequestRecord | null) ?? undefined;
    });
    return readTx();
  }

  async deleteRequest(
    endpointId: string,
    requestId: number,
    expectedGeneration?: string
  ): Promise<boolean> {
    const deleteTx = this.db.transaction(() => {
      this.assertGeneration(endpointId, expectedGeneration);
      const result = this.db.run(
        "DELETE FROM requests WHERE endpoint_id = ? AND id = ?",
        [endpointId, requestId]
      );
      return Number(result.changes) > 0;
    });
    return deleteTx.immediate();
  }

  async clearRequests(
    endpointId: string,
    expectedGeneration?: string
  ): Promise<{ deleted: number; clearedUpToId: number }> {
    const clearTx = this.db.transaction(() => {
      this.assertGeneration(endpointId, expectedGeneration);
      const maxRow = this.db
        .prepare<{ max_id: number }, string>(
          "SELECT COALESCE(MAX(id), 0) AS max_id FROM requests WHERE endpoint_id = ?"
        )
        .get(endpointId);
      const clearedUpToId = Number(maxRow?.max_id ?? 0);
      const result = this.db.prepare("DELETE FROM requests WHERE endpoint_id = ?").run(endpointId);
      return { deleted: Number(result.changes ?? 0), clearedUpToId };
    });
    return clearTx.immediate();
  }

  async deleteRequests(endpointId: string, expectedGeneration?: string): Promise<number> {
    const { deleted } = await this.clearRequests(endpointId, expectedGeneration);
    return deleted;
  }

  async pruneRequests(endpointId: string): Promise<void> {
    this.db.run(
      `DELETE FROM requests WHERE endpoint_id = ? AND id NOT IN (
        SELECT id FROM requests WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?
      )`,
      [endpointId, endpointId, MAX_REQUESTS_PER_ENDPOINT]
    );
  }

  async clearAll(): Promise<void> {
    this.db.run("DELETE FROM requests");
    this.db.run("DELETE FROM endpoints");
    this.db.run("DELETE FROM quarantined_requests");
  }
}
