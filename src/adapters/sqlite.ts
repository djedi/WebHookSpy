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
        FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
      );`
    );
    this.db.run("CREATE INDEX IF NOT EXISTS idx_requests_endpoint ON requests(endpoint_id);");
    // Purge any legacy orphaned requests created before foreign keys were enabled
    this.db.run("DELETE FROM requests WHERE endpoint_id NOT IN (SELECT id FROM endpoints);");
  }

  async getEndpoint(id: string): Promise<EndpointRow | undefined> {
    const stmt = this.db.prepare<EndpointRow, string>("SELECT * FROM endpoints WHERE id = ? LIMIT 1");
    const row = (stmt.get(id) as EndpointRow | null) ?? undefined;
    if (!row) return undefined;
    return {
      ...row,
      generation: row.generation ?? row.created_at,
    };
  }

  async createEndpoint(id: string, passwordHash: string | null): Promise<EndpointRow> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + EXPIRATION_MS);
    const generation = crypto.randomUUID();
    this.db.run(
      "INSERT OR IGNORE INTO endpoints (id, created_at, expires_at, password_hash, generation) VALUES (?, ?, ?, ?, ?)",
      [id, now.toISOString(), expiresAt.toISOString(), passwordHash, generation]
    );
    return (await this.getEndpoint(id))!;
  }

  async refreshExpiration(id: string): Promise<void> {
    const newExpiresAt = new Date(Date.now() + EXPIRATION_MS).toISOString();
    this.db.run("UPDATE endpoints SET expires_at = ? WHERE id = ?", [newExpiresAt, id]);
  }

  private assertGeneration(id: string, expectedGeneration?: string): void {
    if (expectedGeneration === undefined) return;
    const existing = this.db
      .prepare<{ created_at: string; generation: string | null }, string>(
        "SELECT created_at, generation FROM endpoints WHERE id = ? LIMIT 1"
      )
      .get(id);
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
    deleteTx();
  }

  async cleanupExpired(): Promise<void> {
    const isoNow = new Date().toISOString();
    this.db.run(
      "DELETE FROM requests WHERE endpoint_id IN (SELECT id FROM endpoints WHERE expires_at <= ?)",
      [isoNow]
    );
    this.db.run("DELETE FROM endpoints WHERE expires_at <= ?", [isoNow]);
  }

  async saveRequest(data: NewRequestData): Promise<RequestRecord> {
    const insertTx = this.db.transaction(() => {
      if (data.expected_generation !== undefined) {
        this.assertGeneration(data.endpoint_id, data.expected_generation);
      }
      const stmt = this.db.prepare(
        `INSERT INTO requests (endpoint_id, method, headers, body, truncated, query, created_at, path, ip)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
          data.ip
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

    const id = insertTx();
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

  async getRequests(endpointId: string, limit = 100): Promise<RequestRecord[]> {
    const stmt = this.db.prepare<RequestRecord, [string, number]>(
      `SELECT * FROM requests WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?`
    );
    return stmt.all(endpointId, limit) as RequestRecord[];
  }

  async getRequest(endpointId: string, requestId: number): Promise<RequestRecord | undefined> {
    const stmt = this.db.prepare<RequestRecord, [string, number]>(
      "SELECT * FROM requests WHERE endpoint_id = ? AND id = ? LIMIT 1"
    );
    return (stmt.get(endpointId, requestId) as RequestRecord | null) ?? undefined;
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
    return deleteTx();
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
    return clearTx();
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
  }
}
