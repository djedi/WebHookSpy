import { beforeEach, describe, expect, it, setSystemTime } from "bun:test";
import { Database } from "bun:sqlite";
import fs from "fs";
import os from "os";
import path from "path";
import { SqliteAdapter } from "./sqlite";
import { EndpointMissingError } from "../storage";

const makeAdapter = () => new SqliteAdapter(":memory:");

function makeRequestData(endpointId: string) {
  return {
    endpoint_id: endpointId,
    method: "POST",
    headers: JSON.stringify({ "content-type": "application/json" }),
    body: '{"test": true}',
    truncated: false,
    query: null,
    created_at: new Date().toISOString(),
    path: `/${endpointId}`,
    ip: "127.0.0.1",
  };
}

describe("SqliteAdapter", () => {
  let adapter: SqliteAdapter;

  beforeEach(() => {
    adapter = makeAdapter();
  });

  describe("getEndpoint", () => {
    it("returns undefined for an unknown id", async () => {
      expect(await adapter.getEndpoint("nonexistent")).toBeUndefined();
    });

    it("returns the endpoint after creation", async () => {
      await adapter.createEndpoint("ep01", null);
      const found = await adapter.getEndpoint("ep01");
      expect(found?.id).toBe("ep01");
      expect(found?.password_hash).toBeNull();
    });
  });

  describe("createEndpoint", () => {
    it("stores the password hash", async () => {
      const ep = await adapter.createEndpoint("ep02", "bcrypt_hash");
      expect(ep.password_hash).toBe("bcrypt_hash");
    });

    it("sets expires_at approximately 7 days from now", async () => {
      const before = Date.now();
      const ep = await adapter.createEndpoint("ep03", null);
      const after = Date.now();
      const sevenDays = 7 * 24 * 60 * 60 * 1000;
      const expiresAt = new Date(ep.expires_at).getTime();
      expect(expiresAt).toBeGreaterThanOrEqual(before + sevenDays - 1000);
      expect(expiresAt).toBeLessThanOrEqual(after + sevenDays + 1000);
    });
  });

  describe("refreshExpiration", () => {
    it("pushes expires_at further into the future", async () => {
      const ep = await adapter.createEndpoint("ep04", null);
      const original = new Date(ep.expires_at).getTime();
      await new Promise((r) => setTimeout(r, 5));
      await adapter.refreshExpiration("ep04");
      const updated = await adapter.getEndpoint("ep04");
      expect(new Date(updated!.expires_at).getTime()).toBeGreaterThan(original);
    });
  });

  describe("deleteEndpoint", () => {
    it("removes the endpoint", async () => {
      await adapter.createEndpoint("ep05", null);
      await adapter.deleteEndpoint("ep05");
      expect(await adapter.getEndpoint("ep05")).toBeUndefined();
    });

    it("deletes associated requests so they do not resurface if endpoint is recreated", async () => {
      await adapter.createEndpoint("ep05b", null);
      await adapter.saveRequest(makeRequestData("ep05b"));
      expect((await adapter.getRequests("ep05b")).length).toBe(1);

      await adapter.deleteEndpoint("ep05b");
      expect((await adapter.getRequests("ep05b")).length).toBe(0);

      await adapter.createEndpoint("ep05b", null);
      expect((await adapter.getRequests("ep05b")).length).toBe(0);
    });

    it("purges legacy orphaned requests on startup migration", async () => {
      const legacyDir = fs.mkdtempSync(path.join(os.tmpdir(), "webhookspy-legacy-"));
      const legacyDbPath = path.join(legacyDir, "legacy.sqlite");
      try {
        // Simulate a database created before PRAGMA foreign_keys = ON
        const rawDb = new Database(legacyDbPath, { create: true });
        rawDb.run("PRAGMA foreign_keys = OFF;");
        rawDb.run(
          `CREATE TABLE endpoints (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            password_hash TEXT
          );`
        );
        rawDb.run(
          `CREATE TABLE requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint_id TEXT NOT NULL,
            method TEXT NOT NULL,
            headers TEXT NOT NULL,
            body TEXT,
            truncated INTEGER DEFAULT 0,
            query TEXT,
            created_at TEXT NOT NULL,
            path TEXT NOT NULL,
            ip TEXT
          );`
        );
        const now = new Date().toISOString();
        rawDb.run(
          "INSERT INTO endpoints (id, created_at, expires_at, password_hash) VALUES (?, ?, ?, ?)",
          ["legacy01", now, now, "hashed-secret"]
        );
        rawDb.run(
          "INSERT INTO requests (endpoint_id, method, headers, body, truncated, query, created_at, path, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          ["legacy01", "POST", "{}", "secret-payload", 0, null, now, "/legacy01", "127.0.0.1"]
        );
        rawDb.run("DELETE FROM endpoints WHERE id = ?", ["legacy01"]);
        rawDb.close();

        // Reopen with upgraded SqliteAdapter
        const migrated = new SqliteAdapter(legacyDbPath);
        expect((await migrated.getRequests("legacy01")).length).toBe(0);

        // Recreating the same ID as public must not expose old requests
        await migrated.createEndpoint("legacy01", null);
        expect((await migrated.getRequests("legacy01")).length).toBe(0);

        // Also simulate a legacy DB where a public replacement endpoint ALREADY existed before upgrade
        const rawDb2 = new Database(legacyDbPath, { create: true });
        rawDb2.run("PRAGMA foreign_keys = OFF;");
        const oldTime = "2026-01-01T00:00:00.000Z";
        const newTime = "2026-01-02T00:00:00.000Z";
        const futureTime = "2030-01-01T00:00:00.000Z";
        rawDb2.run(
          "INSERT INTO endpoints (id, created_at, expires_at, password_hash) VALUES (?, ?, ?, ?)",
          ["legacy02", newTime, futureTime, null]
        );
        rawDb2.run(
          "INSERT INTO requests (endpoint_id, method, headers, body, truncated, query, created_at, path, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          ["legacy02", "POST", "{}", "old-protected-leak", 0, null, oldTime, "/legacy02", "127.0.0.1"]
        );
        rawDb2.run(
          "INSERT INTO requests (endpoint_id, method, headers, body, truncated, query, created_at, path, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          ["legacy02", "POST", "{}", "ambiguous-legacy-capture", 0, null, newTime, "/legacy02", "127.0.0.1"]
        );
        rawDb2.close();

        // Upgrade quarantines ambiguous legacy captures on legacy public endpoints into quarantined_requests
        const migrated2 = new SqliteAdapter(legacyDbPath);
        expect(await migrated2.getRequests("legacy02")).toHaveLength(0);
        const verifyDb = new Database(legacyDbPath, { readonly: true });
        const quarantinedCount = (
          verifyDb
            .prepare<{ cnt: number }, string>(
              "SELECT COUNT(*) AS cnt FROM quarantined_requests WHERE endpoint_id = ?"
            )
            .get("legacy02")?.cnt ?? 0
        );
        verifyDb.close();
        expect(quarantinedCount).toBe(2);
        const upgradedEp = await migrated2.getEndpoint("legacy02");
        expect(upgradedEp?.generation).toBeTruthy();

        // Subsequent generation-checked captures survive restarts even if created_at precedes endpoint timestamp (clock skew)
        await migrated2.saveRequest({
          ...makeRequestData("legacy02"),
          created_at: oldTime,
          body: "verified-after-upgrade",
          expected_generation: upgradedEp!.generation,
        });
        const reopened = new SqliteAdapter(legacyDbPath);
        const survived = await reopened.getRequests("legacy02");
        expect(survived).toHaveLength(1);
        expect(survived[0].body).toBe("verified-after-upgrade");
      } finally {
        fs.rmSync(legacyDir, { recursive: true, force: true });
      }
    });

    it("rejects stale saveRequest when endpoint is deleted and recreated in the same millisecond", async () => {
      const frozen = new Date("2026-01-01T00:00:00.000Z");
      setSystemTime(frozen);
      try {
        const first = await adapter.createEndpoint("ep05c", null);
        await adapter.deleteEndpoint("ep05c");
        const replacement = await adapter.createEndpoint("ep05c", null);
        expect(replacement.created_at).toBe(first.created_at);
        expect(replacement.generation).not.toBe(first.generation);

        await expect(
          adapter.saveRequest({
            ...makeRequestData("ep05c"),
            expected_generation: first.generation,
          })
        ).rejects.toBeInstanceOf(EndpointMissingError);

        expect((await adapter.getRequests("ep05c")).length).toBe(0);

        // Stale-generation delete/clear must reject and preserve the replacement endpoint & its requests
        const newReq = await adapter.saveRequest({
          ...makeRequestData("ep05c"),
          expected_generation: replacement.generation,
        });
        await expect(adapter.deleteRequest("ep05c", newReq.id, first.generation)).rejects.toBeInstanceOf(
          EndpointMissingError
        );
        await expect(adapter.deleteRequests("ep05c", first.generation)).rejects.toBeInstanceOf(
          EndpointMissingError
        );
        await expect(adapter.deleteEndpoint("ep05c", first.generation)).rejects.toBeInstanceOf(
          EndpointMissingError
        );
        expect((await adapter.getEndpoint("ep05c"))?.generation).toBe(replacement.generation);
        expect((await adapter.getRequests("ep05c")).length).toBe(1);
      } finally {
        setSystemTime();
      }
    });
  });

  describe("saveRequest", () => {
    it("returns auto-incrementing ids", async () => {
      await adapter.createEndpoint("ep06", null);
      const r1 = await adapter.saveRequest(makeRequestData("ep06"));
      const r2 = await adapter.saveRequest(makeRequestData("ep06"));
      expect(r1.id).toBeGreaterThan(0);
      expect(r2.id).toBeGreaterThan(r1.id);
    });

    it("stores truncated as 0 or 1", async () => {
      await adapter.createEndpoint("ep07", null);
      const trunc = await adapter.saveRequest({ ...makeRequestData("ep07"), truncated: true });
      const notTrunc = await adapter.saveRequest({ ...makeRequestData("ep07"), truncated: false });
      expect(trunc.truncated).toBe(1);
      expect(notTrunc.truncated).toBe(0);
    });
  });

  describe("getRequests", () => {
    it("returns requests newest-first", async () => {
      await adapter.createEndpoint("ep08", null);
      const r1 = await adapter.saveRequest(makeRequestData("ep08"));
      const r2 = await adapter.saveRequest(makeRequestData("ep08"));
      const r3 = await adapter.saveRequest(makeRequestData("ep08"));
      const results = await adapter.getRequests("ep08");
      expect(results[0].id).toBe(r3.id);
      expect(results[1].id).toBe(r2.id);
      expect(results[2].id).toBe(r1.id);
    });

    it("respects the limit parameter", async () => {
      await adapter.createEndpoint("ep09", null);
      for (let i = 0; i < 5; i++) await adapter.saveRequest(makeRequestData("ep09"));
      expect((await adapter.getRequests("ep09", 3)).length).toBe(3);
    });

    it("returns an empty array for an endpoint with no requests", async () => {
      await adapter.createEndpoint("ep10", null);
      expect(await adapter.getRequests("ep10")).toEqual([]);
    });
  });

  describe("getRequest", () => {
    it("returns the specific request by id", async () => {
      await adapter.createEndpoint("ep11", null);
      const saved = await adapter.saveRequest(makeRequestData("ep11"));
      const found = await adapter.getRequest("ep11", saved.id);
      expect(found?.id).toBe(saved.id);
    });

    it("returns undefined for a non-existent request id", async () => {
      await adapter.createEndpoint("ep12", null);
      expect(await adapter.getRequest("ep12", 99999)).toBeUndefined();
    });

    it("does not return a request belonging to a different endpoint", async () => {
      await adapter.createEndpoint("ep13a", null);
      await adapter.createEndpoint("ep13b", null);
      const saved = await adapter.saveRequest(makeRequestData("ep13a"));
      expect(await adapter.getRequest("ep13b", saved.id)).toBeUndefined();
    });
  });

  describe("deleteRequest", () => {
    it("removes the request and returns true", async () => {
      await adapter.createEndpoint("ep14", null);
      const saved = await adapter.saveRequest(makeRequestData("ep14"));
      expect(await adapter.deleteRequest("ep14", saved.id)).toBe(true);
      expect(await adapter.getRequest("ep14", saved.id)).toBeUndefined();
    });

    it("returns false for a non-existent request", async () => {
      await adapter.createEndpoint("ep15", null);
      expect(await adapter.deleteRequest("ep15", 99999)).toBe(false);
    });
  });

  describe("deleteRequests", () => {
    it("removes all requests and returns the count", async () => {
      await adapter.createEndpoint("ep16", null);
      for (let i = 0; i < 3; i++) await adapter.saveRequest(makeRequestData("ep16"));
      expect(await adapter.deleteRequests("ep16")).toBe(3);
      expect(await adapter.getRequests("ep16")).toEqual([]);
    });

    it("returns 0 when there are no requests", async () => {
      await adapter.createEndpoint("ep17", null);
      expect(await adapter.deleteRequests("ep17")).toBe(0);
    });
  });

  describe("pruneRequests", () => {
    it("removes the oldest requests when the count exceeds 100", async () => {
      await adapter.createEndpoint("ep18", null);
      const ids: number[] = [];
      for (let i = 0; i < 105; i++) {
        ids.push((await adapter.saveRequest(makeRequestData("ep18"))).id);
      }

      await adapter.pruneRequests("ep18");
      const remaining = await adapter.getRequests("ep18", 200);

      expect(remaining.length).toBe(100);
      // Oldest 5 pruned
      const remainingIds = new Set(remaining.map((r) => r.id));
      for (let i = 0; i < 5; i++) expect(remainingIds.has(ids[i])).toBe(false);
      // Newest 100 kept
      for (let i = 5; i < 105; i++) expect(remainingIds.has(ids[i])).toBe(true);
    });

    it("leaves requests untouched when under the limit", async () => {
      await adapter.createEndpoint("ep19", null);
      for (let i = 0; i < 5; i++) await adapter.saveRequest(makeRequestData("ep19"));
      await adapter.pruneRequests("ep19");
      expect((await adapter.getRequests("ep19")).length).toBe(5);
    });
  });

  describe("cleanupExpired", () => {
    it("does not throw when there is nothing to clean", async () => {
      await expect(adapter.cleanupExpired()).resolves.toBeUndefined();
    });

    it("removes endpoints whose expires_at is in the past", async () => {
      await adapter.createEndpoint("ep20", null);
      // Backdating via internal db — acceptable in a unit test for this adapter
      (adapter as any).db.run(
        "UPDATE endpoints SET expires_at = ? WHERE id = ?",
        new Date(0).toISOString(),
        "ep20"
      );

      await adapter.cleanupExpired();
      expect(await adapter.getEndpoint("ep20")).toBeUndefined();
    });

    it("does not remove endpoints that have not yet expired", async () => {
      await adapter.createEndpoint("ep21", null);
      await adapter.cleanupExpired();
      expect(await adapter.getEndpoint("ep21")).toBeDefined();
    });
  });

  describe("clearAll", () => {
    it("removes all endpoints and requests", async () => {
      await adapter.createEndpoint("ep22", null);
      await adapter.createEndpoint("ep23", null);
      await adapter.saveRequest(makeRequestData("ep22"));

      await adapter.clearAll();

      expect(await adapter.getEndpoint("ep22")).toBeUndefined();
      expect(await adapter.getEndpoint("ep23")).toBeUndefined();
      expect(await adapter.getRequests("ep22")).toEqual([]);
    });
  });
});
