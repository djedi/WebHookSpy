import { afterAll, beforeAll, beforeEach, describe, expect, it, setSystemTime } from "bun:test";
import { RedisAdapter } from "./redis";
import { EndpointMissingError } from "../storage";

const REDIS_URL = process.env.REDIS_URL ?? "redis://localhost:6379";

async function tryConnect(): Promise<boolean> {
  try {
    const adapter = new RedisAdapter(REDIS_URL);
    await (adapter as any).redis.ping();
    await (adapter as any).redis.quit();
    return true;
  } catch {
    return false;
  }
}

describe("RedisAdapter", async () => {
  const available = await tryConnect();
  if (!available) {
    it.skip("Redis not available — skipping all Redis adapter tests", () => {});
    return;
  }

  let adapter: RedisAdapter;

  beforeAll(() => {
    adapter = new RedisAdapter(REDIS_URL);
  });

  afterAll(async () => {
    await adapter.clearAll();
    await (adapter as any).redis.quit();
  });

  beforeEach(async () => {
    await adapter.clearAll();
  });

  it("creates and retrieves an endpoint", async () => {
    const ep = await adapter.createEndpoint("redisep01", null);
    expect(ep.id).toBe("redisep01");
    expect(ep.password_hash).toBeNull();
    const fetched = await adapter.getEndpoint("redisep01");
    expect(fetched?.id).toBe("redisep01");
  });

  it("returns undefined for missing endpoint", async () => {
    const ep = await adapter.getEndpoint("nonexistent");
    expect(ep).toBeUndefined();
  });

  it("stores and retrieves requests in reverse order", async () => {
    await adapter.createEndpoint("redisep02", null);
    await adapter.saveRequest({ endpoint_id: "redisep02", method: "POST", headers: "{}", body: "a", truncated: false, query: null, created_at: new Date().toISOString(), path: "/", ip: null });
    await adapter.saveRequest({ endpoint_id: "redisep02", method: "GET", headers: "{}", body: null, truncated: false, query: null, created_at: new Date().toISOString(), path: "/", ip: null });
    const requests = await adapter.getRequests("redisep02");
    expect(requests).toHaveLength(2);
    expect(requests[0].method).toBe("GET");
    expect(requests[1].method).toBe("POST");
  });

  it("prunes requests above the limit", async () => {
    await adapter.createEndpoint("redisep03", null);
    for (let i = 0; i < 105; i++) {
      await adapter.saveRequest({ endpoint_id: "redisep03", method: "GET", headers: "{}", body: null, truncated: false, query: null, created_at: new Date().toISOString(), path: "/", ip: null });
    }
    await adapter.pruneRequests("redisep03");
    const requests = await adapter.getRequests("redisep03", 200);
    expect(requests.length).toBeLessThanOrEqual(100);
  });

  it("deletes a single request", async () => {
    await adapter.createEndpoint("redisep04", null);
    const req = await adapter.saveRequest({ endpoint_id: "redisep04", method: "DELETE", headers: "{}", body: null, truncated: false, query: null, created_at: new Date().toISOString(), path: "/", ip: null });
    const removed = await adapter.deleteRequest("redisep04", req.id);
    expect(removed).toBe(true);
    const fetched = await adapter.getRequest("redisep04", req.id);
    expect(fetched).toBeUndefined();
  });

  it("refreshes expiration without losing data", async () => {
    await adapter.createEndpoint("redisep05", null);
    await adapter.refreshExpiration("redisep05");
    const ep = await adapter.getEndpoint("redisep05");
    expect(ep?.id).toBe("redisep05");
  });

  it("deletes an endpoint and its requests", async () => {
    await adapter.createEndpoint("redisep06", null);
    await adapter.saveRequest({ endpoint_id: "redisep06", method: "POST", headers: "{}", body: null, truncated: false, query: null, created_at: new Date().toISOString(), path: "/", ip: null });
    await adapter.deleteEndpoint("redisep06");
    expect(await adapter.getEndpoint("redisep06")).toBeUndefined();
    expect(await adapter.getRequests("redisep06")).toHaveLength(0);
  });

  it("rejects saveRequest when endpoint is deleted or replaced (generation mismatch)", async () => {
    const ep = await adapter.createEndpoint("redisep07", null);
    await adapter.deleteEndpoint("redisep07");

    await expect(
      adapter.saveRequest({
        endpoint_id: "redisep07",
        method: "POST",
        headers: "{}",
        body: "late",
        truncated: false,
        query: null,
        created_at: new Date().toISOString(),
        path: "/redisep07",
        ip: null,
        expected_generation: ep.generation,
      })
    ).rejects.toBeInstanceOf(EndpointMissingError);

    expect(await adapter.getEndpoint("redisep07")).toBeUndefined();
    expect(await adapter.getRequests("redisep07")).toHaveLength(0);

    // refreshExpiration on a deleted endpoint must not recreate a partial hash
    await adapter.refreshExpiration("redisep07");
    expect(await adapter.getEndpoint("redisep07")).toBeUndefined();

    // Recreating in the same millisecond assigns a distinct generation and rejects old generation writes
    const frozen = new Date(ep.created_at);
    setSystemTime(frozen);
    try {
      const replacement = await adapter.createEndpoint("redisep07", null);
      expect(replacement.created_at).toBe(ep.created_at);
      expect(replacement.generation).not.toBe(ep.generation);
      await expect(
        adapter.saveRequest({
          endpoint_id: "redisep07",
          method: "POST",
          headers: "{}",
          body: "stale-after-recreate",
          truncated: false,
          query: null,
          created_at: new Date().toISOString(),
          path: "/redisep07",
          ip: null,
          expected_generation: ep.generation,
        })
      ).rejects.toBeInstanceOf(EndpointMissingError);
      expect(await adapter.getRequests("redisep07")).toHaveLength(0);

      // Stale-generation delete/clear must reject and preserve the replacement endpoint & its requests
      const newReq = await adapter.saveRequest({
        endpoint_id: "redisep07",
        method: "POST",
        headers: "{}",
        body: "keep-me",
        truncated: false,
        query: null,
        created_at: new Date().toISOString(),
        path: "/redisep07",
        ip: null,
        expected_generation: replacement.generation,
      });
      await expect(adapter.deleteRequest("redisep07", newReq.id, ep.generation)).rejects.toBeInstanceOf(
        EndpointMissingError
      );
      await expect(adapter.deleteRequests("redisep07", ep.generation)).rejects.toBeInstanceOf(
        EndpointMissingError
      );
      await expect(adapter.deleteEndpoint("redisep07", ep.generation)).rejects.toBeInstanceOf(
        EndpointMissingError
      );
      expect((await adapter.getEndpoint("redisep07"))?.generation).toBe(replacement.generation);
      expect(await adapter.getRequests("redisep07")).toHaveLength(1);
    } finally {
      setSystemTime();
    }
  });

  it("preserves the winning generation during concurrent endpoint creation", async () => {
    const [epA, epB] = await Promise.all([
      adapter.createEndpoint("redisep08", null),
      adapter.createEndpoint("redisep08", null),
    ]);
    expect(epA.generation).toBe(epB.generation);

    const [reqA, reqB] = await Promise.all([
      adapter.saveRequest({
        endpoint_id: "redisep08",
        method: "POST",
        headers: "{}",
        body: "a",
        truncated: false,
        query: null,
        created_at: new Date().toISOString(),
        path: "/redisep08",
        ip: null,
        expected_generation: epA.generation,
      }),
      adapter.saveRequest({
        endpoint_id: "redisep08",
        method: "POST",
        headers: "{}",
        body: "b",
        truncated: false,
        query: null,
        created_at: new Date().toISOString(),
        path: "/redisep08",
        ip: null,
        expected_generation: epB.generation,
      }),
    ]);
    expect(reqA.id).not.toBe(reqB.id);
    expect(await adapter.getRequests("redisep08")).toHaveLength(2);
  });

  it("keeps request IDs strictly monotonic across deleteRequests clears", async () => {
    const ep = await adapter.createEndpoint("redisep09", null);
    const first = await adapter.saveRequest({
      endpoint_id: "redisep09",
      method: "POST",
      headers: "{}",
      body: "before-clear",
      truncated: false,
      query: null,
      created_at: new Date().toISOString(),
      path: "/redisep09",
      ip: null,
      expected_generation: ep.generation,
    });
    expect(await adapter.deleteRequests("redisep09")).toBe(1);

    const second = await adapter.saveRequest({
      endpoint_id: "redisep09",
      method: "POST",
      headers: "{}",
      body: "after-clear",
      truncated: false,
      query: null,
      created_at: new Date().toISOString(),
      path: "/redisep09",
      ip: null,
      expected_generation: ep.generation,
    });
    expect(second.id).toBeGreaterThan(first.id);
  });

  it("purges legacy orphaned requests and partial hashes before creating a replacement endpoint", async () => {
    const rawRedis = (adapter as any).redis;
    // Simulate legacy orphan requests + partial hash missing id/created_at
    await rawRedis.hset("endpoint:redisep10", "expires_at", new Date().toISOString());
    await rawRedis.zadd(
      "requests:redisep10",
      1,
      JSON.stringify({ id: 1, endpoint_id: "redisep10", method: "POST", headers: "{}", body: "leaked-secret", truncated: 0, query: null, created_at: new Date().toISOString(), path: "/redisep10", ip: null })
    );
    await rawRedis.set("request_seq:redisep10", "5");

    // Partial hash must be treated as missing
    expect(await adapter.getEndpoint("redisep10")).toBeUndefined();

    // Creating a new public endpoint must purge the legacy orphan keys
    const created = await adapter.createEndpoint("redisep10", null);
    expect(created.id).toBe("redisep10");
    expect(await adapter.getRequests("redisep10")).toHaveLength(0);

    // Complete legacy public hash lacking generation quarantines ambiguous legacy captures on first read
    await rawRedis.hset("endpoint:redisep11", {
      id: "redisep11",
      created_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      password_hash: "",
    });
    await rawRedis.zadd(
      "requests:redisep11",
      1,
      JSON.stringify({ id: 1, endpoint_id: "redisep11", method: "POST", headers: "{}", body: "ambiguous-legacy", truncated: 0, query: null, created_at: new Date().toISOString(), path: "/redisep11", ip: null })
    );
    const upgraded = await adapter.getEndpoint("redisep11");
    expect(upgraded?.generation).toBeTruthy();
    expect(await adapter.getRequestIds("redisep11", 100, upgraded!.generation)).toEqual([]);
    // Ambiguous legacy captures are preserved in quarantined_requests:{id} rather than permanently deleted
    expect(await rawRedis.zcard("quarantined_requests:redisep11")).toBe(1);
  });
});
