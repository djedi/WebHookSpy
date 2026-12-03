import Redis from "ioredis";
import type { StorageAdapter, EndpointRow, RequestRecord, NewRequestData } from "../storage";
import { EXPIRATION_MS, MAX_REQUESTS_PER_ENDPOINT, EndpointMissingError } from "../storage";

// Redis key helpers
const endpointKey = (id: string) => `endpoint:${id}`;
const requestsKey = (id: string) => `requests:${id}`;
const requestIdsKey = (id: string) => `request_ids:${id}`;
const quarantinedRequestsKey = (id: string) => `quarantined_requests:${id}`;
const seqKey = (id: string) => `request_seq:${id}`;

const CREATE_ENDPOINT_IF_ABSENT_LUA = `
if redis.call('EXISTS', KEYS[1]) == 1 and
   redis.call('HEXISTS', KEYS[1], 'id') == 1 and
   redis.call('HEXISTS', KEYS[1], 'created_at') == 1 then
  return {
    redis.call('HGET', KEYS[1], 'id'),
    redis.call('HGET', KEYS[1], 'created_at'),
    redis.call('HGET', KEYS[1], 'expires_at'),
    redis.call('HGET', KEYS[1], 'password_hash'),
    redis.call('HGET', KEYS[1], 'generation')
  }
end
-- Purge any legacy orphaned requests, ID index, sequence, or partial endpoint hash before publishing
redis.call('DEL', KEYS[1], KEYS[2], KEYS[3], KEYS[4])
redis.call('HSET', KEYS[1],
  'id', ARGV[1],
  'created_at', ARGV[2],
  'expires_at', ARGV[3],
  'password_hash', ARGV[4],
  'generation', ARGV[5]
)
redis.call('EXPIREAT', KEYS[1], tonumber(ARGV[6]))
return { ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5] }
`;

const SAVE_REQUEST_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return nil
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return nil
end
local id = redis.call('INCR', KEYS[3])
local payload = '{"id":' .. tostring(id) .. ARGV[4]
redis.call('ZADD', KEYS[2], id, payload)
redis.call('ZADD', KEYS[4], id, tostring(id))
local maxReqs = tonumber(ARGV[5])
if maxReqs and maxReqs > 0 then
  local count = redis.call('ZCARD', KEYS[2])
  if count > maxReqs then
    redis.call('ZREMRANGEBYRANK', KEYS[2], 0, count - maxReqs - 1)
  end
  local idCount = redis.call('ZCARD', KEYS[4])
  if idCount > maxReqs then
    redis.call('ZREMRANGEBYRANK', KEYS[4], 0, idCount - maxReqs - 1)
  end
end
redis.call('HSET', KEYS[1], 'expires_at', ARGV[2])
local unix = tonumber(ARGV[3])
redis.call('EXPIREAT', KEYS[1], unix)
redis.call('EXPIREAT', KEYS[2], unix)
redis.call('EXPIREAT', KEYS[3], unix)
redis.call('EXPIREAT', KEYS[4], unix)
return id
`;

const REFRESH_EXPIRATION_LUA = `
if redis.call('EXISTS', KEYS[1]) == 0 then
  return 0
end
redis.call('HSET', KEYS[1], 'expires_at', ARGV[1])
local unix = tonumber(ARGV[2])
redis.call('EXPIREAT', KEYS[1], unix)
redis.call('EXPIREAT', KEYS[2], unix)
redis.call('EXPIREAT', KEYS[3], unix)
redis.call('EXPIREAT', KEYS[4], unix)
return 1
`;

const DELETE_ENDPOINT_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return -1
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return -1
end
redis.call('DEL', KEYS[1], KEYS[2], KEYS[3], KEYS[4])
return 1
`;

const DELETE_REQUEST_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return -1
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return -1
end
redis.call('ZREMRANGEBYSCORE', KEYS[3], ARGV[2], ARGV[2])
return redis.call('ZREMRANGEBYSCORE', KEYS[2], ARGV[2], ARGV[2])
`;

const DELETE_REQUESTS_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return {-1, 0}
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return {-1, 0}
end
local count = redis.call('ZCARD', KEYS[2])
local top = redis.call('ZREVRANGE', KEYS[3], 0, 0)
local maxId = 0
if top and #top >= 1 then
  maxId = tonumber(top[1]) or 0
elseif count > 0 then
  local fallbackTop = redis.call('ZREVRANGE', KEYS[2], 0, 0, 'WITHSCORES')
  if fallbackTop and #fallbackTop >= 2 then
    maxId = tonumber(fallbackTop[2]) or 0
  end
end
if count > 0 then
  redis.call('DEL', KEYS[2], KEYS[3])
else
  redis.call('DEL', KEYS[3])
end
return {count, maxId}
`;

const GET_ENDPOINT_AND_UPGRADE_LUA = `
if redis.call('EXISTS', KEYS[1]) == 0 then
  return nil
end
local id = redis.call('HGET', KEYS[1], 'id')
local created = redis.call('HGET', KEYS[1], 'created_at')
if not id or id == '' or not created or created == '' then
  return nil
end
local expires = redis.call('HGET', KEYS[1], 'expires_at') or ''
local pw = redis.call('HGET', KEYS[1], 'password_hash') or ''
local gen = redis.call('HGET', KEYS[1], 'generation') or ''
if gen == '' then
  -- Legacy pre-upgrade endpoint hash: stamp a generation and quarantine ambiguous legacy captures on public endpoints
  gen = ARGV[1]
  redis.call('HSET', KEYS[1], 'generation', gen)
  if pw == '' and redis.call('EXISTS', KEYS[2]) == 1 then
    local ttl = redis.call('PTTL', KEYS[1])
    redis.call('RENAME', KEYS[2], KEYS[3])
    if ttl and ttl > 0 then
      redis.call('PEXPIRE', KEYS[3], ttl)
    end
    redis.call('DEL', KEYS[4])
  end
end
return { id, created, expires, pw, gen }
`;

const GET_REQUESTS_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return nil
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return nil
end
return redis.call('ZREVRANGE', KEYS[2], 0, tonumber(ARGV[2]) - 1)
`;

const GET_REQUEST_IDS_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return nil
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return nil
end
-- Read directly from the lightweight ID-only sorted set (never materializes request bodies)
local rawIds = redis.call('ZREVRANGE', KEYS[2], 0, tonumber(ARGV[2]) - 1)
local ids = {}
for i = 1, #rawIds do
  ids[i] = tonumber(rawIds[i])
end
return ids
`;

const GET_REQUEST_LUA = `
local created = redis.call('HGET', KEYS[1], 'created_at')
if not created then
  return nil
end
local gen = redis.call('HGET', KEYS[1], 'generation')
if not gen or gen == '' then
  gen = created
end
if ARGV[1] ~= '' and gen ~= ARGV[1] then
  return nil
end
return redis.call('ZRANGEBYSCORE', KEYS[2], ARGV[2], ARGV[2])
`;

export class RedisAdapter implements StorageAdapter {
  private redis: Redis;

  // Use rediss:// URL scheme for TLS (required for Azure Cache for Redis)
  constructor(redisUrl: string) {
    this.redis = new Redis(redisUrl);
  }

  async getEndpoint(id: string): Promise<EndpointRow | undefined> {
    const result = (await this.redis.eval(
      GET_ENDPOINT_AND_UPGRADE_LUA,
      4,
      endpointKey(id),
      requestsKey(id),
      quarantinedRequestsKey(id),
      requestIdsKey(id),
      crypto.randomUUID()
    )) as [string, string, string, string, string] | null;
    if (!result) return undefined;
    return {
      id: result[0],
      created_at: result[1],
      expires_at: result[2],
      password_hash: result[3] || null,
      generation: result[4],
    };
  }

  async createEndpoint(id: string, passwordHash: string | null): Promise<EndpointRow> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + EXPIRATION_MS);
    const unixSeconds = Math.floor(expiresAt.getTime() / 1000);
    const generation = crypto.randomUUID();

    const result = (await this.redis.eval(
      CREATE_ENDPOINT_IF_ABSENT_LUA,
      4,
      endpointKey(id),
      requestsKey(id),
      seqKey(id),
      requestIdsKey(id),
      id,
      now.toISOString(),
      expiresAt.toISOString(),
      passwordHash ?? "",
      generation,
      String(unixSeconds)
    )) as [string, string, string, string, string];

    return {
      id: result[0],
      created_at: result[1],
      expires_at: result[2],
      password_hash: result[3] || null,
      generation: result[4] || result[1],
    };
  }

  async refreshExpiration(id: string): Promise<void> {
    const newExpiresAt = new Date(Date.now() + EXPIRATION_MS);
    const unixSeconds = Math.floor(newExpiresAt.getTime() / 1000);

    await this.redis.eval(
      REFRESH_EXPIRATION_LUA,
      4,
      endpointKey(id),
      requestsKey(id),
      seqKey(id),
      requestIdsKey(id),
      newExpiresAt.toISOString(),
      String(unixSeconds)
    );
  }

  async deleteEndpoint(id: string, expectedGeneration?: string): Promise<void> {
    if (expectedGeneration === undefined) {
      await this.redis.del(endpointKey(id), requestsKey(id), seqKey(id), requestIdsKey(id));
      return;
    }
    const result = await this.redis.eval(
      DELETE_ENDPOINT_LUA,
      4,
      endpointKey(id),
      requestsKey(id),
      seqKey(id),
      requestIdsKey(id),
      expectedGeneration
    );
    if (Number(result) < 0) {
      throw new EndpointMissingError(id);
    }
  }

  async cleanupExpired(): Promise<void> {
    // Redis TTL handles expiry automatically
  }

  async saveRequest(data: NewRequestData): Promise<RequestRecord> {
    const newExpiresAt = new Date(Date.now() + EXPIRATION_MS);
    const unixSeconds = Math.floor(newExpiresAt.getTime() / 1000);
    const template: RequestRecord = {
      id: 0,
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
    const jsonSuffix = JSON.stringify(template).slice('{"id":0'.length);
    const pruneLimit = data.expected_generation !== undefined ? MAX_REQUESTS_PER_ENDPOINT : 0;
    const result = await this.redis.eval(
      SAVE_REQUEST_LUA,
      4,
      endpointKey(data.endpoint_id),
      requestsKey(data.endpoint_id),
      seqKey(data.endpoint_id),
      requestIdsKey(data.endpoint_id),
      data.expected_generation ?? "",
      newExpiresAt.toISOString(),
      String(unixSeconds),
      jsonSuffix,
      String(pruneLimit)
    );
    if (result === null || result === undefined) {
      throw new EndpointMissingError(data.endpoint_id);
    }
    return {
      ...template,
      id: Number(result),
    };
  }

  async getRequests(
    endpointId: string,
    limit = 100,
    expectedGeneration?: string
  ): Promise<RequestRecord[]> {
    if (expectedGeneration === undefined) {
      const items = await this.redis.zrevrange(requestsKey(endpointId), 0, limit - 1);
      return items.map((item) => JSON.parse(item) as RequestRecord);
    }
    const items = (await this.redis.eval(
      GET_REQUESTS_LUA,
      2,
      endpointKey(endpointId),
      requestsKey(endpointId),
      expectedGeneration,
      String(limit)
    )) as string[] | null;
    if (items === null) {
      throw new EndpointMissingError(endpointId);
    }
    return items.map((item) => JSON.parse(item) as RequestRecord);
  }

  async getRequestIds(
    endpointId: string,
    limit = 100,
    expectedGeneration?: string
  ): Promise<number[]> {
    const ids = (await this.redis.eval(
      GET_REQUEST_IDS_LUA,
      2,
      endpointKey(endpointId),
      requestIdsKey(endpointId),
      expectedGeneration ?? "",
      String(limit)
    )) as number[] | null;
    if (ids === null) {
      throw new EndpointMissingError(endpointId);
    }
    return ids.map((id) => Number(id));
  }

  async getRequest(
    endpointId: string,
    requestId: number,
    expectedGeneration?: string
  ): Promise<RequestRecord | undefined> {
    if (expectedGeneration === undefined) {
      const items = await this.redis.zrangebyscore(requestsKey(endpointId), requestId, requestId);
      return items.length ? (JSON.parse(items[0]) as RequestRecord) : undefined;
    }
    const items = (await this.redis.eval(
      GET_REQUEST_LUA,
      2,
      endpointKey(endpointId),
      requestsKey(endpointId),
      expectedGeneration,
      String(requestId)
    )) as string[] | null;
    if (items === null) {
      throw new EndpointMissingError(endpointId);
    }
    return items.length ? (JSON.parse(items[0]) as RequestRecord) : undefined;
  }

  async deleteRequest(
    endpointId: string,
    requestId: number,
    expectedGeneration?: string
  ): Promise<boolean> {
    if (expectedGeneration === undefined) {
      await this.redis.zremrangebyscore(requestIdsKey(endpointId), requestId, requestId);
      const removed = await this.redis.zremrangebyscore(requestsKey(endpointId), requestId, requestId);
      return removed > 0;
    }
    const result = await this.redis.eval(
      DELETE_REQUEST_LUA,
      3,
      endpointKey(endpointId),
      requestsKey(endpointId),
      requestIdsKey(endpointId),
      expectedGeneration,
      String(requestId)
    );
    if (Number(result) < 0) {
      throw new EndpointMissingError(endpointId);
    }
    return Number(result) > 0;
  }

  async clearRequests(
    endpointId: string,
    expectedGeneration?: string
  ): Promise<{ deleted: number; clearedUpToId: number }> {
    const result = (await this.redis.eval(
      DELETE_REQUESTS_LUA,
      3,
      endpointKey(endpointId),
      requestsKey(endpointId),
      requestIdsKey(endpointId),
      expectedGeneration ?? ""
    )) as [number, number];
    if (Number(result[0]) < 0) {
      throw new EndpointMissingError(endpointId);
    }
    return {
      deleted: Number(result[0]),
      clearedUpToId: Number(result[1]),
    };
  }

  async deleteRequests(endpointId: string, expectedGeneration?: string): Promise<number> {
    if (expectedGeneration === undefined) {
      const count = await this.redis.zcard(requestsKey(endpointId));
      // Keep seqKey intact so request IDs remain strictly monotonic for the endpoint's lifetime
      if (count > 0) {
        await this.redis.del(requestsKey(endpointId), requestIdsKey(endpointId));
      } else {
        await this.redis.del(requestIdsKey(endpointId));
      }
      return count;
    }
    const { deleted } = await this.clearRequests(endpointId, expectedGeneration);
    return deleted;
  }

  async pruneRequests(endpointId: string): Promise<void> {
    const count = await this.redis.zcard(requestsKey(endpointId));
    if (count > MAX_REQUESTS_PER_ENDPOINT) {
      await this.redis.zremrangebyrank(requestsKey(endpointId), 0, count - MAX_REQUESTS_PER_ENDPOINT - 1);
    }
    const idCount = await this.redis.zcard(requestIdsKey(endpointId));
    if (idCount > MAX_REQUESTS_PER_ENDPOINT) {
      await this.redis.zremrangebyrank(
        requestIdsKey(endpointId),
        0,
        idCount - MAX_REQUESTS_PER_ENDPOINT - 1
      );
    }
  }

  async clearAll(): Promise<void> {
    const patterns = [
      "endpoint:*",
      "requests:*",
      "request_ids:*",
      "quarantined_requests:*",
      "request_seq:*",
    ];
    for (const pattern of patterns) {
      let cursor = "0";
      do {
        const [nextCursor, keys] = await this.redis.scan(cursor, "MATCH", pattern, "COUNT", 100);
        cursor = nextCursor;
        if (keys.length > 0) await this.redis.del(...keys);
      } while (cursor !== "0");
    }
  }
}
