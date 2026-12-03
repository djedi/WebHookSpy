import path from "path";
import { fileURLToPath } from "url";

export const EXPIRATION_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
export const MAX_REQUESTS_PER_ENDPOINT = 100;

export type EndpointRow = {
  id: string;
  created_at: string;
  expires_at: string;
  password_hash: string | null;
  generation?: string;
};

export type RequestRecord = {
  id: number;
  endpoint_id: string;
  method: string;
  headers: string;
  body: string | null;
  truncated: number;
  query: string | null;
  created_at: string;
  path: string;
  ip: string | null;
};

export class EndpointMissingError extends Error {
  constructor(endpointId: string) {
    super(`Endpoint not found or replaced: ${endpointId}`);
    this.name = "EndpointMissingError";
  }
}

export type NewRequestData = {
  endpoint_id: string;
  method: string;
  headers: string;
  body: string | null;
  truncated: boolean;
  query: string | null;
  created_at: string;
  path: string;
  ip: string | null;
  expected_generation?: string;
};

export interface StorageAdapter {
  getEndpoint(id: string): Promise<EndpointRow | undefined>;
  createEndpoint(id: string, passwordHash: string | null): Promise<EndpointRow>;
  refreshExpiration(id: string): Promise<void>;
  deleteEndpoint(id: string, expectedGeneration?: string): Promise<void>;
  cleanupExpired(): Promise<void>;
  saveRequest(data: NewRequestData): Promise<RequestRecord>;
  getRequests(endpointId: string, limit?: number, expectedGeneration?: string): Promise<RequestRecord[]>;
  getRequestIds(endpointId: string, limit?: number, expectedGeneration?: string): Promise<number[]>;
  getRequest(endpointId: string, requestId: number, expectedGeneration?: string): Promise<RequestRecord | undefined>;
  deleteRequest(endpointId: string, requestId: number, expectedGeneration?: string): Promise<boolean>;
  deleteRequests(endpointId: string, expectedGeneration?: string): Promise<number>;
  clearRequests(
    endpointId: string,
    expectedGeneration?: string
  ): Promise<{ deleted: number; clearedUpToId: number }>;
  pruneRequests(endpointId: string): Promise<void>;
  clearAll(): Promise<void>;
}

export async function createStorageAdapter(): Promise<StorageAdapter> {
  const storageBackend = process.env.STORAGE_BACKEND?.trim().toLowerCase();

  if (storageBackend === "redis") {
    const redisUrl = process.env.REDIS_URL;
    if (!redisUrl) throw new Error("REDIS_URL env var is required when STORAGE_BACKEND=redis");
    const { RedisAdapter } = await import("./adapters/redis");
    return new RedisAdapter(redisUrl);
  }

  if (!storageBackend || storageBackend === "sqlite") {
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    const projectRoot = path.join(__dirname, "..");
    const dbPath = path.join(projectRoot, "data", "webhookspy.sqlite");
    const { SqliteAdapter } = await import("./adapters/sqlite");
    return new SqliteAdapter(dbPath);
  }

  throw new Error(`Unsupported STORAGE_BACKEND: ${process.env.STORAGE_BACKEND}`);
}
