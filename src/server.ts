import { Elysia, t } from "elysia";
import { swagger } from "@elysiajs/swagger";
import fs from "fs/promises";
import { isIP } from "net";
import { fileURLToPath } from "url";
import path from "path";
import { createStorageAdapter, EndpointMissingError, EXPIRATION_MS } from "./storage";
import type { EndpointRow, RequestRecord } from "./storage";

// Path setup
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.join(__dirname, "..");
const siteDir = path.join(projectRoot, "_site");
const endpointHtmlPath = path.join(siteDir, "endpoint", "index.html");
const indexHtmlPath = path.join(siteDir, "index.html");

// Storage
const storage = await createStorageAdapter();

// Types
type SerializableRequest = {
  id: number;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  truncated: boolean;
  query: Record<string, string>;
  createdAt: string;
  path: string;
  ip: string | null;
};

type Subscriber = {
  endpointId: string;
  clientIp: string;
  send: (payload: string, isTerminal?: boolean) => void;
  close: () => void;
  getQueuedBytes: () => number;
};

// Constants
const APP_VERSION = process.env.APP_VERSION ?? "dev";
const MAX_BODY_BYTES = 512 * 1024;

// Rate limiting configuration
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_ENDPOINT_CREATES = 10;
const RATE_LIMIT_MAX_REQUESTS = 100;
const RATE_LIMIT_MAX_AUTH_ATTEMPTS = 30;
export const MAX_RATE_LIMIT_ENTRIES = 10_000;

// SSE limits
const MAX_SUBSCRIBERS_PER_ENDPOINT = 50;
const MAX_SUBSCRIBERS_PER_CLIENT = 20;
const MAX_TOTAL_SUBSCRIBERS = 1_000;
const MAX_SSE_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_SSE_BUFFER_BYTES = 32 * 1024 * 1024;
const MAX_SSE_EVENT_BYTES = 1024 * 1024;
const SSE_DRAIN_TIMEOUT_MS = 1_000;
const SSE_TERMINAL_RESERVE_BYTES = 128;
const MAX_BATCH_REQUEST_IDS = 20;
const MAX_BATCH_RESPONSE_BYTES = 16 * 1024 * 1024;
const VERIFIED_KEY_CACHE_TTL_MS = 60_000;
const MAX_VERIFIED_KEY_CACHE_ENTRIES = 1_000;

// Password hashing / verification concurrency limits (Argon2id uses ~64MiB per job)
const MAX_CONCURRENT_PASSWORD_OPS = 4;
const MAX_QUEUED_PASSWORD_OPS = 16;
let activePasswordOps = 0;
const passwordOpQueue: Array<() => void> = [];

class PasswordQueueFullError extends Error {
  constructor() {
    super("Server busy. Please try again shortly.");
    this.name = "PasswordQueueFullError";
  }
}

async function runPasswordOp<T>(fn: () => Promise<T>): Promise<T> {
  if (activePasswordOps < MAX_CONCURRENT_PASSWORD_OPS) {
    activePasswordOps++;
  } else {
    if (passwordOpQueue.length >= MAX_QUEUED_PASSWORD_OPS) {
      throw new PasswordQueueFullError();
    }
    // Slot is transferred directly from the finishing operation to this waiter
    await new Promise<void>((resolve) => {
      passwordOpQueue.push(resolve);
    });
  }
  try {
    return await fn();
  } finally {
    const next = passwordOpQueue.shift();
    if (next) {
      next();
    } else {
      activePasswordOps--;
    }
  }
}

function canonicalizeIpv6(ip: string): string {
  const lower = ip.toLowerCase();
  const [leftRaw, rightRaw] = lower.split("::");
  const parsePart = (part: string): number[] => {
    if (!part) return [];
    const tokens = part.split(":");
    const groups: number[] = [];
    for (const token of tokens) {
      if (token.includes(".")) {
        const octets = token.split(".").map(Number);
        groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };

  let groups: number[];
  if (rightRaw !== undefined) {
    const left = parsePart(leftRaw);
    const right = parsePart(rightRaw);
    const missing = 8 - left.length - right.length;
    groups = [...left, ...new Array<number>(Math.max(0, missing)).fill(0), ...right];
  } else {
    groups = parsePart(leftRaw);
  }
  if (groups.length !== 8) return lower;

  // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d)
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    return `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`;
  }

  // RFC 5952 longest run of >= 2 zero groups
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const before = hex.slice(0, bestStart).join(":");
  const after = hex.slice(bestStart + bestLen).join(":");
  return `${before}::${after}`;
}

export function normalizeIp(ip: string): string {
  let trimmed = ip.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    trimmed = trimmed.slice(1, -1);
  }
  const zoneIdx = trimmed.indexOf("%");
  if (zoneIdx !== -1) {
    trimmed = trimmed.slice(0, zoneIdx);
  }
  if (trimmed.toLowerCase().startsWith("::ffff:")) {
    const mapped = trimmed.slice(7);
    if (isIP(mapped) === 4) return mapped;
  }
  if (isIP(trimmed) === 6) {
    return canonicalizeIpv6(trimmed);
  }
  return trimmed;
}

function isLoopbackIp(ip: string): boolean {
  const normalized = normalizeIp(ip);
  return normalized === "::1" || normalized === "127.0.0.1" || normalized.startsWith("127.");
}

function isPrivateIp(ip: string): boolean {
  const normalized = normalizeIp(ip);
  if (isLoopbackIp(normalized)) return true;
  if (normalized.startsWith("10.")) return true;
  if (normalized.startsWith("192.168.")) return true;
  const parts = normalized.split(".");
  if (parts.length === 4 && parts[0] === "172") {
    const second = Number(parts[1]);
    if (second >= 16 && second <= 31) return true;
  }
  const lower = normalized.toLowerCase();
  return lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80:");
}

function parseTrustedProxies(raw: string | undefined): Set<string> {
  const result = new Set<string>();
  if (!raw) return result;
  for (const token of raw.split(",")) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (lower === "loopback" || lower === "private") {
      result.add(lower);
    } else {
      result.add(normalizeIp(trimmed).toLowerCase());
    }
  }
  return result;
}

function isTrustedProxy(ip: string, trusted: Set<string>): boolean {
  if (trusted.size === 0) return false;
  const normalized = normalizeIp(ip).toLowerCase();
  if (trusted.has(normalized)) return true;
  if (trusted.has("loopback") && isLoopbackIp(normalized)) return true;
  if (trusted.has("private") && isPrivateIp(normalized)) return true;
  return false;
}

export function resolveClientIp(
  request: Request,
  socketIp: string | null | undefined,
  trustedProxiesRaw = process.env.TRUSTED_PROXIES
): string {
  if (!socketIp) return "unknown";
  const normalizedSocket = normalizeIp(socketIp);
  const trusted = parseTrustedProxies(trustedProxiesRaw);
  if (!isTrustedProxy(normalizedSocket, trusted)) {
    return normalizedSocket;
  }

  const forwardedFor = request.headers.get("x-forwarded-for");
  if (forwardedFor) {
    const rawHops = forwardedFor.split(",").map((entry) => entry.trim());
    // Walk right-to-left: validate raw hop syntax BEFORE canonicalizing, stopping at any malformed hop
    for (let i = rawHops.length - 1; i >= 0; i--) {
      const rawHop = rawHops[i];
      if (!rawHop || rawHop.includes("%") || isIP(rawHop) === 0) {
        return normalizedSocket;
      }
      const hop = normalizeIp(rawHop);
      if (!isTrustedProxy(hop, trusted)) {
        return hop;
      }
    }
    return normalizedSocket;
  }

  return normalizedSocket;
}

// Rate limiting stores
const endpointCreateLimiter = new Map<string, { count: number; resetTime: number }>();
const requestLimiter = new Map<string, { count: number; resetTime: number }>();
const authLimiter = new Map<string, { count: number; resetTime: number }>();
const limiterLastSweep = new WeakMap<
  Map<string, { count: number; resetTime: number }>,
  number
>();

// SSE subscribers
const subscribers = new Map<string, Set<Subscriber>>();
const drainingSubscribers = new Set<Subscriber>();
const deletedGenerations = new Map<string, number>();
const clearedUpToId = new Map<string, { id: number; expiresAt: number }>();
const generationExpiry = new Map<string, number>();
const verifiedKeyCache = new Map<string, { expiresAt: number; genKey: string }>();
let lastCleanup = 0;
let reclaimingExpired = false;

const encoder = new TextEncoder();

// Security headers
const securityHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-XSS-Protection": "1; mode=block",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'",
};

// Access key constants
export const ACCESS_KEY_PREFIX = "whspy_";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Utility functions
export function checkRateLimit(
  limiter: Map<string, { count: number; resetTime: number }>,
  ip: string,
  maxRequests: number
): { allowed: boolean; remaining: number; resetIn: number } {
  const now = Date.now();
  const record = limiter.get(ip);

  if (!record || now > record.resetTime) {
    if (!record && limiter.size >= MAX_RATE_LIMIT_ENTRIES) {
      const lastSweep = limiterLastSweep.get(limiter) ?? 0;
      if (now - lastSweep >= 1_000) {
        limiterLastSweep.set(limiter, now);
        for (const [key, entry] of limiter) {
          if (now > entry.resetTime) limiter.delete(key);
        }
      }
      if (limiter.size >= MAX_RATE_LIMIT_ENTRIES) {
        return { allowed: false, remaining: 0, resetIn: RATE_LIMIT_WINDOW_MS };
      }
    }
    limiter.set(ip, { count: 1, resetTime: now + RATE_LIMIT_WINDOW_MS });
    return { allowed: true, remaining: maxRequests - 1, resetIn: RATE_LIMIT_WINDOW_MS };
  }

  if (record.count >= maxRequests) {
    return { allowed: false, remaining: 0, resetIn: record.resetTime - now };
  }

  record.count++;
  return { allowed: true, remaining: maxRequests - record.count, resetIn: record.resetTime - now };
}

export function addSecurityHeaders(response: Response): Response {
  const newHeaders = new Headers(response.headers);
  for (const [key, value] of Object.entries(securityHeaders)) {
    newHeaders.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders,
  });
}

export function rateLimitResponse(resetIn: number): Response {
  return new Response(JSON.stringify({ error: "Too many requests. Please slow down." }), {
    status: 429,
    headers: {
      "Content-Type": "application/json",
      "Retry-After": String(Math.ceil(resetIn / 1000)),
    },
  });
}

export function isValidEndpointId(id: string): boolean {
  return /^[a-f0-9]{32}$/i.test(id);
}

export function generateAccessKey(): string {
  const randomBytes = crypto.getRandomValues(new Uint8Array(24));
  const base64 = btoa(String.fromCharCode(...randomBytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
  return ACCESS_KEY_PREFIX + base64;
}

async function hashAccessKey(key: string): Promise<string> {
  return await runPasswordOp(() => Bun.password.hash(key));
}

async function verifyAccessKey(key: string, hash: string): Promise<boolean> {
  return await runPasswordOp(() => Bun.password.verify(key, hash));
}

function isEndpointProtected(endpoint: EndpointRow): boolean {
  return endpoint.password_hash !== null;
}

function hashVerifiedKeyCache(genKey: string, accessKey: string): string {
  const hasher = new Bun.CryptoHasher("sha256");
  hasher.update(genKey);
  hasher.update("\0");
  hasher.update(accessKey);
  return hasher.digest("hex");
}

function invalidateVerifiedKeyCacheForGeneration(genKey: string): void {
  for (const [digest, entry] of verifiedKeyCache) {
    if (entry.genKey === genKey) verifiedKeyCache.delete(digest);
  }
}

async function verifyEndpointAccess(
  endpoint: EndpointRow,
  queryKey: string | undefined,
  headerKey: string | undefined,
  clientIp: string,
  set: { status?: number | string; headers: Record<string, string | number> }
): Promise<{ error: string; protected?: boolean } | null> {
  if (!isEndpointProtected(endpoint)) return null;

  const accessKey = queryKey || headerKey;
  if (!accessKey) {
    set.status = 401;
    return { error: "Access key required", protected: true };
  }

  const genKey = subscriberKey(endpoint.id, endpoint.generation ?? endpoint.created_at);
  const cacheDigest = hashVerifiedKeyCache(genKey, accessKey);
  const now = Date.now();
  const cached = verifiedKeyCache.get(cacheDigest);
  if (cached && cached.expiresAt > now) {
    return null;
  }

  const rateCheck = checkRateLimit(authLimiter, clientIp, RATE_LIMIT_MAX_AUTH_ATTEMPTS);
  if (!rateCheck.allowed) {
    set.status = 429;
    set.headers["Retry-After"] = String(Math.ceil(rateCheck.resetIn / 1000));
    return { error: "Too many requests. Please slow down." };
  }

  try {
    if (!(await verifyAccessKey(accessKey, endpoint.password_hash!))) {
      set.status = 401;
      return { error: "Access key required", protected: true };
    }
  } catch (error) {
    if (error instanceof PasswordQueueFullError) {
      set.status = 503;
      set.headers["Retry-After"] = "1";
      return { error: error.message };
    }
    throw error;
  }

  if (verifiedKeyCache.size >= MAX_VERIFIED_KEY_CACHE_ENTRIES) {
    for (const [digest, entry] of verifiedKeyCache) {
      if (entry.expiresAt <= now) verifiedKeyCache.delete(digest);
    }
    if (verifiedKeyCache.size >= MAX_VERIFIED_KEY_CACHE_ENTRIES) {
      const oldest = verifiedKeyCache.keys().next().value;
      if (oldest !== undefined) verifiedKeyCache.delete(oldest);
    }
  }
  verifiedKeyCache.set(cacheDigest, { expiresAt: now + VERIFIED_KEY_CACHE_TTL_MS, genKey });
  return null;
}

function generateEndpointId(): string {
  return crypto.randomUUID().replace(/-/g, "");
}

async function createEndpoint(
  id = generateEndpointId(),
  secure = false
): Promise<{ endpoint: EndpointRow; accessKey?: string }> {
  let passwordHash: string | null = null;
  let accessKey: string | undefined;

  if (secure) {
    accessKey = generateAccessKey();
    passwordHash = await hashAccessKey(accessKey);
  }

  const endpoint = await storage.createEndpoint(id, passwordHash);
  return { endpoint, accessKey };
}

async function ensureEndpoint(id?: string): Promise<EndpointRow> {
  const endpointId = id ?? generateEndpointId();
  const existing = await storage.getEndpoint(endpointId);
  if (existing) return existing;
  const { endpoint } = await createEndpoint(endpointId, false);
  return endpoint;
}

function mapRequest(row: RequestRecord): SerializableRequest {
  return {
    id: row.id,
    method: row.method,
    headers: row.headers ? (JSON.parse(row.headers) as Record<string, string>) : {},
    body: row.body,
    truncated: Boolean(row.truncated),
    query: row.query ? (JSON.parse(row.query) as Record<string, string>) : {},
    createdAt: row.created_at,
    path: row.path,
    ip: row.ip,
  };
}

async function reclaimExpiredGenerations(now = Date.now()): Promise<void> {
  if (reclaimingExpired) return;
  reclaimingExpired = true;
  try {
    for (const [genKey] of Array.from(generationExpiry)) {
      const sepIdx = genKey.indexOf(":");
      if (sepIdx <= 0) {
        generationExpiry.delete(genKey);
        continue;
      }
      const endpointId = genKey.slice(0, sepIdx);
      const generation = genKey.slice(sepIdx + 1);

      // Revalidate against shared storage so both expiry and cross-replica deletions are detected accurately
      try {
        const current = await storage.getEndpoint(endpointId);
        if (current && (current.generation ?? current.created_at) === generation) {
          const refreshedExpiry = Date.parse(current.expires_at);
          if (!Number.isNaN(refreshedExpiry) && refreshedExpiry > now) {
            generationExpiry.set(genKey, refreshedExpiry);
            continue;
          }
        }
      } catch {
        // Transient storage error — retry on next cleanup tick rather than falsely closing active streams
        continue;
      }

      generationExpiry.delete(genKey);
      clearedUpToId.delete(genKey);
      invalidateVerifiedKeyCacheForGeneration(genKey);
      broadcast(endpointId, generation, { type: "endpoint_deleted" }, true);
      closeSubscribers(endpointId, generation);
    }
  } finally {
    reclaimingExpired = false;
  }
}

function maybeCleanupExpired(): void {
  const now = Date.now();
  if (now - lastCleanup < 60_000) return;
  lastCleanup = now;
  reclaimExpiredGenerations(now).catch((error) => {
    console.error("Failed to reclaim expired SSE generations", error);
  });
  storage.cleanupExpired().catch((error) => {
    console.error("Failed to clean up expired storage records", error);
  });
}

function subscriberKey(endpointId: string, generation: string): string {
  return `${endpointId}:${generation}`;
}

function getEndpointSubscriberCount(endpointId: string): number {
  let count = 0;
  const prefix = `${endpointId}:`;
  for (const [key, set] of subscribers) {
    if (key.startsWith(prefix)) count += set.size;
  }
  for (const sub of drainingSubscribers) {
    if (sub.endpointId === endpointId) count++;
  }
  return count;
}

function getClientSubscriberCount(clientIp: string): number {
  let count = 0;
  for (const set of subscribers.values()) {
    for (const sub of set) {
      if (sub.clientIp === clientIp) count++;
    }
  }
  for (const sub of drainingSubscribers) {
    if (sub.clientIp === clientIp) count++;
  }
  return count;
}

function getTotalSubscribers(): number {
  let total = drainingSubscribers.size;
  for (const set of subscribers.values()) {
    total += set.size;
  }
  return total;
}

function getTotalSseBufferedBytes(): number {
  let total = 0;
  for (const set of subscribers.values()) {
    for (const sub of set) {
      total += sub.getQueuedBytes();
    }
  }
  for (const sub of drainingSubscribers) {
    total += sub.getQueuedBytes();
  }
  return total;
}

function addSubscriber(endpointId: string, generation: string, subscriber: Subscriber): void {
  const key = subscriberKey(endpointId, generation);
  const set = subscribers.get(key) ?? new Set<Subscriber>();
  set.add(subscriber);
  subscribers.set(key, set);
}

function removeSubscriber(endpointId: string, generation: string, subscriber: Subscriber): void {
  const key = subscriberKey(endpointId, generation);
  const set = subscribers.get(key);
  if (!set) return;
  set.delete(subscriber);
  if (!set.size) subscribers.delete(key);
}

function broadcast(
  endpointId: string,
  generation: string,
  payload: unknown,
  isTerminal = false
): void {
  const key = subscriberKey(endpointId, generation);
  const set = subscribers.get(key);
  if (!set?.size) return;
  const body = `data: ${JSON.stringify(payload)}\n\n`;
  for (const subscriber of set) {
    try {
      subscriber.send(body, isTerminal);
    } catch {
      subscriber.close();
      set.delete(subscriber);
    }
  }
}

function closeSubscribers(endpointId: string, generation: string): void {
  const key = subscriberKey(endpointId, generation);
  const set = subscribers.get(key);
  if (!set?.size) return;
  for (const subscriber of Array.from(set)) {
    try {
      subscriber.close();
    } catch {
      // Ignore closing errors
    }
  }
  subscribers.delete(key);
}

// Clean up old rate limit entries periodically
const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [ip, record] of endpointCreateLimiter) {
    if (now > record.resetTime) endpointCreateLimiter.delete(ip);
  }
  for (const [ip, record] of requestLimiter) {
    if (now > record.resetTime) requestLimiter.delete(ip);
  }
  for (const [ip, record] of authLimiter) {
    if (now > record.resetTime) authLimiter.delete(ip);
  }
  for (const [genKey, expiresAt] of deletedGenerations) {
    if (now > expiresAt) deletedGenerations.delete(genKey);
  }
  for (const [genKey, entry] of clearedUpToId) {
    if (now >= entry.expiresAt) clearedUpToId.delete(genKey);
  }
  for (const [digest, entry] of verifiedKeyCache) {
    if (now >= entry.expiresAt) verifiedKeyCache.delete(digest);
  }
  reclaimExpiredGenerations(now).catch((error) => {
    console.error("Failed to reclaim expired SSE generations", error);
  });
}, 60_000);
cleanupTimer.unref();

// Static file serving helpers
async function resolveSafeSiteFile(...segments: string[]): Promise<string | null> {
  const decodedSegments: string[] = [];
  for (const segment of segments) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return null;
    }
    if (decoded.includes("\0")) return null;
    decodedSegments.push(decoded.replace(/^\/+/, ""));
  }

  const resolvedSiteDir = path.resolve(siteDir);
  const candidate = path.resolve(resolvedSiteDir, ...decodedSegments);
  if (!candidate.startsWith(resolvedSiteDir + path.sep)) return null;

  try {
    const [realSiteDir, realCandidate] = await Promise.all([
      fs.realpath(resolvedSiteDir),
      fs.realpath(candidate),
    ]);
    if (!realCandidate.startsWith(realSiteDir + path.sep)) return null;
    const stat = await fs.stat(realCandidate);
    if (!stat.isFile()) return null;
    return realCandidate;
  } catch {
    return null;
  }
}

async function serveStaticFile(relativePath: string): Promise<Response | null> {
  const safePath = await resolveSafeSiteFile(relativePath);
  if (!safePath) return null;
  return new Response(Bun.file(safePath));
}

async function serveStaticPage(pagePath: string): Promise<Response | null> {
  const directPath = await resolveSafeSiteFile(pagePath);
  if (directPath) {
    return new Response(Bun.file(directPath), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  }

  const cleanPath = pagePath.replace(/\/$/, "");
  const indexPath = await resolveSafeSiteFile(cleanPath, "index.html");
  if (indexPath) {
    return new Response(Bun.file(indexPath), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  }

  return null;
}

async function readBodyLimited(
  req: Request,
  maxBytes: number
): Promise<{ buffer: Uint8Array; truncated: boolean }> {
  if (!req.body) {
    return { buffer: new Uint8Array(0), truncated: false };
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (totalBytes + value.byteLength > maxBytes) {
        const remaining = maxBytes - totalBytes;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          totalBytes += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const buffer = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { buffer, truncated };
}

// Handler functions
async function handleWebhookCapture(
  req: Request,
  endpointId: string,
  clientIp: string
): Promise<Response> {
  const endpoint = await ensureEndpoint(endpointId);
  const url = new URL(req.url);
  const query: Record<string, string> = {};
  url.searchParams.forEach((value, key) => {
    query[key] = value;
  });

  const headers = Object.fromEntries(req.headers);
  const { buffer: limitedBuffer, truncated } = await readBodyLimited(req, MAX_BODY_BYTES);
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const bodyText = limitedBuffer.byteLength ? decoder.decode(limitedBuffer) : null;
  const now = new Date().toISOString();

  let row: RequestRecord;
  try {
    row = await storage.saveRequest({
      endpoint_id: endpoint.id,
      method: req.method,
      headers: JSON.stringify(headers),
      body: bodyText,
      truncated,
      query: Object.keys(query).length ? JSON.stringify(query) : null,
      created_at: now,
      path: url.pathname + url.search,
      ip: clientIp,
      expected_generation: endpoint.generation ?? endpoint.created_at,
    });
  } catch (error) {
    if (error instanceof EndpointMissingError) {
      return new Response("Endpoint not found", { status: 404 });
    }
    throw error;
  }

  const generation = endpoint.generation ?? endpoint.created_at;
  const genKey = subscriberKey(endpoint.id, generation);
  // Only refresh process-local expiry if this generation already has active local state (streams/watermarks)
  if (generationExpiry.has(genKey)) {
    generationExpiry.set(genKey, Date.now() + EXPIRATION_MS);
  }

  // Skip broadcasting if a concurrent clear already wiped up through this request ID
  const clearWatermark = clearedUpToId.get(genKey);
  const clearedCutoff = clearWatermark && clearWatermark.expiresAt > Date.now() ? clearWatermark.id : 0;
  if (row.id > clearedCutoff) {
    const mapped = mapRequest(row);
    const fullEventPayload = { type: "request", request: mapped };
    const serializedSize = encoder.encode(`data: ${JSON.stringify(fullEventPayload)}\n\n`).byteLength;
    if (serializedSize > MAX_SSE_EVENT_BYTES) {
      broadcast(endpoint.id, generation, { type: "request_available", requestId: row.id });
    } else {
      broadcast(endpoint.id, generation, fullEventPayload);
    }
  }

  // Azure Event Grid validation handshake
  if (bodyText) {
    try {
      const parsed = JSON.parse(bodyText);
      const events = Array.isArray(parsed) ? parsed : [parsed];
      const first = events[0];
      if (
        first?.eventType === "Microsoft.EventGrid.SubscriptionValidationEvent" &&
        typeof first?.data?.validationCode === "string" &&
        first.data.validationCode.length > 0
      ) {
        return new Response(
          JSON.stringify({ validationResponse: first.data.validationCode }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }
        );
      }
    } catch {
      // Not valid JSON — continue with normal response
    }
  }

  // Check if request is from a browser
  const acceptHeader = headers["accept"] || "";
  if (acceptHeader.includes("text/html")) {
    const inspectorUrl = `/inspect/${encodeURIComponent(endpoint.id)}`;
    const safeMethod = escapeHtml(req.method);
    const safeEndpointPrefix = escapeHtml(endpoint.id.slice(0, 8));
    const safePathname = escapeHtml(url.pathname);
    const safeTime = escapeHtml(new Date().toLocaleTimeString());
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Request Captured - WebhookSpy</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1rem; }
    .card { background: #1e293b; border-radius: 1rem; padding: 2rem; max-width: 480px; text-align: center; border: 1px solid #334155; }
    .icon { width: 64px; height: 64px; background: #14b8a6; border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto 1.5rem; }
    .icon svg { width: 32px; height: 32px; color: white; }
    h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 0.5rem; color: #f8fafc; }
    p { color: #94a3b8; margin-bottom: 1.5rem; line-height: 1.6; }
    .method { display: inline-block; background: #0ea5e9; color: white; padding: 0.25rem 0.75rem; border-radius: 0.375rem; font-weight: 600; font-size: 0.875rem; margin-bottom: 1rem; }
    .details { background: #0f172a; border-radius: 0.5rem; padding: 1rem; margin-bottom: 1.5rem; text-align: left; font-size: 0.875rem; }
    .details div { display: flex; justify-content: space-between; padding: 0.25rem 0; }
    .details span:first-child { color: #64748b; }
    .details span:last-child { color: #e2e8f0; font-family: monospace; }
    a.btn { display: inline-block; background: #14b8a6; color: white; padding: 0.75rem 1.5rem; border-radius: 0.5rem; text-decoration: none; font-weight: 500; transition: background 0.2s; }
    a.btn:hover { background: #0d9488; }
    .hint { font-size: 0.75rem; color: #64748b; margin-top: 1rem; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">
      <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7" />
      </svg>
    </div>
    <span class="method">${safeMethod}</span>
    <h1>Request Captured!</h1>
    <p>Your ${safeMethod} request has been recorded and is ready for inspection.</p>
    <div class="details">
      <div><span>Endpoint</span><span>${safeEndpointPrefix}...</span></div>
      <div><span>Path</span><span>${safePathname}</span></div>
      <div><span>Time</span><span>${safeTime}</span></div>
    </div>
    <a class="btn" href="${inspectorUrl}">View in Inspector</a>
    <p class="hint">Tip: Keep the inspector open to see requests stream in real-time</p>
  </div>
  <script async src="/7e3bd9cfded7.js"></script>
</body>
</html>`;
    return new Response(html, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  }

  return new Response("Captured", { status: 200 });
}

async function handleEndpointMetadata(endpointId: string): Promise<Response> {
  const endpoint = await storage.getEndpoint(endpointId);
  if (!endpoint) return new Response("Not found", { status: 404 });
  const rows = await storage.getRequests(endpointId, 100);
  return Response.json({
    id: endpoint.id,
    createdAt: endpoint.created_at,
    expiresAt: endpoint.expires_at,
    requests: rows.map(mapRequest),
  });
}

function handleSse(
  endpointId: string,
  generation: string,
  maxBufferBytes = MAX_SSE_BUFFER_BYTES,
  maxTotalBufferBytes = MAX_TOTAL_SSE_BUFFER_BYTES,
  drainTimeoutMs = SSE_DRAIN_TIMEOUT_MS,
  clientIp = "unknown",
  expiresAtMs = Date.now() + EXPIRATION_MS
): Response {
  let subscriber: Subscriber | undefined;
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let drainTimer: ReturnType<typeof setTimeout> | undefined;
  let closed = false;
  let draining = false;
  let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
  const streamReserve = Math.min(SSE_TERMINAL_RESERVE_BYTES, Math.floor(maxBufferBytes / 4));
  const genKey = subscriberKey(endpointId, generation);
  generationExpiry.set(genKey, Math.max(generationExpiry.get(genKey) ?? 0, expiresAtMs));

  const cleanup = () => {
    if (heartbeat) {
      clearInterval(heartbeat);
      heartbeat = undefined;
    }
    if (drainTimer) {
      clearTimeout(drainTimer);
      drainTimer = undefined;
    }
    if (subscriber) {
      removeSubscriber(endpointId, generation, subscriber);
      drainingSubscribers.delete(subscriber);
      subscriber = undefined;
    }
    const hasRemainingForGen =
      (subscribers.get(genKey)?.size ?? 0) > 0 ||
      Array.from(drainingSubscribers).some((s) => s.endpointId === endpointId);
    if (!hasRemainingForGen) {
      generationExpiry.delete(genKey);
    }
  };

  const getQueuedBytes = () => {
    if (closed || !streamController) return 0;
    const desired = streamController.desiredSize ?? maxBufferBytes;
    return Math.max(0, maxBufferBytes - desired);
  };

  const finishClose = () => {
    if (closed) return;
    closed = true;
    draining = false;
    cleanup();
    try {
      streamController?.close();
    } catch {
      // Ignore closing errors
    }
  };

  const abortStream = (reason: string) => {
    if (closed) return;
    closed = true;
    draining = false;
    cleanup();
    try {
      streamController?.error(new Error(reason));
    } catch {
      // Ignore abort errors
    }
  };

  const stream = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        streamController = controller;
        const drainAndClose = () => {
          if (closed || draining) return;
          if (heartbeat) {
            clearInterval(heartbeat);
            heartbeat = undefined;
          }
          if (getQueuedBytes() === 0) {
            finishClose();
            return;
          }
          draining = true;
          if (subscriber) {
            removeSubscriber(endpointId, generation, subscriber);
            drainingSubscribers.add(subscriber);
          }
          drainTimer = setTimeout(() => {
            abortStream("Endpoint closed");
          }, drainTimeoutMs);
          drainTimer.unref();
        };
        const send = (chunk: string, isTerminal = false) => {
          if (closed || draining) return;
          const bytes = encoder.encode(chunk);
          const effectiveStreamLimit = isTerminal ? maxBufferBytes : maxBufferBytes - streamReserve;
          const dynamicTotalReserve = Math.min(
            getTotalSubscribers() * streamReserve,
            Math.floor(maxTotalBufferBytes / 2)
          );
          const effectiveTotalLimit = isTerminal
            ? maxTotalBufferBytes
            : maxTotalBufferBytes - dynamicTotalReserve;
          if (
            getQueuedBytes() + bytes.byteLength > effectiveStreamLimit ||
            getTotalSseBufferedBytes() + bytes.byteLength > effectiveTotalLimit
          ) {
            abortStream("SSE buffer limit exceeded");
            return;
          }
          try {
            controller.enqueue(bytes);
          } catch {
            abortStream("SSE enqueue failed");
          }
        };
        subscriber = {
          endpointId,
          clientIp,
          send,
          close: drainAndClose,
          getQueuedBytes,
        };
        addSubscriber(endpointId, generation, subscriber);
        send(`event: ready\ndata: ${JSON.stringify({ generation })}\n\n`);
        if (!closed) {
          heartbeat = setInterval(() => {
            send(":keep-alive\n\n");
          }, 15_000);
        }
      },
      pull() {
        if (draining && getQueuedBytes() === 0) {
          finishClose();
        }
      },
      cancel() {
        closed = true;
        draining = false;
        cleanup();
      },
    },
    new ByteLengthQueuingStrategy({ highWaterMark: maxBufferBytes })
  );
  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
      ...securityHeaders,
    },
  });
}

// Export test helpers
export const __test = {
  ensureEndpoint,
  createEndpoint: (options?: { id?: string; secure?: boolean }) =>
    createEndpoint(options?.id, options?.secure ?? false),
  resetState: () => {
    endpointCreateLimiter.clear();
    requestLimiter.clear();
    authLimiter.clear();
    subscribers.clear();
    drainingSubscribers.clear();
    deletedGenerations.clear();
    clearedUpToId.clear();
    generationExpiry.clear();
    verifiedKeyCache.clear();
    lastCleanup = 0;
    return storage.clearAll();
  },
  handleEndpointMetadata,
  handleSse,
  broadcast,
  closeSubscribers,
  reclaimExpiredGenerations,
  deleteEndpoint: (id: string) => storage.deleteEndpoint(id),
  getSubscriberCount: (id: string) => getEndpointSubscriberCount(id),
  getTotalSubscribers,
  getTotalSseBufferedBytes,
  getGenerationExpiryCount: () => generationExpiry.size,
  runPasswordOp,
  PasswordQueueFullError,
  handleWebhookCapture: (
    req: Request,
    endpointId: string,
    server: { requestIP: (req: Request) => { address: string } | null }
  ) => {
    const ipInfo = server.requestIP(req);
    return handleWebhookCapture(req, endpointId, ipInfo?.address ?? "unknown");
  },
  serveHomePage: async () => {
    const file = Bun.file(indexHtmlPath);
    if (!(await file.exists())) {
      return new Response("Site not built. Run `bun run build`.", { status: 500 });
    }
    return new Response(file, { headers: { "Content-Type": "text/html; charset=utf-8" } });
  },
  serveStaticPage,
  serveInspectorPage: async (endpointId: string) => {
    await ensureEndpoint(endpointId);
    const file = Bun.file(endpointHtmlPath);
    if (!(await file.exists())) {
      return new Response("Inspector unavailable. Run `bun run build` first.", { status: 500 });
    }
    return new Response(file, { headers: { "Content-Type": "text/html; charset=utf-8" } });
  },
};

// Elysia app factory
export function createApp() {
  return new Elysia()
    .use(
      swagger({
        documentation: {
          info: {
            title: "WebhookSpy API",
            version: "1.0.0",
            description: "A webhook testing and inspection tool. Capture, inspect, and debug HTTP webhooks in real-time.",
            contact: {
              name: "WebhookSpy",
              url: "https://webhookspy.com",
            },
          },
          tags: [
            { name: "endpoints", description: "Endpoint management operations" },
            { name: "webhooks", description: "Webhook capture operations" },
          ],
          externalDocs: {
            description: "Back to WebhookSpy.com",
            url: "/",
          },
        },
        path: "/docs",
        exclude: ["/", "/inspect/*", "/assets/*", "/favicon.ico", "/robots.txt", "/sitemap.xml", /^\/[a-f0-9]{32}/],
        provider: "scalar",
        scalarConfig: {
          customCss: `
            .scalar-app { --scalar-background-1: #0f172a; }
            .light-mode .scalar-app { --scalar-background-1: #f8fafc; }
          `,
          metaData: {
            title: "WebhookSpy API Documentation",
            description: "API documentation for WebhookSpy - a free webhook testing tool",
            ogImage: "https://webhookspy.com/assets/og-image.png",
          },
          favicon: "/assets/favicon.svg",
        },
      })
    )
    .onRequest(() => {
      maybeCleanupExpired();
    })
    .onAfterHandle(({ response, set }) => {
      const isEventStream =
        set.headers["Content-Type"] === "text/event-stream" ||
        (response instanceof Response &&
          response.headers.get("Content-Type")?.includes("text/event-stream"));
      if (isEventStream) return response;
      for (const [key, value] of Object.entries(securityHeaders)) {
        if (!set.headers[key]) {
          set.headers[key] = value;
        }
      }
      return response;
    })
    .derive(({ request, server }) => ({
      clientIp: resolveClientIp(request, server?.requestIP(request)?.address),
    }))

    // === API Routes ===

    .get("/api/version", () => ({ version: APP_VERSION }), {
      detail: {
        tags: ["system"],
        summary: "Get application version",
        description: "Returns the current application version.",
        responses: { 200: { description: "Version information" } },
      },
    })

    .post(
      "/api/endpoints",
      async ({ query, clientIp, set }) => {
        const rateCheck = checkRateLimit(endpointCreateLimiter, clientIp, RATE_LIMIT_MAX_ENDPOINT_CREATES);
        if (!rateCheck.allowed) {
          set.status = 429;
          set.headers["Retry-After"] = String(Math.ceil(rateCheck.resetIn / 1000));
          return { error: "Too many requests. Please slow down." };
        }
        const secure = query.secure === "true";
        let created: { endpoint: EndpointRow; accessKey?: string };
        try {
          created = await createEndpoint(undefined, secure);
        } catch (error) {
          if (error instanceof PasswordQueueFullError) {
            set.status = 503;
            set.headers["Retry-After"] = "1";
            return { error: error.message };
          }
          throw error;
        }
        const { endpoint, accessKey } = created;
        set.headers["Cache-Control"] = "no-store";
        return {
          id: endpoint.id,
          created_at: endpoint.created_at,
          expires_at: endpoint.expires_at,
          protected: isEndpointProtected(endpoint),
          accessKey,
        };
      },
      {
        query: t.Object({
          secure: t.Optional(t.String({ description: "Set to 'true' to create a protected endpoint" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Create a new webhook endpoint",
          description: "Creates a new webhook endpoint. Optionally create a protected endpoint with an access key.",
          responses: {
            200: { description: "Endpoint created successfully" },
            429: { description: "Rate limit exceeded" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        set.headers["Cache-Control"] = "no-store";
        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        let rows: RequestRecord[];
        try {
          rows = await storage.getRequests(params.id, 100, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        return {
          id: endpoint.id,
          generation,
          createdAt: endpoint.created_at,
          expiresAt: endpoint.expires_at,
          requests: rows.map(mapRequest),
        };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Get endpoint metadata and captured requests",
          description: "Retrieves endpoint details and all captured webhook requests. Protected endpoints require an access key.",
          responses: {
            200: { description: "Endpoint metadata with captured requests" },
            400: { description: "Invalid endpoint ID format" },
            401: { description: "Access key required for protected endpoint" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id/requests",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        set.headers["Cache-Control"] = "no-store";
        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        // Bounded batch lookup by comma-separated request IDs (used by compact SSE catch-up)
        if (query.ids) {
          const parsedIds = Array.from(
            new Set(
              query.ids
                .split(",")
                .map((s) => s.trim())
                .filter((s) => /^[0-9]+$/.test(s))
                .map((s) => Number(s))
            )
          ).slice(0, MAX_BATCH_REQUEST_IDS);

          const batch: SerializableRequest[] = [];
          let totalBytes = 2; // "[]"
          let truncatedBatch = false;
          try {
            for (const reqId of parsedIds) {
              const row = await storage.getRequest(endpoint.id, reqId, generation);
              if (!row) continue;
              const mapped = mapRequest(row);
              const itemBytes = encoder.encode(JSON.stringify(mapped)).byteLength + 1;
              if (batch.length > 0 && totalBytes + itemBytes > MAX_BATCH_RESPONSE_BYTES) {
                truncatedBatch = true;
                break;
              }
              batch.push(mapped);
              totalBytes += itemBytes;
            }
          } catch (error) {
            if (error instanceof EndpointMissingError) {
              set.status = 404;
              return { error: "Endpoint not found" };
            }
            throw error;
          }
          if (truncatedBatch) {
            set.headers["X-Batch-Truncated"] = "true";
          }
          return batch;
        }

        let rows: RequestRecord[];
        try {
          rows = await storage.getRequests(params.id, 100, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        let requests = rows.map(mapRequest);

        if (query.method) {
          requests = requests.filter((r) => r.method.toUpperCase() === query.method!.toUpperCase());
        }
        if (query.path) {
          requests = requests.filter((r) => r.path.includes(query.path!));
        }
        if (query.body) {
          requests = requests.filter((r) => r.body?.includes(query.body!) ?? false);
        }
        if (query.body_key) {
          requests = requests.filter((r) => {
            if (!r.body) return false;
            try {
              const parsed: unknown = JSON.parse(r.body);
              return (
                parsed !== null &&
                typeof parsed === "object" &&
                Object.hasOwn(parsed, query.body_key!)
              );
            } catch {
              return false;
            }
          });
        }
        if (query.body_value) {
          const colonIdx = query.body_value.indexOf(":");
          if (colonIdx > 0) {
            const key = query.body_value.slice(0, colonIdx);
            const value = query.body_value.slice(colonIdx + 1);
            requests = requests.filter((r) => {
              if (!r.body) return false;
              try {
                const parsed: unknown = JSON.parse(r.body);
                return (
                  parsed !== null &&
                  typeof parsed === "object" &&
                  Object.hasOwn(parsed, key) &&
                  String((parsed as Record<string, unknown>)[key]) === value
                );
              } catch {
                return false;
              }
            });
          }
        }
        if (query.query_key) {
          requests = requests.filter((r) => Object.hasOwn(r.query, query.query_key!));
        }
        if (query.query_value) {
          const colonIdx = query.query_value.indexOf(":");
          if (colonIdx > 0) {
            const key = query.query_value.slice(0, colonIdx);
            const value = query.query_value.slice(colonIdx + 1);
            requests = requests.filter((r) => Object.hasOwn(r.query, key) && r.query[key] === value);
          }
        }
        if (query.header_key) {
          requests = requests.filter((r) =>
            Object.keys(r.headers).some((k) => k.toLowerCase() === query.header_key!.toLowerCase())
          );
        }
        if (query.header_value) {
          const colonIdx = query.header_value.indexOf(":");
          if (colonIdx > 0) {
            const headerName = query.header_value.slice(0, colonIdx);
            const headerValue = query.header_value.slice(colonIdx + 1);
            requests = requests.filter((r) => {
              const headerKey = Object.keys(r.headers).find(
                (k) => k.toLowerCase() === headerName.toLowerCase()
              );
              return headerKey ? r.headers[headerKey].includes(headerValue) : false;
            });
          }
        }
        if (query.limit) {
          const limit = parseInt(query.limit, 10);
          if (!isNaN(limit) && limit > 0) requests = requests.slice(0, limit);
        }

        return requests;
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
          method: t.Optional(t.String({ description: "Filter by HTTP method (GET, POST, etc.)" })),
          path: t.Optional(t.String({ description: "Filter by path (substring match)" })),
          body: t.Optional(t.String({ description: "Filter by body text (substring match)" })),
          body_key: t.Optional(t.String({ description: "Filter by JSON body key existence" })),
          body_value: t.Optional(t.String({ description: "Filter by JSON body key:value (e.g., 'user_id:123')" })),
          query_key: t.Optional(t.String({ description: "Filter by query param key existence" })),
          query_value: t.Optional(t.String({ description: "Filter by query param key:value (e.g., 'rand:24052')" })),
          header_key: t.Optional(t.String({ description: "Filter by header key existence (case-insensitive)" })),
          header_value: t.Optional(t.String({ description: "Filter by header name:value (e.g., 'content-type:application/json')" })),
          limit: t.Optional(t.String({ description: "Limit number of results" })),
          ids: t.Optional(t.String({ description: "Comma-separated request IDs for bounded batch lookup (max 20)" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Get captured requests with filtering",
          description: "Returns captured webhook requests as JSON array. Supports filtering by method, path, body text/key/value, and header key/value.",
          responses: {
            200: { description: "Array of captured requests" },
            400: { description: "Invalid endpoint ID format" },
            401: { description: "Access key required for protected endpoint" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id/requests/:requestId",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        const requestId = Number(params.requestId);
        let requestRow: RequestRecord | undefined;
        try {
          requestRow = await storage.getRequest(endpoint.id, requestId, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        if (!requestRow) {
          set.status = 404;
          return { error: "Request not found" };
        }

        set.headers["Cache-Control"] = "no-store";
        return mapRequest(requestRow);
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
          requestId: t.String({ pattern: "^[0-9]+$", description: "Numeric request identifier" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Get a single captured request by ID",
          description: "Retrieves a single captured webhook request by its numeric ID.",
          responses: {
            200: { description: "Captured request details" },
            400: { description: "Invalid endpoint ID format" },
            401: { description: "Access key required for protected endpoint" },
            404: { description: "Endpoint or request not found" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id/request-ids",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        const generation = endpoint.generation ?? endpoint.created_at;
        let ids: number[];
        try {
          ids = await storage.getRequestIds(endpoint.id, 100, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }

        set.headers["Cache-Control"] = "no-store";
        return {
          generation,
          ids,
        };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Get retained request IDs for lightweight reconnect reconciliation",
          description: "Returns the endpoint generation and up to 100 retained request IDs without request bodies.",
          responses: {
            200: { description: "Retained request IDs and generation" },
            400: { description: "Invalid endpoint ID format" },
            401: { description: "Access key required for protected endpoint" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id/protected",
      async ({ params, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        return { protected: isEndpointProtected(endpoint) };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Check if endpoint is protected",
          description: "Returns whether the endpoint requires an access key.",
          responses: {
            200: { description: "Protection status" },
            400: { description: "Invalid endpoint ID format" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .get(
      "/api/endpoints/:id/stream",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        // Re-verify generation after async password verification so we never register under a deleted generation
        const generation = endpoint.generation ?? endpoint.created_at;
        const currentEndpoint = await storage.getEndpoint(params.id);
        if (
          !currentEndpoint ||
          (currentEndpoint.generation ?? currentEndpoint.created_at) !== generation ||
          deletedGenerations.has(subscriberKey(params.id, generation))
        ) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const endpointSubCount = getEndpointSubscriberCount(params.id);
        const clientSubCount = getClientSubscriberCount(clientIp);
        if (
          endpointSubCount >= MAX_SUBSCRIBERS_PER_ENDPOINT ||
          clientSubCount >= MAX_SUBSCRIBERS_PER_CLIENT ||
          getTotalSubscribers() >= MAX_TOTAL_SUBSCRIBERS
        ) {
          set.status = 429;
          return { error: "Too many active stream connections." };
        }

        const parsedExpiry = Date.parse(currentEndpoint.expires_at);
        const expiresAtMs = Number.isNaN(parsedExpiry)
          ? Date.now() + EXPIRATION_MS
          : parsedExpiry;
        return handleSse(
          params.id,
          generation,
          MAX_SSE_BUFFER_BYTES,
          MAX_TOTAL_SSE_BUFFER_BYTES,
          SSE_DRAIN_TIMEOUT_MS,
          clientIp,
          expiresAtMs
        );
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Subscribe to real-time webhook updates",
          description: "Opens a Server-Sent Events (SSE) stream for real-time webhook notifications.",
          responses: {
            200: { description: "SSE stream opened" },
            400: { description: "Invalid endpoint ID format" },
            401: { description: "Access key required for protected endpoint" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .delete(
      "/api/endpoints/:id/requests/:requestId",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        const requestId = Number(params.requestId);
        let removed: boolean;
        try {
          removed = await storage.deleteRequest(endpoint.id, requestId, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        if (!removed) {
          set.status = 404;
          return { error: "Request not found" };
        }

        broadcast(endpoint.id, generation, {
          type: "request_deleted",
          requestId,
        });
        return { success: true };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
          requestId: t.String({ pattern: "^[0-9]+$", description: "Numeric request identifier" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Delete a single captured request",
          description: "Removes a captured webhook request.",
          responses: {
            200: { description: "Request deleted" },
            400: { description: "Invalid endpoint ID" },
            401: { description: "Access key required" },
            404: { description: "Endpoint or request not found" },
          },
        },
      }
    )

    .delete(
      "/api/endpoints/:id/requests",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        const genKey = subscriberKey(endpoint.id, generation);
        let clearResult: { deleted: number; clearedUpToId: number };
        try {
          clearResult = await storage.clearRequests(endpoint.id, generation);
        } catch (error) {
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        const prevWatermark = clearedUpToId.get(genKey);
        const effectiveCutoff = Math.max(
          prevWatermark && prevWatermark.expiresAt > Date.now() ? prevWatermark.id : 0,
          clearResult.clearedUpToId
        );
        if (effectiveCutoff > 0) {
          // Keep process-local clear watermark briefly (60s) to suppress delayed local broadcasts
          clearedUpToId.set(genKey, { id: effectiveCutoff, expiresAt: Date.now() + 60_000 });
        }
        if (clearResult.deleted > 0) {
          broadcast(endpoint.id, generation, {
            type: "requests_cleared",
            clearedUpToId: effectiveCutoff,
          });
        }
        return { success: true, deleted: clearResult.deleted, clearedUpToId: effectiveCutoff };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Clear all captured requests",
          description: "Deletes all stored webhook requests for the endpoint.",
          responses: {
            200: { description: "Requests cleared" },
            400: { description: "Invalid endpoint ID" },
            401: { description: "Access key required" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    .delete(
      "/api/endpoints/:id",
      async ({ params, query, headers, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return { error: "Invalid endpoint ID" };
        }
        const endpoint = await storage.getEndpoint(params.id);
        if (!endpoint) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }

        const authError = await verifyEndpointAccess(
          endpoint,
          query.key,
          headers["x-access-key"],
          clientIp,
          set
        );
        if (authError) return authError;

        const generation = endpoint.generation ?? endpoint.created_at;
        const expectedGenHeader = headers["x-endpoint-generation"];
        if (expectedGenHeader && expectedGenHeader !== generation) {
          set.status = 404;
          return { error: "Endpoint not found" };
        }
        const genKey = subscriberKey(endpoint.id, generation);
        deletedGenerations.set(genKey, Date.now() + 5_000);
        try {
          await storage.deleteEndpoint(endpoint.id, generation);
        } catch (error) {
          deletedGenerations.delete(genKey);
          if (error instanceof EndpointMissingError) {
            set.status = 404;
            return { error: "Endpoint not found" };
          }
          throw error;
        }
        clearedUpToId.delete(genKey);
        generationExpiry.delete(genKey);
        invalidateVerifiedKeyCacheForGeneration(genKey);
        broadcast(endpoint.id, generation, { type: "endpoint_deleted" }, true);
        closeSubscribers(endpoint.id, generation);
        return { success: true };
      },
      {
        params: t.Object({
          id: t.String({ pattern: "^[a-f0-9]{32}$", description: "32-character hex endpoint ID" }),
        }),
        query: t.Object({
          key: t.Optional(t.String({ description: "Access key for protected endpoints" })),
        }),
        detail: {
          tags: ["endpoints"],
          summary: "Delete an endpoint",
          description: "Deletes the endpoint and all associated requests immediately.",
          responses: {
            200: { description: "Endpoint deleted" },
            400: { description: "Invalid endpoint ID" },
            401: { description: "Access key required" },
            404: { description: "Endpoint not found" },
          },
        },
      }
    )

    // === Static Routes ===

    .get("/", async ({ set }) => {
      const file = Bun.file(indexHtmlPath);
      if (!(await file.exists())) {
        set.status = 500;
        return "Site not built. Run `bun run build`.";
      }
      set.headers["Content-Type"] = "text/html; charset=utf-8";
      return file;
    })

    .get(
      "/inspect/:id",
      async ({ params, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 400;
          return "Invalid endpoint ID";
        }
        const existing = await storage.getEndpoint(params.id);
        if (!existing) {
          const rateCheck = checkRateLimit(
            endpointCreateLimiter,
            clientIp,
            RATE_LIMIT_MAX_ENDPOINT_CREATES
          );
          if (!rateCheck.allowed) {
            set.status = 429;
            set.headers["Retry-After"] = String(Math.ceil(rateCheck.resetIn / 1000));
            return "Too many requests. Please slow down.";
          }
          await createEndpoint(params.id, false);
        }
        const file = Bun.file(endpointHtmlPath);
        if (!(await file.exists())) {
          set.status = 500;
          return "Inspector unavailable. Run `bun run build` first.";
        }
        set.headers["Content-Type"] = "text/html; charset=utf-8";
        set.headers["Referrer-Policy"] = "no-referrer";
        return file;
      },
      {
        params: t.Object({ id: t.String({ pattern: "^[a-f0-9]{32}$" }) }),
      }
    )

    .get("/assets/*", async ({ params, set }) => {
      const relativePath = `assets/${(params as any)["*"]}`;
      const response = await serveStaticFile(relativePath);
      if (!response) {
        set.status = 404;
        return "Not found";
      }
      return response;
    })

    .get("/favicon.ico", async ({ set }) => {
      const response = await serveStaticFile("favicon.ico");
      if (!response) {
        set.status = 404;
        return "Not found";
      }
      return response;
    })

    .get("/robots.txt", async ({ set }) => {
      const response = await serveStaticFile("robots.txt");
      if (!response) {
        set.status = 404;
        return "Not found";
      }
      return response;
    })

    .get("/sitemap.xml", async ({ set }) => {
      const response = await serveStaticFile("sitemap.xml");
      if (!response) {
        set.status = 404;
        return "Not found";
      }
      return response;
    })

    .all(
      "/:id",
      async ({ params, request, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          const url = new URL(request.url);
          const staticPage = await serveStaticPage(url.pathname);
          if (staticPage) {
            set.headers["Content-Type"] = "text/html; charset=utf-8";
            return staticPage;
          }
          set.status = 404;
          return "Not found";
        }

        const rateCheck = checkRateLimit(requestLimiter, clientIp, RATE_LIMIT_MAX_REQUESTS);
        if (!rateCheck.allowed) {
          set.status = 429;
          set.headers["Retry-After"] = String(Math.ceil(rateCheck.resetIn / 1000));
          return { error: "Too many requests. Please slow down." };
        }

        return handleWebhookCapture(request, params.id.toLowerCase(), clientIp);
      },
      {
        params: t.Object({ id: t.String() }),
        detail: {
          tags: ["webhooks"],
          summary: "Capture a webhook request",
          description: "Captures any HTTP request sent to this endpoint.",
          responses: {
            200: { description: "Request captured successfully" },
            429: { description: "Rate limit exceeded" },
          },
        },
      }
    )

    .all(
      "/:id/*",
      async ({ params, request, clientIp, set }) => {
        if (!isValidEndpointId(params.id)) {
          set.status = 404;
          return "Not found";
        }

        const rateCheck = checkRateLimit(requestLimiter, clientIp, RATE_LIMIT_MAX_REQUESTS);
        if (!rateCheck.allowed) {
          set.status = 429;
          set.headers["Retry-After"] = String(Math.ceil(rateCheck.resetIn / 1000));
          return { error: "Too many requests. Please slow down." };
        }

        return handleWebhookCapture(request, params.id.toLowerCase(), clientIp);
      },
      {
        params: t.Object({ id: t.String(), "*": t.String() }),
        detail: { hide: true },
      }
    );
}

export function createServer(options: { port?: number } = {}) {
  const port = options.port ?? Number(process.env.PORT ?? 8147);
  const app = createApp();
  return app.listen(port);
}

if (import.meta.main) {
  const server = createServer();
  console.log(`WebhookSpy listening on http://0.0.0.0:${server.server?.port}`);
  console.log(`Swagger docs available at http://localhost:${server.server?.port}/docs`);
}
