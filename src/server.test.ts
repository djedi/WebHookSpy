import type { Server } from "bun";
import { beforeAll, beforeEach, describe, expect, it } from "bun:test";
import {
  ACCESS_KEY_PREFIX,
  MAX_RATE_LIMIT_ENTRIES,
  addSecurityHeaders,
  checkRateLimit,
  createApp,
  escapeHtml,
  generateAccessKey,
  isValidEndpointId,
  normalizeIp,
  rateLimitResponse,
  resolveClientIp,
  __test,
} from "./server";

const createTestClient = () => {
  const app = createApp();
  const request = (path: string, init?: RequestInit) => app.handle(new Request(`http://localhost${path}`, init));
  return { app, request };
};

describe("checkRateLimit", () => {
  it("blocks requests that exceed the limit", () => {
    const limiter = new Map<string, { count: number; resetTime: number }>();
    const ip = "127.0.0.1";
    const first = checkRateLimit(limiter, ip, 2);
    const second = checkRateLimit(limiter, ip, 2);
    const third = checkRateLimit(limiter, ip, 2);

    expect(first.allowed).toBe(true);
    expect(second.allowed).toBe(true);
    expect(third.allowed).toBe(false);
    expect(third.remaining).toBe(0);
    expect(third.resetIn).toBeGreaterThan(0);
  });

  it("resets once the window has passed", () => {
    const limiter = new Map<string, { count: number; resetTime: number }>();
    const ip = "10.0.0.1";
    checkRateLimit(limiter, ip, 1);
    const state = limiter.get(ip);
    expect(state).toBeTruthy();
    if (state) {
      state.resetTime = Date.now() - 1;
    }

    const afterReset = checkRateLimit(limiter, ip, 1);
    expect(afterReset.allowed).toBe(true);
    expect(afterReset.remaining).toBe(0);
  });
});

describe("API routes via createServer", () => {
  let appRequest: (path: string, init?: RequestInit) => Promise<Response>;

  beforeAll(() => {
    ({ request: appRequest } = createTestClient());
  });

  beforeEach(async () => {
    await __test.resetState();
  });

  it("creates a public endpoint", async () => {
    const response = await appRequest("/api/endpoints", { method: "POST" });
    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload.id).toMatch(/^[a-f0-9]{32}$/);
    expect(payload.protected).toBe(false);
    expect(payload.accessKey).toBeUndefined();
    expect(payload.created_at).toBeDefined();
    expect(payload.expires_at).toBeDefined();
  });

  it("creates a secure endpoint and returns an access key", async () => {
    const response = await appRequest("/api/endpoints?secure=true", { method: "POST" });
    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload.protected).toBe(true);
    expect(payload.accessKey).toMatch(new RegExp(`^${ACCESS_KEY_PREFIX}`));
  });

  it("returns endpoint metadata and captured requests", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}?foo=bar`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hello: "world" }),
    });

    const response = await appRequest(`/api/endpoints/${endpoint.id}`);
    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload.id).toBe(endpoint.id);
    expect(Array.isArray(payload.requests)).toBe(true);
    expect(payload.requests[0].method).toBe("POST");
    expect(payload.requests[0].query.foo).toBe("bar");
  });

  it("rejects invalid endpoint ids before reaching the handler", async () => {
    const response = await appRequest("/api/endpoints/not-a-valid-id");
    expect(response.status).toBe(422);
  });

  it("returns 404 for unknown endpoints", async () => {
    const response = await appRequest("/api/endpoints/ffffffffffffffffffffffffffffffff");
    expect(response.status).toBe(404);
    const payload = await response.json();
    expect(payload.error).toContain("not found");
  });

  it("enforces access keys for protected endpoints", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    const missingKey = await appRequest(`/api/endpoints/${endpoint.id}`);
    expect(missingKey.status).toBe(401);

    const wrongKey = await appRequest(`/api/endpoints/${endpoint.id}?key=invalid`);
    expect(wrongKey.status).toBe(401);

    const withQueryKey = await appRequest(`/api/endpoints/${endpoint.id}?key=${accessKey}`);
    expect(withQueryKey.status).toBe(200);

    const withHeaderKey = await appRequest(`/api/endpoints/${endpoint.id}`, {
      headers: { "x-access-key": accessKey ?? "" },
    });
    expect(withHeaderKey.status).toBe(200);
  });

  it("reports protection status", async () => {
    const { endpoint: publicEndpoint } = await __test.createEndpoint();
    const { endpoint: secureEndpoint } = await __test.createEndpoint({ secure: true });

    const publicRes = await appRequest(`/api/endpoints/${publicEndpoint.id}/protected`);
    expect(publicRes.status).toBe(200);
    expect((await publicRes.json()).protected).toBe(false);

    const secureRes = await appRequest(`/api/endpoints/${secureEndpoint.id}/protected`);
    expect(secureRes.status).toBe(200);
    expect((await secureRes.json()).protected).toBe(true);
  });

  it("validates params for protection checks", async () => {
    const response = await appRequest("/api/endpoints/not-hex/protected");
    expect(response.status).toBe(422);
  });

  it("returns 404 for unknown ids on protection check", async () => {
    const response = await appRequest("/api/endpoints/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/protected");
    expect(response.status).toBe(404);
  });

  it("serves the homepage when the site is built", async () => {
    const response = await appRequest("/");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    const html = await response.text();
    expect(html).toContain("<!DOCTYPE html>");
  });

  it("serves the inspector page and creates the endpoint if missing", async () => {
    const endpointId = "1234567890abcdef1234567890abcdef";
    const response = await appRequest(`/inspect/${endpointId}`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    const metadata = await __test.handleEndpointMetadata(endpointId);
    expect(metadata.status).toBe(200);
  });

  it("rejects invalid inspector endpoint ids", async () => {
    const response = await appRequest("/inspect/not-a-valid-id");
    expect(response.status).toBe(422);
  });

  it("rate limits endpoint creation after 10 requests per minute", async () => {
    for (let i = 0; i < 10; i++) {
      const res = await appRequest("/api/endpoints", { method: "POST" });
      expect(res.status).toBe(200);
    }
    const blocked = await appRequest("/api/endpoints", { method: "POST" });
    expect(blocked.status).toBe(429);
    const payload = await blocked.json();
    expect(payload.error).toContain("Too many requests");
  });

  it("opens an SSE stream and emits the ready event", async () => {
    const { endpoint } = await __test.createEndpoint();
    const response = await appRequest(`/api/endpoints/${endpoint.id}/stream`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/event-stream");
    const reader = response.body?.getReader();
    expect(reader).toBeTruthy();
    const chunk = await reader?.read();
    expect(chunk?.done).toBe(false);
    const text = new TextDecoder().decode(chunk?.value);
    expect(text).toContain("event: ready");
    await reader?.cancel();
  });

  it("requires valid access keys for SSE streams on protected endpoints", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    const missingKey = await appRequest(`/api/endpoints/${endpoint.id}/stream`);
    expect(missingKey.status).toBe(401);

    const wrongKey = await appRequest(`/api/endpoints/${endpoint.id}/stream?key=wrong`);
    expect(wrongKey.status).toBe(401);

    const withQueryKey = await appRequest(`/api/endpoints/${endpoint.id}/stream?key=${accessKey}`);
    expect(withQueryKey.status).toBe(200);
    await withQueryKey.body?.cancel();

    const withHeaderKey = await appRequest(`/api/endpoints/${endpoint.id}/stream`, {
      headers: { "x-access-key": accessKey ?? "" },
    });
    expect(withHeaderKey.status).toBe(200);
    await withHeaderKey.body?.cancel();
  });

  it("validates endpoint ids on the SSE route", async () => {
    const invalid = await appRequest("/api/endpoints/not-valid/stream");
    expect(invalid.status).toBe(422);

    const missing = await appRequest("/api/endpoints/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/stream");
    expect(missing.status).toBe(404);
  });

  it("deletes a single captured request", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "test" });
    const metadataBefore = await __test.handleEndpointMetadata(endpoint.id);
    const beforePayload = await metadataBefore.json();
    expect(beforePayload.requests.length).toBe(1);
    const requestId = beforePayload.requests[0].id;

    const deleteResponse = await appRequest(`/api/endpoints/${endpoint.id}/requests/${requestId}`, { method: "DELETE" });
    expect(deleteResponse.status).toBe(200);

    const metadataAfter = await __test.handleEndpointMetadata(endpoint.id);
    const afterPayload = await metadataAfter.json();
    expect(afterPayload.requests.length).toBe(0);
  });

  it("clears all requests for an endpoint", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "first" });
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "second" });

    const clearResponse = await appRequest(`/api/endpoints/${endpoint.id}/requests`, { method: "DELETE" });
    expect(clearResponse.status).toBe(200);
    const payload = await clearResponse.json();
    expect(payload.deleted).toBeGreaterThanOrEqual(2);

    const metadata = await __test.handleEndpointMetadata(endpoint.id);
    const metadataPayload = await metadata.json();
    expect(metadataPayload.requests.length).toBe(0);
  });

  it("deletes an endpoint and cascades requests", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "payload" });

    const deleteResponse = await appRequest(`/api/endpoints/${endpoint.id}`, { method: "DELETE" });
    expect(deleteResponse.status).toBe(200);

    const metadata = await __test.handleEndpointMetadata(endpoint.id);
    expect(metadata.status).toBe(404);
  });

  it("requires access keys for destructive actions on protected endpoints", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "secret" });
    const metadataBefore = await __test.handleEndpointMetadata(endpoint.id);
    const beforePayload = await metadataBefore.json();
    const requestId = beforePayload.requests[0].id;

    const missingKey = await appRequest(`/api/endpoints/${endpoint.id}/requests/${requestId}`, { method: "DELETE" });
    expect(missingKey.status).toBe(401);

    const withKey = await appRequest(`/api/endpoints/${endpoint.id}/requests/${requestId}?key=${accessKey}`, {
      method: "DELETE",
    });
    expect(withKey.status).toBe(200);

    const deleteEndpointMissingKey = await appRequest(`/api/endpoints/${endpoint.id}`, { method: "DELETE" });
    expect(deleteEndpointMissingKey.status).toBe(401);

    const deleteEndpointWithKey = await appRequest(`/api/endpoints/${endpoint.id}?key=${accessKey}`, { method: "DELETE" });
    expect(deleteEndpointWithKey.status).toBe(200);
  });
});

describe("static asset routes", () => {
  let appRequest: (path: string, init?: RequestInit) => Promise<Response>;

  beforeAll(() => {
    ({ request: appRequest } = createTestClient());
  });

  beforeEach(async () => {
    await __test.resetState();
  });

  it("serves static assets from the built site", async () => {
    const response = await appRequest("/assets/logo.svg");
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).toContain("<svg");
  });

  it("returns 404 for missing assets", async () => {
    const response = await appRequest("/assets/not-found.svg");
    expect(response.status).toBe(404);
    const text = await response.text();
    expect(text).toContain("Not found");
  });

  it("serves robots.txt and sitemap.xml when built", async () => {
    const robots = await appRequest("/robots.txt");
    expect(robots.status).toBe(200);
    expect((await robots.text()).length).toBeGreaterThan(0);

    const sitemap = await appRequest("/sitemap.xml");
    expect(sitemap.status).toBe(200);
    expect((await sitemap.text()).length).toBeGreaterThan(0);
  });
});

describe("webhook capture routes", () => {
  let appRequest: (path: string, init?: RequestInit) => Promise<Response>;

  beforeAll(() => {
    ({ request: appRequest } = createTestClient());
  });

  beforeEach(async () => {
    await __test.resetState();
  });

  it("returns plain text for non-browser webhook captures", async () => {
    const { endpoint } = await __test.createEndpoint();
    const response = await appRequest(`/${endpoint.id}?foo=bar`, {
      headers: { "X-Demo": "true" },
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("Captured");

    const metadataRes = await __test.handleEndpointMetadata(endpoint.id);
    const metadata = await metadataRes.json();
    expect(metadata.requests[0].headers["x-demo"]).toBe("true");
    expect(metadata.requests[0].query.foo).toBe("bar");
  });

  it("returns HTML capture page when Accept includes text/html", async () => {
    const { endpoint } = await __test.createEndpoint();
    const response = await appRequest(`/${endpoint.id}`, {
      headers: { Accept: "text/html" },
    });
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain("Request Captured");
  });

  it("captures subpaths and records the full request path", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}/webhook/callback?hello=world`, {
      method: "POST",
    });
    const metadataRes = await __test.handleEndpointMetadata(endpoint.id);
    const metadata = await metadataRes.json();
    expect(metadata.requests[0].path).toBe(`/${endpoint.id}/webhook/callback?hello=world`);
  });

  it("truncates bodies over 512KB and marks the request as truncated", async () => {
    const { endpoint } = await __test.createEndpoint();
    const largeBody = "x".repeat(600 * 1024);
    const response = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      body: largeBody,
    });
    expect(response.status).toBe(200);

    const metadataRes = await __test.handleEndpointMetadata(endpoint.id);
    const metadata = await metadataRes.json();
    expect(metadata.requests[0].truncated).toBe(true);
    expect(metadata.requests[0].body.length).toBe(512 * 1024);
  });

  it("rate limits webhook captures after 100 requests per minute", async () => {
    const { endpoint } = await __test.createEndpoint();
    for (let i = 0; i < 100; i++) {
      const res = await appRequest(`/${endpoint.id}`);
      expect(res.status).toBe(200);
    }
    const blocked = await appRequest(`/${endpoint.id}`);
    expect(blocked.status).toBe(429);
    const payload = await blocked.json();
    expect(payload.error).toContain("Too many requests");
  });
});

describe("rateLimitResponse", () => {
  it("returns a JSON 429 with retry header", async () => {
    const response = rateLimitResponse(4500);
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe("5");
    const body = await response.json();
    expect(body.error).toContain("Too many requests");
  });
});

describe("addSecurityHeaders", () => {
  it("preserves existing headers and adds security defaults", () => {
    const base = new Response("ok", {
      headers: { "Content-Type": "application/json" },
    });
    const response = addSecurityHeaders(base);
    expect(response.headers.get("Content-Type")).toBe("application/json");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Content-Security-Policy")).toContain("default-src");
  });
});

describe("isValidEndpointId", () => {
  it("accepts 32-char hex IDs only", () => {
    expect(isValidEndpointId("0123456789abcdef0123456789abcdef")).toBe(true);
    expect(isValidEndpointId("0123456789ABCDEf0123456789ABCDEF")).toBe(true);
    expect(isValidEndpointId("not-a-valid-id")).toBe(false);
    expect(isValidEndpointId("123")).toBe(false);
  });
});

describe("generateAccessKey", () => {
  it("prepends the required prefix and produces random values", () => {
    const keys = new Set<string>();
    for (let i = 0; i < 3; i++) {
      const key = generateAccessKey();
      expect(key.startsWith(ACCESS_KEY_PREFIX)).toBe(true);
      expect(key.length).toBeGreaterThan(ACCESS_KEY_PREFIX.length + 20);
      keys.add(key);
    }
    expect(keys.size).toBe(3);
  });
});

describe("Azure Event Grid validation handshake", () => {
  let appRequest: (path: string, init?: RequestInit) => Promise<Response>;

  beforeAll(() => {
    ({ request: appRequest } = createTestClient());
  });

  beforeEach(async () => {
    await __test.resetState();
  });

  it("responds with validationResponse for valid Event Grid validation event", async () => {
    const { endpoint } = await __test.createEndpoint();
    const body = JSON.stringify([
      {
        eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
        data: { validationCode: "test-code-123" },
      },
    ]);
    const response = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload.validationResponse).toBe("test-code-123");
  });

  it("still captures the validation request in the database", async () => {
    const { endpoint } = await __test.createEndpoint();
    const body = JSON.stringify([
      {
        eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
        data: { validationCode: "abc-456" },
      },
    ]);
    await appRequest(`/${endpoint.id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    const metadataRes = await __test.handleEndpointMetadata(endpoint.id);
    const metadata = await metadataRes.json();
    expect(metadata.requests.length).toBe(1);
    expect(metadata.requests[0].method).toBe("POST");
    expect(metadata.requests[0].body).toContain("SubscriptionValidationEvent");
  });

  it("falls through to normal response for non-validation JSON", async () => {
    const { endpoint } = await __test.createEndpoint();
    const body = JSON.stringify({ eventType: "SomeOtherEvent", data: {} });
    const response = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("Captured");
  });

  it("falls through to normal response for non-JSON body", async () => {
    const { endpoint } = await __test.createEndpoint();
    const response = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      body: "plain text body",
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("Captured");
  });
});

describe("internal handlers", () => {
  it("captures webhook requests and exposes metadata", async () => {
    const endpoint = await __test.ensureEndpoint();
    const req = new Request(`http://localhost/${endpoint.id}?foo=bar`, {
      method: "POST",
      headers: { accept: "text/html", "content-type": "application/json" },
      body: JSON.stringify({ hello: "world" }),
    });
    const mockServer = {
      requestIP() {
        return { address: "1.2.3.4" };
      },
    } as unknown as Server<undefined>;
    const response = await __test.handleWebhookCapture(req, endpoint.id, mockServer);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    const text = await response.text();
    expect(text).toContain("Request Captured");

    const metadataResponse = await __test.handleEndpointMetadata(endpoint.id);
    expect(metadataResponse.status).toBe(200);
    const metadata = await metadataResponse.json();
    expect(metadata.requests.some((entry: any) => entry.method === "POST" && entry.query.foo === "bar")).toBe(true);
  });

  it("returns 404 metadata for unknown endpoints", async () => {
    const unknown = await __test.handleEndpointMetadata("ffffffffffffffffffffffffffffffff");
    expect(unknown.status).toBe(404);
  });

  it("serveStaticPage returns null for unknown routes", async () => {
    const staticRes = await __test.serveStaticPage("/missing");
    expect(staticRes).toBeNull();
  });
});

describe("security hardening", () => {
  let appRequest: (path: string, init?: RequestInit) => Promise<Response>;

  beforeAll(() => {
    ({ request: appRequest } = createTestClient());
  });

  beforeEach(async () => {
    await __test.resetState();
  });

  it("escapeHtml escapes HTML special characters", () => {
    expect(escapeHtml(`<script>alert("x"&'y')</script>`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot;&amp;&#39;y&#39;)&lt;/script&gt;"
    );
  });

  it("escapes reflected path and method in HTML capture page", async () => {
    const { endpoint } = await __test.createEndpoint();
    const req = new Request(`http://localhost/${endpoint.id}/a&b'c/<img src=x onerror=alert(1)>`, {
      method: "GET",
      headers: { Accept: "text/html" },
    });
    const mockServer = {
      requestIP: () => ({ address: "127.0.0.1" }),
    } as unknown as Server<undefined>;
    const response = await __test.handleWebhookCapture(req, endpoint.id, mockServer);
    const html = await response.text();
    expect(html).not.toContain("<img");
    expect(html).toContain("a&amp;b&#39;c");
  });

  it("blocks path traversal in serveStaticPage and /assets/*", async () => {
    expect(await __test.serveStaticPage("/../package.json")).toBeNull();
    expect(await __test.serveStaticPage("/%2e%2e/package.json")).toBeNull();
    expect(await __test.serveStaticPage("/..%2fpackage.json")).toBeNull();
    expect(await __test.serveStaticPage("/index.html\0.txt")).toBeNull();

    const assetTraversal = await appRequest("/assets/..%2f..%2fpackage.json");
    expect(assetTraversal.status).toBe(404);
  });

  it("ignores prototype properties in request filters and handles primitive JSON bodies", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}?foo=bar`, {
      method: "POST",
      body: JSON.stringify({ status: "ok" }),
    });
    await appRequest(`/${endpoint.id}`, {
      method: "POST",
      body: JSON.stringify("just-a-string"),
    });

    const protoBodyKey = await appRequest(`/api/endpoints/${endpoint.id}/requests?body_key=toString`);
    expect(protoBodyKey.status).toBe(200);
    expect(await protoBodyKey.json()).toEqual([]);

    const protoBodyValue = await appRequest(
      `/api/endpoints/${endpoint.id}/requests?body_value=constructor:function`
    );
    expect(protoBodyValue.status).toBe(200);
    expect(await protoBodyValue.json()).toEqual([]);

    const protoQueryKey = await appRequest(`/api/endpoints/${endpoint.id}/requests?query_key=toString`);
    expect(protoQueryKey.status).toBe(200);
    expect(await protoQueryKey.json()).toEqual([]);

    const validBodyKey = await appRequest(`/api/endpoints/${endpoint.id}/requests?body_key=status`);
    expect(validBodyKey.status).toBe(200);
    expect((await validBodyKey.json()).length).toBe(1);
  });

  it("rate limits access key verification attempts on protected endpoints", async () => {
    const { endpoint } = await __test.createEndpoint({ secure: true });
    for (let i = 0; i < 30; i++) {
      const res = await appRequest(`/api/endpoints/${endpoint.id}`, {
        headers: { "x-access-key": "wrong-key" },
      });
      expect(res.status).toBe(401);
    }
    const blocked = await appRequest(`/api/endpoints/${endpoint.id}`, {
      headers: { "x-access-key": "wrong-key" },
    });
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get("Retry-After")).toBeTruthy();
  });

  it("rate limits auto-creation of new endpoints via /inspect/:id without blocking existing ones", async () => {
    const firstId = "10000000000000000000000000000000";
    for (let i = 0; i < 10; i++) {
      const id = `1000000000000000000000000000000${i}`;
      const res = await appRequest(`/inspect/${id}`);
      expect(res.status).toBe(200);
    }

    // Creating an 11th new endpoint via /inspect/:id is rate limited
    const blocked = await appRequest("/inspect/20000000000000000000000000000000");
    expect(blocked.status).toBe(429);

    // Viewing an already-existing endpoint still succeeds
    const existing = await appRequest(`/inspect/${firstId}`);
    expect(existing.status).toBe(200);
  });

  it("enforces per-client and per-endpoint SSE subscriber limits", async () => {
    const { endpoint: ep1 } = await __test.createEndpoint();
    const { endpoint: ep2 } = await __test.createEndpoint();
    const openStreams: Response[] = [];
    try {
      // Single client IP is capped at 20 concurrent streams even across multiple endpoints
      for (let i = 0; i < 10; i++) {
        const r1 = await appRequest(`/api/endpoints/${ep1.id}/stream`);
        const r2 = await appRequest(`/api/endpoints/${ep2.id}/stream`);
        expect(r1.status).toBe(200);
        expect(r2.status).toBe(200);
        openStreams.push(r1, r2);
      }
      const clientBlocked = await appRequest(`/api/endpoints/${ep1.id}/stream`);
      expect(clientBlocked.status).toBe(429);
    } finally {
      await Promise.all(openStreams.map((res) => res.body?.cancel()));
    }

    // Distinct clients hitting the same endpoint are capped at 50 per endpoint
    const endpointStreams: Response[] = [];
    const gen = ep1.generation ?? ep1.created_at;
    try {
      for (let i = 0; i < 50; i++) {
        endpointStreams.push(__test.handleSse(ep1.id, gen, 4096, 1024 * 1024, 50, `198.51.100.${i + 1}`));
      }
      const endpointBlocked = await appRequest(`/api/endpoints/${ep1.id}/stream`);
      expect(endpointBlocked.status).toBe(429);
    } finally {
      await Promise.all(endpointStreams.map((res) => res.body?.cancel()));
    }
  });

  it("sets Cache-Control: no-store on sensitive API responses", async () => {
    const createRes = await appRequest("/api/endpoints?secure=true", { method: "POST" });
    expect(createRes.headers.get("Cache-Control")).toBe("no-store");
    const created = await createRes.json();

    const getRes = await appRequest(`/api/endpoints/${created.id}`, {
      headers: { "x-access-key": created.accessKey },
    });
    expect(getRes.headers.get("Cache-Control")).toBe("no-store");

    const reqsRes = await appRequest(`/api/endpoints/${created.id}/requests`, {
      headers: { "x-access-key": created.accessKey },
    });
    expect(reqsRes.headers.get("Cache-Control")).toBe("no-store");
  });

  it("stops reading oversized streaming request bodies once MAX_BODY_BYTES is exceeded", async () => {
    const { endpoint } = await __test.createEndpoint();
    let chunksPulled = 0;
    const chunk = new Uint8Array(64 * 1024).fill(65); // 64KB per chunk
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled++;
        if (chunksPulled > 100) {
          controller.close();
          return;
        }
        controller.enqueue(chunk);
      },
    });

    const req = new Request(`http://localhost/${endpoint.id}`, {
      method: "POST",
      body: stream,
    });
    const mockServer = {
      requestIP: () => ({ address: "127.0.0.1" }),
    } as unknown as Server<undefined>;

    const response = await __test.handleWebhookCapture(req, endpoint.id, mockServer);
    expect(response.status).toBe(200);
    // 512KB / 64KB = 8 chunks + 1 chunk to detect overflow (well below 100)
    expect(chunksPulled).toBeLessThanOrEqual(12);

    const metadataRes = await __test.handleEndpointMetadata(endpoint.id);
    const metadata = await metadataRes.json();
    expect(metadata.requests[0].truncated).toBe(true);
    expect(metadata.requests[0].body.length).toBe(512 * 1024);
  });

  it("rejects non-string validationCode in Azure Event Grid handshake", async () => {
    const { endpoint } = await __test.createEndpoint();
    const body = JSON.stringify([
      {
        eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
        data: { validationCode: { nested: "object" } },
      },
    ]);
    const response = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("Captured");
  });

  it("preserves active rate-limit counters when map reaches MAX_RATE_LIMIT_ENTRIES", () => {
    const limiter = new Map<string, { count: number; resetTime: number }>();
    const future = Date.now() + 60_000;

    // Seed an already-limited IP first
    limiter.set("192.0.2.1", { count: 10, resetTime: future });
    for (let i = 1; i < MAX_RATE_LIMIT_ENTRIES; i++) {
      limiter.set(`198.51.100.${i}`, { count: 1, resetTime: future });
    }
    expect(limiter.size).toBe(MAX_RATE_LIMIT_ENTRIES);

    // An untracked IP is rejected without evicting existing entries
    const untracked = checkRateLimit(limiter, "203.0.113.99", 10);
    expect(untracked.allowed).toBe(false);
    expect(limiter.size).toBe(MAX_RATE_LIMIT_ENTRIES);

    // The already-limited IP must still be blocked
    const returning = checkRateLimit(limiter, "192.0.2.1", 10);
    expect(returning.allowed).toBe(false);
  });

  it("sets Cache-Control: no-store and shared security headers on SSE streams", async () => {
    const { endpoint } = await __test.createEndpoint();
    const response = await appRequest(`/api/endpoints/${endpoint.id}/stream`);
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("Content-Security-Policy")).toContain("default-src");
    await response.body?.cancel();
  });

  it("aborts slow SSE subscribers when buffered payload exceeds per-stream or total budget", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;
    const response = __test.handleSse(endpoint.id, gen, 128, 256);
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);

    // Broadcast a payload larger than the 128-byte buffer without reading from the stream
    __test.broadcast(endpoint.id, gen, { type: "request", payload: "x".repeat(512) });
    expect(__test.getSubscriberCount(endpoint.id)).toBe(0);

    // Stream should be aborted (erroring on read) rather than retaining queued chunks
    const reader = response.body!.getReader();
    await expect(reader.read()).rejects.toThrow("SSE buffer limit exceeded");
  });

  it("delivers compact request_available SSE event for 512KB bodies that expand beyond SSE limit", async () => {
    const { endpoint } = await __test.createEndpoint();
    const sseRes = await appRequest(`/api/endpoints/${endpoint.id}/stream`);
    expect(sseRes.status).toBe(200);
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();

    // Consume initial ready event
    const readyChunk = await reader.read();
    expect(decoder.decode(readyChunk.value)).toContain("event: ready");

    // 512 KiB of NUL bytes expands ~6x (~3 MiB) when JSON-escaped
    const escapingHeavyBody = "\u0000".repeat(512 * 1024);
    const captureRes = await appRequest(`/${endpoint.id}`, {
      method: "POST",
      body: escapingHeavyBody,
    });
    expect(captureRes.status).toBe(200);

    const eventChunk = await reader.read();
    expect(eventChunk.done).toBe(false);
    const eventText = decoder.decode(eventChunk.value);
    expect(eventText).toContain('"type":"request_available"');
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);
    await reader.cancel();
  });

  it("bounds concurrent password operations and rejects overflow with PasswordQueueFullError", async () => {
    const releases: Array<() => void> = [];
    const jobs: Array<Promise<string>> = [];

    // Fill 4 active + 16 queued = 20 in-flight slots
    for (let i = 0; i < 20; i++) {
      jobs.push(
        __test.runPasswordOp(
          () =>
            new Promise<string>((resolve) => {
              releases.push(() => resolve(`ok-${i}`));
            })
        )
      );
    }

    // 21st concurrent job must be rejected immediately
    await expect(__test.runPasswordOp(async () => "overflow")).rejects.toBeInstanceOf(
      __test.PasswordQueueFullError
    );

    // Release all queued jobs and ensure they complete cleanly
    while (releases.length > 0) {
      const release = releases.shift()!;
      release();
      await Promise.resolve();
    }
    const results = await Promise.all(jobs);
    expect(results).toHaveLength(20);
  });

  it("transfers password-op slots directly to waiters without exceeding concurrency cap on new arrivals", async () => {
    let running = 0;
    let maxRunning = 0;
    const releases: Array<() => void> = [];

    const startJob = () =>
      __test.runPasswordOp(
        () =>
          new Promise<void>((resolve) => {
            running++;
            if (running > maxRunning) maxRunning = running;
            releases.push(() => {
              running--;
              resolve();
            });
          })
      );

    // Fill all 4 active slots + 1 queued waiter
    const jobs = [startJob(), startJob(), startJob(), startJob(), startJob()];
    expect(maxRunning).toBe(4);

    // Release one active job, yield so finally transfers the slot to the waiter, then submit a new arrival
    releases.shift()!();
    await Promise.resolve();
    jobs.push(startJob());

    while (releases.length > 0) {
      releases.shift()!();
      await Promise.resolve();
    }
    await Promise.all(jobs);
    expect(maxRunning).toBe(4);
  });

  it("caches verified access keys per generation so valid tabs are not throttled while invalid attempts remain limited", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    // 35 consecutive valid requests succeed without tripping the 30/min Argon2id auth limiter
    for (let i = 0; i < 35; i++) {
      const res = await appRequest(`/api/endpoints/${endpoint.id}`, {
        headers: { "x-access-key": accessKey ?? "" },
      });
      expect(res.status).toBe(200);
    }
  });

  it("reclaims expired SSE streams only after confirming expiry in shared storage", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;
    const pastExpiry = Date.now() - 1000;
    const stream = __test.handleSse(endpoint.id, gen, 4096, 16384, 30, "198.51.100.1", pastExpiry);
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);

    // Endpoint is still live in storage -> stale local deadline must refresh rather than close the stream
    await __test.reclaimExpiredGenerations(Date.now());
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);

    // Once actually deleted/expired in storage, reclaim closes the stream and frees its slot
    await __test.deleteEndpoint(endpoint.id);
    const stream2 = __test.handleSse(endpoint.id, gen, 4096, 16384, 30, "198.51.100.2", pastExpiry);
    await __test.reclaimExpiredGenerations(Date.now());
    await new Promise((r) => setTimeout(r, 60));
    expect(__test.getSubscriberCount(endpoint.id)).toBe(0);
    expect(__test.getTotalSubscribers()).toBe(0);
    await stream.body?.cancel().catch(() => {});
    await stream2.body?.cancel().catch(() => {});
  });

  it("enforces x-endpoint-generation precondition on inspector DELETE mutations", async () => {
    const { endpoint } = await __test.createEndpoint();
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "keep" });

    const staleDelete = await appRequest(`/api/endpoints/${endpoint.id}`, {
      method: "DELETE",
      headers: { "x-endpoint-generation": "wrong-generation" },
    });
    expect(staleDelete.status).toBe(404);

    const validDelete = await appRequest(`/api/endpoints/${endpoint.id}`, {
      method: "DELETE",
      headers: { "x-endpoint-generation": endpoint.generation ?? endpoint.created_at },
    });
    expect(validDelete.status).toBe(200);
  });

  it("fetches a single captured request by ID with access-key enforcement and no-store caching", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "single-payload" });
    const meta = await (await __test.handleEndpointMetadata(endpoint.id)).json();
    const requestId = meta.requests[0].id;

    const unauthorized = await appRequest(`/api/endpoints/${endpoint.id}/requests/${requestId}`);
    expect(unauthorized.status).toBe(401);

    const authorized = await appRequest(`/api/endpoints/${endpoint.id}/requests/${requestId}`, {
      headers: { "x-access-key": accessKey ?? "" },
    });
    expect(authorized.status).toBe(200);
    expect(authorized.headers.get("Cache-Control")).toBe("no-store");
    const payload = await authorized.json();
    expect(payload.id).toBe(requestId);
    expect(payload.body).toBe("single-payload");

    const missing = await appRequest(`/api/endpoints/${endpoint.id}/requests/999999`, {
      headers: { "x-access-key": accessKey ?? "" },
    });
    expect(missing.status).toBe(404);
  });

  it("resolves client IPs from validated X-Forwarded-For only for explicitly trusted proxies", () => {
    const spoofedReq = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "198.51.100.77, 203.0.113.10" },
    });
    // Untrusted socket IP: ignore X-Forwarded-For completely
    expect(resolveClientIp(spoofedReq, "192.0.2.5", "")).toBe("192.0.2.5");
    expect(resolveClientIp(spoofedReq, "192.0.2.5", "172.28.0.2")).toBe("192.0.2.5");
    expect(resolveClientIp(spoofedReq, "172.28.0.99", "172.28.0.2")).toBe("172.28.0.99");

    // Explicit Caddy peer IP: take rightmost untrusted valid hop (203.0.113.10)
    expect(resolveClientIp(spoofedReq, "172.28.0.2", "172.28.0.2")).toBe("203.0.113.10");

    // Multiple trusted hops: walk right-to-left past trusted proxies
    const chainedReq = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.42, 172.28.0.3" },
    });
    expect(resolveClientIp(chainedReq, "172.28.0.2", "172.28.0.2,172.28.0.3")).toBe("203.0.113.42");

    // Reject malformed X-Forwarded-For entries and ignore X-Real-IP
    const malformedReq = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "not-an-ip, bogus", "x-real-ip": "203.0.113.99" },
    });
    expect(resolveClientIp(malformedReq, "172.28.0.2", "172.28.0.2")).toBe("172.28.0.2");

    // Stop at malformed hop in mixed valid-and-malformed chain (never trust entries left of a malformed hop)
    const mixedMalformedReq = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "203.0.113.10, not-an-ip" },
    });
    expect(resolveClientIp(mixedMalformedReq, "172.28.0.2", "172.28.0.2")).toBe("172.28.0.2");

    // Reject malformed suffix with '%' before canonicalization (must NOT strip %junk and trust earlier hop)
    const zoneSuffixReq = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "203.0.113.10, 172.28.0.2%junk" },
    });
    expect(resolveClientIp(zoneSuffixReq, "172.28.0.2", "172.28.0.2")).toBe("172.28.0.2");

    // Canonicalize IPv6 addresses across expanded/compressed representations
    const ipv6Req = new Request("http://localhost/api/endpoints", {
      headers: { "x-forwarded-for": "2001:0DB8:0000:0000:0000:0000:0000:0042" },
    });
    expect(
      resolveClientIp(ipv6Req, "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1")
    ).toBe("2001:db8::42");
    expect(normalizeIp("0:0:0:0:0:ffff:127.0.0.1")).toBe("127.0.0.1");
  });

  it("exposes lightweight /request-ids for reconnect reconciliation without tracking expiry for idle captures", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "a" });
    await appRequest(`/${endpoint.id}`, { method: "POST", body: "b" });
    // Captures with no active stream or clear watermark must not populate generationExpiry
    expect(__test.getGenerationExpiryCount()).toBe(0);

    const res = await appRequest(`/api/endpoints/${endpoint.id}/request-ids`, {
      headers: { "x-access-key": accessKey ?? "" },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const payload = await res.json();
    expect(payload.generation).toBe(endpoint.generation);
    expect(payload.ids).toHaveLength(2);
  });

  it("delivers endpoint_deleted to reading SSE subscribers, counts draining streams in caps, and aborts stalled subscribers after drain timeout", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;

    // Reading subscriber receives endpoint_deleted cleanly and closes
    const readingRes = __test.handleSse(endpoint.id, gen, 4096, 16384, 50);
    const reader = readingRes.body!.getReader();
    const decoder = new TextDecoder();
    const readyChunk = await reader.read();
    expect(decoder.decode(readyChunk.value)).toContain("event: ready");

    // Stalled subscriber holds buffered bytes and does not read
    const stalledRes = __test.handleSse(endpoint.id, gen, 4096, 16384, 40);
    __test.broadcast(endpoint.id, gen, { type: "endpoint_deleted" }, true);
    __test.closeSubscribers(endpoint.id, gen);

    // Both streams count toward subscriber cap while draining
    expect(__test.getTotalSubscribers()).toBe(2);
    expect(__test.getSubscriberCount(endpoint.id)).toBe(2);

    // Reading subscriber receives the terminal endpoint_deleted event and then EOF
    const deletedChunk = await reader.read();
    expect(decoder.decode(deletedChunk.value)).toContain('"type":"endpoint_deleted"');
    const eofChunk = await reader.read();
    expect(eofChunk.done).toBe(true);

    // Stalled subscriber stays accounted in global buffered bytes & connection count until drain timeout aborts it
    expect(__test.getTotalSubscribers()).toBe(1);
    expect(__test.getTotalSseBufferedBytes()).toBeGreaterThan(0);
    await new Promise((r) => setTimeout(r, 80));
    expect(__test.getTotalSubscribers()).toBe(0);
    expect(__test.getTotalSseBufferedBytes()).toBe(0);
    const stalledReader = stalledRes.body!.getReader();
    await expect(stalledReader.read()).rejects.toThrow("Endpoint closed");
  });

  it("reserves SSE headroom so endpoint_deleted still delivers on a saturated queue", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;
    // 512-byte budget reserves 128 bytes for terminal event (normal limit = 384 bytes)
    const sseRes = __test.handleSse(endpoint.id, gen, 512, 512, 100);
    // Fill near the 384-byte normal limit (ready with generation is ~75 bytes; add ~290 bytes -> ~365 bytes)
    __test.broadcast(endpoint.id, gen, { type: "request", payload: "z".repeat(250) });
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);

    // Terminal event uses reserved headroom and delivers cleanly without aborting
    __test.broadcast(endpoint.id, gen, { type: "endpoint_deleted" }, true);
    __test.closeSubscribers(endpoint.id, gen);

    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    let combined = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      combined += decoder.decode(value);
    }
    expect(combined).toContain('"type":"endpoint_deleted"');
  });

  it("reserves per-subscriber global SSE headroom so multi-subscriber deletion succeeds on a saturated global queue", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;
    // 5 subscribers * 128B reserve = 640B reserved out of 2048B global cap (normal global limit = 1408B; old flat reserve was 1920B)
    const streams = Array.from({ length: 5 }, () => __test.handleSse(endpoint.id, gen, 1024, 2048, 200));
    // Fill each subscriber with ~190B (ready ~75B + event ~190B = ~265B * 5 = ~1325B, safely below 1408B)
    __test.broadcast(endpoint.id, gen, { type: "request", payload: "q".repeat(150) });
    expect(__test.getSubscriberCount(endpoint.id)).toBe(5);
    expect(__test.getTotalSseBufferedBytes()).toBeGreaterThan(1200);
    expect(__test.getTotalSseBufferedBytes()).toBeLessThanOrEqual(1408);

    // Next normal broadcast (~120B per stream) would push total to ~1440B (below old 1920B flat limit,
    // but above the 1408B subscriber-scaled limit), proving the per-subscriber global reserve is enforced
    __test.broadcast(endpoint.id, gen, { type: "request", payload: "w".repeat(80) });
    expect(__test.getSubscriberCount(endpoint.id)).toBeLessThan(5);

    // Broadcast terminal endpoint_deleted to all remaining subscribers — every survivor receives it cleanly
    const survivingCount = __test.getSubscriberCount(endpoint.id);
    expect(survivingCount).toBeGreaterThan(0);
    __test.broadcast(endpoint.id, gen, { type: "endpoint_deleted" }, true);
    __test.closeSubscribers(endpoint.id, gen);

    const decoder = new TextDecoder();
    let deliveredCount = 0;
    for (const stream of streams) {
      const reader = stream.body!.getReader();
      let combined = "";
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          combined += decoder.decode(value);
        }
        if (combined.includes('"type":"endpoint_deleted"')) deliveredCount++;
      } catch {
        // Streams aborted at the normal-send admission boundary reject on read
      }
    }
    expect(deliveredCount).toBe(survivingCount);
    expect(__test.getTotalSubscribers()).toBe(0);
  });

  it("isolates SSE broadcasts by endpoint generation across delete and recreate", async () => {
    const { endpoint: oldEndpoint } = await __test.createEndpoint({ secure: true });
    const oldGen = oldEndpoint.generation ?? oldEndpoint.created_at;
    await __test.deleteEndpoint(oldEndpoint.id);

    const { endpoint: newEndpoint } = await __test.createEndpoint({ id: oldEndpoint.id, secure: false });
    const newGen = newEndpoint.generation ?? newEndpoint.created_at;
    expect(newGen).not.toBe(oldGen);

    const sseRes = __test.handleSse(newEndpoint.id, newGen, 4096, 16384);
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    const readyChunk = await reader.read();
    expect(decoder.decode(readyChunk.value)).toContain("event: ready");

    // Delayed broadcast from the old protected generation must NOT reach the new public subscriber
    __test.broadcast(oldEndpoint.id, oldGen, { type: "request", secret: "old-protected-data" });
    __test.broadcast(newEndpoint.id, newGen, { type: "request", marker: "new-public-data" });

    const nextChunk = await reader.read();
    const text = decoder.decode(nextChunk.value);
    expect(text).toContain("new-public-data");
    expect(text).not.toContain("old-protected-data");
    await reader.cancel();
  });

  it("supports bounded batch request lookup via ?ids= with size truncation header", async () => {
    const { endpoint, accessKey } = await __test.createEndpoint({ secure: true });
    // Six 512KB NUL-filled bodies expand to ~3.07MB each (~18.4MB combined > 16MB batch cap; 5 fit)
    const heavy = "\u0000".repeat(512 * 1024);
    for (let i = 0; i < 6; i++) {
      await appRequest(`/${endpoint.id}`, { method: "POST", body: heavy });
    }
    const meta = await (await __test.handleEndpointMetadata(endpoint.id)).json();
    const ids = meta.requests.map((r: { id: number }) => r.id);

    const staleBatchRes = await appRequest(`/api/endpoints/${endpoint.id}/requests?ids=${ids.join(",")}`, {
      headers: {
        "x-access-key": accessKey ?? "",
        "x-endpoint-generation": "stale-generation",
      },
    });
    expect(staleBatchRes.status).toBe(404);

    const batchRes = await appRequest(`/api/endpoints/${endpoint.id}/requests?ids=${ids.join(",")}`, {
      headers: {
        "x-access-key": accessKey ?? "",
        "x-endpoint-generation": endpoint.generation ?? endpoint.created_at,
      },
    });
    expect(batchRes.status).toBe(200);
    expect(batchRes.headers.get("Cache-Control")).toBe("no-store");
    expect(batchRes.headers.get("X-Batch-Truncated")).toBe("true");
    const items = await batchRes.json();
    expect(items).toHaveLength(5);
    expect(items[0].id).toBe(ids[0]);
  });

  it("enforces global SSE byte budget across multiple streams without leaking timers on initial abort", async () => {
    const { endpoint } = await __test.createEndpoint();
    const gen = endpoint.generation ?? endpoint.created_at;
    // Stream 1 buffers ~140 bytes of a 300-byte global budget (150B reserved -> 150B normal limit)
    const stream1 = __test.handleSse(endpoint.id, gen, 1024, 300);
    __test.broadcast(endpoint.id, gen, { type: "request", payload: "a".repeat(25) });
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);

    // Stream 2's initial ready event pushes total buffered bytes over effective global limit -> aborts immediately
    const stream2 = __test.handleSse(endpoint.id, gen, 1024, 300);
    expect(__test.getSubscriberCount(endpoint.id)).toBe(1);
    const reader2 = stream2.body!.getReader();
    await expect(reader2.read()).rejects.toThrow("SSE buffer limit exceeded");

    await stream1.body?.cancel();
    expect(__test.getSubscriberCount(endpoint.id)).toBe(0);
  });

  it("serves inspector page with Referrer-Policy: no-referrer", async () => {
    const { endpoint } = await __test.createEndpoint({ secure: true });
    const response = await appRequest(`/inspect/${endpoint.id}`);
    expect(response.status).toBe(200);
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
  });

  it("returns 404 cleanly if an endpoint is deleted mid-upload during streaming capture", async () => {
    const { endpoint } = await __test.createEndpoint();
    let sentFirst = false;
    const stream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (!sentFirst) {
          sentFirst = true;
          controller.enqueue(new TextEncoder().encode("part1-"));
          // Delete the endpoint while the request body is still streaming
          await __test.deleteEndpoint(endpoint.id);
          return;
        }
        controller.enqueue(new TextEncoder().encode("part2"));
        controller.close();
      },
    });

    const req = new Request(`http://localhost/${endpoint.id}`, {
      method: "POST",
      body: stream,
    });
    const mockServer = {
      requestIP: () => ({ address: "127.0.0.1" }),
    } as unknown as Server<undefined>;

    const response = await __test.handleWebhookCapture(req, endpoint.id, mockServer);
    expect(response.status).toBe(404);
  });
});
