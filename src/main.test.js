// Test suite for mcp-webhook-endpoint-auditor.
// Run with: npm test   (node --test)

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";

import { assertSafeWebhookUrl, isPrivateOrReservedIp } from "./ssrf.js";
import {
  auditWebhookConfig,
  auditWebhookEndpoint,
  clampTimeoutMs,
  WEBHOOK_DLQ_SHIELD
} from "./logic.js";
import { billAndReturn, createMcpServer, createHttpServer } from "./main.js";

const PUBLIC_IPV4 = "93.184.216.34";

const lookupPublic = async () => [{ address: PUBLIC_IPV4, family: 4 }];

function makeLookup(map) {
  return async (hostname) => {
    if (!(hostname in map)) throw new Error(`lookup ENOTFOUND ${hostname}`);
    return map[hostname].map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  };
}

function makeFetchSpy(handler) {
  const state = { calls: [], handler };
  state.fetchFn = async (url, options = {}) => {
    state.calls.push({ url: String(url), options });
    return state.handler(String(url), options);
  };
  return state;
}

function mockResponse(status, headers = {}) {
  return new Response(null, { status, headers });
}

async function rejectsWithCode(promiseFactory, code) {
  await assert.rejects(promiseFactory, (error) => {
    assert.equal(error.code, code);
    return true;
  });
}

// Hardened config baseline that should score 100/100.
function makeHardenedConfig(overrides = {}) {
  return {
    url: "https://hooks.example.com/handle",
    method: "POST",
    headers: { "content-type": "application/json" },
    signature: { enabled: true, algo: "sha256", header: "x-webhook-signature", secret: "${WEBHOOK_SIGNING_SECRET}" },
    idempotency: { enabled: true, header: "idempotency-key" },
    dlq: { enabled: true, queue: "webhook-dead-letter" },
    retryPolicy: { type: "exponential", maxAttempts: 5 },
    timeoutMs: 8000,
    ...overrides
  };
}

// Weak config that should trigger all seven static findings.
function makeWeakConfig() {
  return {
    url: "http://hooks.example.com/handle",
    headers: { "Authorization": `Bearer ${"sk" + "-live-abc123def456ghi789jkl"}` },
    timeoutMs: 30000
  };
}

const STATIC_FINDING_IDS = [
  "non_https_endpoint",
  "missing_hmac_signature",
  "missing_idempotency",
  "missing_dlq",
  "weak_retry_policy",
  "unsafe_timeout",
  "hardcoded_secret"
];

// ---------------------------------------------------------------------------

describe("SSRF: isPrivateOrReservedIp", () => {
  it("blocks every required private/reserved IPv4 range", () => {
    const blocked = [
      "0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.255",
      "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.2.5",
      "192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9",
      "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255"
    ];
    for (const ip of blocked) {
      assert.equal(isPrivateOrReservedIp(ip), true, `expected ${ip} to be blocked`);
    }
  });

  it("allows public IPv4 addresses just outside blocked ranges", () => {
    const allowed = [
      "1.1.1.1", "9.255.255.255", "11.0.0.1", "100.128.0.1", "126.255.255.255",
      "128.0.0.1", "172.32.0.1", "192.0.3.1", "198.20.0.1", "203.0.114.1", "93.184.216.34"
    ];
    for (const ip of allowed) {
      assert.equal(isPrivateOrReservedIp(ip), false, `expected ${ip} to be allowed`);
    }
  });

  it("blocks required IPv6 ranges", () => {
    const blocked = [
      "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "febf::1",
      "ff02::1", "2001:db8::1", "2001:db8:abcd::1"
    ];
    for (const ip of blocked) {
      assert.equal(isPrivateOrReservedIp(ip), true, `expected ${ip} to be blocked`);
    }
  });

  it("blocks IPv4-mapped IPv6 in dotted and hex forms", () => {
    const blocked = [
      "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.1.1", "::ffff:169.254.169.254",
      "::ffff:0a00:0001", "::ffff:7f00:1", "::FFFF:7F00:1", "::ffff:c0a8:0001"
    ];
    for (const ip of blocked) {
      assert.equal(isPrivateOrReservedIp(ip), true, `expected ${ip} to be blocked`);
    }
  });

  it("allows public IPv6 (including IPv4-mapped public)", () => {
    for (const ip of ["2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]) {
      assert.equal(isPrivateOrReservedIp(ip), false, `expected ${ip} to be allowed`);
    }
  });

  it("fails closed on garbage input", () => {
    for (const bad of ["", "   ", "not-an-ip", "999.999.999.999", "10.0.0", null, undefined, 123]) {
      assert.equal(isPrivateOrReservedIp(bad), true, "expected garbage to fail closed");
    }
  });
});

// ---------------------------------------------------------------------------

describe("SSRF: assertSafeWebhookUrl", () => {
  it("rejects empty and unparseable URLs with INVALID_URL", async () => {
    await rejectsWithCode(() => assertSafeWebhookUrl("", { lookupFn: lookupPublic }), "INVALID_URL");
    await rejectsWithCode(() => assertSafeWebhookUrl("   ", { lookupFn: lookupPublic }), "INVALID_URL");
    await rejectsWithCode(() => assertSafeWebhookUrl("not-a-url", { lookupFn: lookupPublic }), "INVALID_URL");
    await rejectsWithCode(() => assertSafeWebhookUrl(null, { lookupFn: lookupPublic }), "INVALID_URL");
    await rejectsWithCode(() => assertSafeWebhookUrl(12345, { lookupFn: lookupPublic }), "INVALID_URL");
  });

  it("blocks non-http/https protocols", async () => {
    for (const raw of ["file:///etc/passwd", "ftp://example.com/x", "gopher://example.com", "javascript:alert(1)"]) {
      await rejectsWithCode(() => assertSafeWebhookUrl(raw, { lookupFn: lookupPublic }), "SSRF_BLOCKED");
    }
  });

  it("blocks URLs with embedded credentials", async () => {
    await rejectsWithCode(
      () => assertSafeWebhookUrl("https://user:pass@hooks.example.com/hook", { lookupFn: lookupPublic }),
      "SSRF_BLOCKED"
    );
  });

  it("blocks forbidden hostnames (localhost variants, .local, .internal, metadata, 0.0.0.0)", async () => {
    const hosts = [
      "http://localhost/hook", "http://api.localhost/hook", "http://printer.local/hook",
      "http://db.internal/hook", "http://metadata.google.internal/computeMetadata/v1/",
      "http://0.0.0.0/hook", "https://LOCALHOST/hook"
    ];
    for (const raw of hosts) {
      await rejectsWithCode(() => assertSafeWebhookUrl(raw, { lookupFn: lookupPublic }), "SSRF_BLOCKED");
    }
  });

  it("blocks private/reserved IPv4 literals", async () => {
    const hosts = [
      "http://127.0.0.1/webhook", "https://10.0.0.1/webhook", "http://192.168.1.1/webhook",
      "http://172.16.5.1/webhook", "http://169.254.169.254/latest/meta-data/",
      "http://100.64.0.1/webhook", "http://0.0.0.0/webhook"
    ];
    for (const raw of hosts) {
      await rejectsWithCode(() => assertSafeWebhookUrl(raw, { lookupFn: lookupPublic }), "SSRF_BLOCKED");
    }
  });

  it("allows public IPv4 literals and returns metadata", async () => {
    const result = await assertSafeWebhookUrl("https://1.1.1.1/hook", { lookupFn: lookupPublic });
    assert.equal(result.hostname, "1.1.1.1");
    assert.deepEqual(result.resolvedIps, ["1.1.1.1"]);
    assert.ok(result.url.startsWith("https://1.1.1.1"));
  });

  it("blocks private/reserved IPv6 literals (including bracketed and mapped forms)", async () => {
    const hosts = [
      "http://[::1]/hook", "http://[::]/hook", "http://[fe80::1]/hook", "http://[fc00::1]/hook",
      "http://[fd12::1]/hook", "http://[ff02::1]/hook", "http://[2001:db8::1]/hook",
      "http://[::ffff:127.0.0.1]/hook", "http://[::ffff:10.0.0.1]/hook",
      "http://[::ffff:7f00:1]/hook", "http://[::ffff:0a00:0001]/hook"
    ];
    for (const raw of hosts) {
      await rejectsWithCode(() => assertSafeWebhookUrl(raw, { lookupFn: lookupPublic }), "SSRF_BLOCKED");
    }
  });

  it("allows public IPv6 literals", async () => {
    const result = await assertSafeWebhookUrl("http://[2606:4700:4700::1111]/hook", { lookupFn: lookupPublic });
    assert.equal(result.hostname, "2606:4700:4700::1111");
    assert.deepEqual(result.resolvedIps, ["2606:4700:4700::1111"]);
  });

  it("blocks DNS rebinding: public-looking host resolving to a private IP", async () => {
    const lookupFn = makeLookup({ "rebind.example.com": ["10.9.8.7"] });
    await rejectsWithCode(
      () => assertSafeWebhookUrl("https://rebind.example.com/hook", { lookupFn }),
      "SSRF_BLOCKED"
    );
  });

  it("blocks when ANY of multiple resolved IPs is private", async () => {
    const lookupFn = makeLookup({ "mixed.example.com": ["93.184.216.34", "192.168.0.9"] });
    await rejectsWithCode(
      () => assertSafeWebhookUrl("https://mixed.example.com/hook", { lookupFn }),
      "SSRF_BLOCKED"
    );
  });

  it("blocks empty DNS resolution and lookup failures (fail-closed)", async () => {
    await rejectsWithCode(
      () => assertSafeWebhookUrl("https://empty.example.com/hook", { lookupFn: makeLookup({ "empty.example.com": [] }) }),
      "SSRF_BLOCKED"
    );
    await rejectsWithCode(
      () => assertSafeWebhookUrl("https://nx.example.com/hook", { lookupFn: makeLookup({}) }),
      "SSRF_BLOCKED"
    );
  });

  it("allows public DNS resolution and returns resolvedIps", async () => {
    const lookupFn = makeLookup({ "hooks.example.com": ["93.184.216.34", "2606:4700:4700::1111"] });
    const result = await assertSafeWebhookUrl("https://hooks.example.com/hook", { lookupFn });
    assert.equal(result.hostname, "hooks.example.com");
    assert.deepEqual(result.resolvedIps, ["93.184.216.34", "2606:4700:4700::1111"]);
    assert.ok(result.url === "https://hooks.example.com/hook");
  });

  it("blocks obfuscated numeric hosts (decimal IP shorthand)", async () => {
    // WHATWG URL normalizes http://2130706433 to 127.0.0.1.
    await rejectsWithCode(() => assertSafeWebhookUrl("http://2130706433/hook", { lookupFn: lookupPublic }), "SSRF_BLOCKED");
  });
});

// ---------------------------------------------------------------------------

describe("auditWebhookConfig (static)", () => {
  it("gives a fully hardened configuration a clean grade A", () => {
    const result = auditWebhookConfig(makeHardenedConfig());
    assert.equal(result.mode, "config");
    assert.equal(result.targetUrl, "https://hooks.example.com/handle");
    assert.deepEqual(result.findings, []);
    assert.equal(result.reliabilityScore, 100);
    assert.equal(result.scoreMax, 100);
    assert.equal(result.grade, "A");
    assert.equal(result.recommendedSolution, undefined);
  });

  it("flags all seven gaps in a weak configuration with grade F", () => {
    const result = auditWebhookConfig(makeWeakConfig());
    const ids = result.findings.map((f) => f.id);
    for (const expected of STATIC_FINDING_IDS) {
      assert.ok(ids.includes(expected), `expected finding ${expected}, got [${ids.join(", ")}]`);
    }
    assert.equal(result.reliabilityScore, 0);
    assert.equal(result.grade, "F");
    assert.equal(result.recommendedSolution.product, "Webhook DLQ Shield");
    assert.equal(result.recommendedSolution.priceUsd, 99);
    assert.equal(result.recommendedSolution.url, "https://pablian.gumroad.com/l/dtczmd");
    assert.ok(result.recommendedSolution.reason.length > 20);
    assert.ok(result.remediationSummary.includes("CRITICAL"));
  });

  it("redacts hardcoded secrets in finding output", () => {
    const secret1 = "sk" + "-live-abc123def456ghi789jkl";
    const secret2 = "whsec_abc123def456ghi789";
    const result = auditWebhookConfig({
      url: "https://hooks.example.com/handle",
      signature: { enabled: true, algo: "sha256" },
      idempotency: { enabled: true },
      dlq: { enabled: true, queue: "dlq" },
      retryPolicy: { type: "exponential", maxAttempts: 3 },
      timeoutMs: 8000,
      headers: {
        "Authorization": `Bearer ${secret1}`,
        "x-api-key": secret2
      }
    });
    const finding = result.findings.find((f) => f.id === "hardcoded_secret");
    assert.ok(finding, "expected a hardcoded_secret finding");
    assert.equal(finding.severity, "critical");
    assert.equal(finding.deduction, 25);
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes(secret1), "raw secret 1 leaked into output");
    assert.ok(!serialized.includes(secret2), "raw secret 2 leaked into output");
    assert.ok(serialized.includes("REDACTED"), "expected a redaction marker");
    assert.ok(serialized.includes("headers.Authorization"), "expected evidence path");
  });

  it("treats weak HMAC algorithms (md5/sha1) as missing signature verification", () => {
    const md5 = auditWebhookConfig(makeHardenedConfig({ signature: { enabled: true, algo: "md5", secret: "abc" } }));
    assert.ok(md5.findings.some((f) => f.id === "missing_hmac_signature"));
    const sha1 = auditWebhookConfig(makeHardenedConfig({ signature: "sha1" }));
    assert.ok(sha1.findings.some((f) => f.id === "missing_hmac_signature"));
    const ok = auditWebhookConfig(makeHardenedConfig({ signature: { enabled: true, algo: "sha256", secret: "abc" } }));
    assert.ok(!ok.findings.some((f) => f.id === "missing_hmac_signature"));
  });

  it("enforces the timeout sanity window (missing, <500, >15000)", () => {
    const missing = auditWebhookConfig(makeHardenedConfig({ timeoutMs: undefined }));
    assert.ok(missing.findings.some((f) => f.id === "unsafe_timeout"));
    const tooShort = auditWebhookConfig(makeHardenedConfig({ timeoutMs: 400 }));
    assert.ok(tooShort.findings.some((f) => f.id === "unsafe_timeout"));
    const tooLong = auditWebhookConfig(makeHardenedConfig({ timeoutMs: 15001 }));
    assert.ok(tooLong.findings.some((f) => f.id === "unsafe_timeout"));
    const okLow = auditWebhookConfig(makeHardenedConfig({ timeoutMs: 500 }));
    assert.ok(!okLow.findings.some((f) => f.id === "unsafe_timeout"));
    const okHigh = auditWebhookConfig(makeHardenedConfig({ timeoutMs: 15000 }));
    assert.ok(!okHigh.findings.some((f) => f.id === "unsafe_timeout"));
  });

  it("flags tls:false and http:// URLs as non_https_endpoint", () => {
    const httpUrl = auditWebhookConfig(makeHardenedConfig({ url: "http://hooks.example.com/handle" }));
    assert.ok(httpUrl.findings.some((f) => f.id === "non_https_endpoint" && f.severity === "critical"));
    const tlsOff = auditWebhookConfig(makeHardenedConfig({ url: "https://hooks.example.com/handle", tls: false }));
    assert.ok(tlsOff.findings.some((f) => f.id === "non_https_endpoint"));
    const httpsUrl = auditWebhookConfig(makeHardenedConfig());
    assert.ok(!httpsUrl.findings.some((f) => f.id === "non_https_endpoint"));
  });

  it("rejects invalid config input and accepts JSON strings equivalently", () => {
    assert.throws(() => auditWebhookConfig("not-json{{"), (e) => e.code === "INVALID_CONFIG");
    assert.throws(() => auditWebhookConfig(null), (e) => e.code === "INVALID_CONFIG");
    assert.throws(() => auditWebhookConfig(42), (e) => e.code === "INVALID_CONFIG");
    assert.throws(() => auditWebhookConfig("[1,2,3]"), (e) => e.code === "INVALID_CONFIG");

    const fromString = auditWebhookConfig(JSON.stringify(makeWeakConfig()));
    const fromObject = auditWebhookConfig(makeWeakConfig());
    assert.deepEqual(fromString.findings.map((f) => f.id).sort(), fromObject.findings.map((f) => f.id).sort());
  });
});

// ---------------------------------------------------------------------------

describe("auditWebhookEndpoint (live probe, mocked)", () => {
  it("runs the SSRF gate before any network access", async () => {
    const spy = makeFetchSpy(() => mockResponse(200));
    await rejectsWithCode(
      () => auditWebhookEndpoint({ url: "http://127.0.0.1:8443/hook" }, { fetchFn: spy.fetchFn, lookupFn: lookupPublic }),
      "SSRF_BLOCKED"
    );
    assert.equal(spy.calls.length, 0, "fetch must not be called for blocked targets");
  });

  it("treats a 401 HEAD probe on hardened https endpoint as grade A", async () => {
    const spy = makeFetchSpy(() => mockResponse(401, {
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff"
    }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", probeMethod: "HEAD" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    const ids = result.findings.map((f) => f.id);
    for (const forbidden of ["http_no_tls", "unsigned_post_accepted", "server_error_5xx", "missing_hsts", "missing_nosniff", "server_header_leak"]) {
      assert.ok(!ids.includes(forbidden), `unexpected finding ${forbidden}`);
    }
    assert.equal(result.reliabilityScore, 100);
    assert.equal(result.grade, "A");
    assert.equal(result.recommendedSolution, undefined);
    assert.equal(result.probe.status, 401);
    assert.equal(result.probe.method, "HEAD");
    assert.deepEqual(result.probe.resolvedIps, [PUBLIC_IPV4]);
  });

  it("flags unsigned dry-run POST acceptance (HTTP 200) as critical with cross-sell", async () => {
    const spy = makeFetchSpy(() => mockResponse(200, {
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff"
    }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", dryRunPost: true },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    const finding = result.findings.find((f) => f.id === "unsigned_post_accepted");
    assert.ok(finding, "expected unsigned_post_accepted");
    assert.equal(finding.severity, "critical");
    assert.equal(finding.deduction, 25);
    assert.equal(result.probe.method, "POST");
    assert.equal(result.recommendedSolution.product, "Webhook DLQ Shield");
  });

  it("sends the exact dry-run POST contract (method, body, headers)", async () => {
    const spy = makeFetchSpy(() => mockResponse(401, { "x-content-type-options": "nosniff" }));
    await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", dryRunPost: true },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    assert.equal(spy.calls.length, 1);
    const { options } = spy.calls[0];
    assert.equal(options.method, "POST");
    assert.deepEqual(JSON.parse(options.body), { event: "webhook.audit.ping", dryRun: true });
    assert.equal(options.headers["content-type"], "application/json");
    assert.equal(options.headers["x-webhook-audit-dry-run"], "true");
    assert.equal(options.headers["idempotency-key"], "audit-dry-run-0001");
    assert.equal(options.headers["user-agent"], "mcp-webhook-endpoint-auditor/1.0");
    assert.equal(options.redirect, "manual");
    assert.ok(options.signal instanceof AbortSignal);
  });

  it("does not flag unsigned_post_accepted for a plain 2xx HEAD", async () => {
    const spy = makeFetchSpy(() => mockResponse(200, { "x-content-type-options": "nosniff", "strict-transport-security": "max-age=60" }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", probeMethod: "HEAD" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(!result.findings.some((f) => f.id === "unsigned_post_accepted"));
    assert.equal(result.probe.method, "HEAD");
  });

  it("flags 5xx responses as server_error_5xx (without a rate-limit finding)", async () => {
    const spy = makeFetchSpy(() => mockResponse(500, { "x-content-type-options": "nosniff" }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(result.findings.some((f) => f.id === "server_error_5xx" && f.deduction === 20));
    assert.ok(!result.findings.some((f) => f.id === "rate_limit_missing_retry_after"));
    assert.ok(result.reliabilityScore <= 80);
  });

  it("flags 3xx redirects as redirect_hazard", async () => {
    const spy = makeFetchSpy(() => mockResponse(302, { location: "https://elsewhere.example.com/hook", "x-content-type-options": "nosniff" }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(result.findings.some((f) => f.id === "redirect_hazard" && f.deduction === 10));
  });

  it("flags elevated latency (>800ms) and high latency (>2000ms) distinctly", async () => {
    let clock = 0;
    const elevated = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: makeFetchSpy(() => mockResponse(200, { "x-content-type-options": "nosniff" })).fetchFn, lookupFn: lookupPublic, nowFn: () => (clock += 850) }
    );
    assert.ok(elevated.findings.some((f) => f.id === "elevated_latency" && f.deduction === 8));
    assert.ok(!elevated.findings.some((f) => f.id === "high_latency"));

    clock = 0;
    const high = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: makeFetchSpy(() => mockResponse(200, { "x-content-type-options": "nosniff" })).fetchFn, lookupFn: lookupPublic, nowFn: () => (clock += 2100) }
    );
    assert.ok(high.findings.some((f) => f.id === "high_latency" && f.deduction === 15));
    assert.ok(!high.findings.some((f) => f.id === "elevated_latency"));
  });

  it("flags 429/503 without Retry-After, and stays quiet when Retry-After exists", async () => {
    const r429 = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: makeFetchSpy(() => mockResponse(429)).fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(r429.findings.some((f) => f.id === "rate_limit_missing_retry_after" && f.deduction === 8));

    const r503withRetryAfter = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: makeFetchSpy(() => mockResponse(503, { "retry-after": "30" })).fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(!r503withRetryAfter.findings.some((f) => f.id === "rate_limit_missing_retry_after"));
  });

  it("survives network timeouts and returns a structured unreachable result", async () => {
    const timeoutError = Object.assign(new Error("The operation was aborted due to timeout"), { name: "TimeoutError" });
    const spy = makeFetchSpy(() => { throw timeoutError; });
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", timeoutMs: 1000 },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    const finding = result.findings.find((f) => f.id === "endpoint_unreachable");
    assert.ok(finding, "expected endpoint_unreachable");
    assert.equal(finding.severity, "high");
    assert.equal(finding.deduction, 20);
    assert.equal(result.probe.status, null);
    assert.ok(result.probe.error.includes("TimeoutError"));
    assert.equal(result.mode, "endpoint");
    assert.equal(result.targetUrl, "https://hooks.example.com/handle");
    assert.ok(result.reliabilityScore < 100);
  });

  it("flags plain-HTTP targets as http_no_tls", async () => {
    const spy = makeFetchSpy(() => mockResponse(200, { "x-content-type-options": "nosniff" }));
    const result = await auditWebhookEndpoint(
      { url: "http://93.184.216.34/hook" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    assert.ok(result.findings.some((f) => f.id === "http_no_tls" && f.severity === "critical"));
    assert.ok(!result.findings.some((f) => f.id === "missing_hsts"), "HSTS check only applies to HTTPS");
  });

  it("detects missing security headers and server version leaks", async () => {
    const spy = makeFetchSpy(() => mockResponse(401, { server: "nginx/1.24.0", "x-powered-by": "Express/4.18.2" }));
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle" },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    const ids = result.findings.map((f) => f.id);
    assert.ok(ids.includes("missing_hsts"));
    assert.ok(ids.includes("missing_nosniff"));
    assert.ok(ids.includes("server_header_leak"));
  });

  it("merges optional config findings into the probe audit without duplicates", async () => {
    const spy = makeFetchSpy(() => mockResponse(401, {
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff"
    }));
    const config = makeHardenedConfig();
    delete config.dlq; // exactly one reliability gap from the config side
    const result = await auditWebhookEndpoint(
      { url: "https://hooks.example.com/handle", config },
      { fetchFn: spy.fetchFn, lookupFn: lookupPublic }
    );
    const dlqFindings = result.findings.filter((f) => f.id === "missing_dlq");
    assert.equal(dlqFindings.length, 1, "missing_dlq should appear exactly once");
    const ids = result.findings.map((f) => f.id);
    assert.ok(ids.includes("missing_hmac_signature") === false, "hardened config parts must not add findings");
    assert.ok(result.reliabilityScore < 100);
    assert.ok(result.recommendedSolution);
  });

  it("clamps timeoutMs into the 1000-10000 window", () => {
    assert.equal(clampTimeoutMs(50), 1000);
    assert.equal(clampTimeoutMs(999), 1000);
    assert.equal(clampTimeoutMs(5000), 5000);
    assert.equal(clampTimeoutMs(99999), 10000);
    assert.equal(clampTimeoutMs(Number.NaN), 5000);
  });
});

// ---------------------------------------------------------------------------

describe("billing + MCP server construction", () => {
  it("billAndReturn returns the result unchanged when PPE is disabled", async () => {
    const marker = { ok: true };
    const returned = await billAndReturn("webhook-endpoint-audit", marker);
    assert.equal(returned, marker);
  });

  it("createMcpServer registers both audit tools", () => {
    const server = createMcpServer({});
    assert.ok(server, "expected an MCP server instance");
  });
});

// ---------------------------------------------------------------------------

describe("Standby HTTP server (MCP over Streamable HTTP, E2E)", () => {
  let server;
  let port;
  const spy = makeFetchSpy(() => mockResponse(200));

  before(async () => {
    server = createHttpServer({ fetchFn: spy.fetchFn, lookupFn: lookupPublic });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    port = server.address().port;
  });

  after(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  });

  const rpc = (method, params, id = 1) => ({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });

  async function postMcp(payload) {
    return fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream"
      },
      body: JSON.stringify(payload)
    });
  }

  async function callTool(name, args, id = 2) {
    const response = await postMcp(rpc("tools/call", { name, arguments: args }, id));
    assert.equal(response.status, 200);
    return response.json();
  }

  it("serves GET /health with 200 {status:ok}", async () => {
    const response = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: "ok" });
  });

  it("returns 404 for unknown paths", async () => {
    assert.equal((await fetch(`http://127.0.0.1:${port}/`)).status, 404);
    assert.equal((await fetch(`http://127.0.0.1:${port}/random`, { method: "POST", body: "x" })).status, 404);
  });

  it("returns 405 for non-POST /mcp", async () => {
    const response = await fetch(`http://127.0.0.1:${port}/mcp`);
    assert.equal(response.status, 405);
    assert.equal(response.headers.get("allow"), "POST");
    assert.equal((await fetch(`http://127.0.0.1:${port}/mcp`, { method: "DELETE" })).status, 405);
  });

  it("lists both audit tools over MCP", async () => {
    const response = await postMcp(rpc("tools/list"));
    assert.equal(response.status, 200);
    const body = await response.json();
    const names = body.result.tools.map((tool) => tool.name);
    assert.ok(names.includes("audit_webhook_config"));
    assert.ok(names.includes("audit_webhook_endpoint"));
  });

  it("calls audit_webhook_config over MCP and returns scored findings", async () => {
    const body = await callTool("audit_webhook_config", { config: makeWeakConfig() });
    assert.ok(!body.error, `unexpected JSON-RPC error: ${JSON.stringify(body.error)}`);
    assert.ok(!body.result.isError);
    const audit = JSON.parse(body.result.content[0].text);
    assert.equal(audit.mode, "config");
    assert.equal(audit.grade, "F");
    const ids = audit.findings.map((f) => f.id);
    for (const expected of STATIC_FINDING_IDS) {
      assert.ok(ids.includes(expected), `missing ${expected}`);
    }
  });

  it("blocks SSRF targets through MCP with an isError result and zero fetches", async () => {
    const callsBefore = spy.calls.length;
    const body = await callTool("audit_webhook_endpoint", { url: "http://169.254.169.254/latest/meta-data/" }, 3);
    assert.ok(body.result.isError, "expected isError result");
    assert.ok(body.result.content[0].text.includes("SSRF_BLOCKED"));
    assert.equal(spy.calls.length, callsBefore, "no fetch may happen for SSRF-blocked targets");
  });

  it("calls audit_webhook_endpoint over MCP with mocked network", async () => {
    spy.handler = () => mockResponse(200);
    const body = await callTool(
      "audit_webhook_endpoint",
      { url: "https://hooks.example.com/handle", dryRunPost: true, timeoutMs: 4000 },
      4
    );
    assert.ok(!body.error);
    const audit = JSON.parse(body.result.content[0].text);
    assert.equal(audit.mode, "endpoint");
    assert.ok(audit.findings.some((f) => f.id === "unsigned_post_accepted"));
    assert.equal(audit.recommendedSolution.product, "Webhook DLQ Shield");
    assert.ok(spy.calls.at(-1).url === "https://hooks.example.com/handle");
  });

  it("returns 400 for invalid JSON bodies", async () => {
    const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{definitely not json"
    });
    assert.equal(response.status, 400);
  });

  it("returns 413 for bodies over the 128KB cap", async () => {
    const bigBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/list",
      pad: "x".repeat(150 * 1024)
    });
    const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: bigBody
    });
    assert.equal(response.status, 413);
  });
});
