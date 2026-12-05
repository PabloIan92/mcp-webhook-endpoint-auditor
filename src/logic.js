// Webhook configuration and endpoint audit engine.
// Pure, dependency-injectable logic: all network access goes through
// assertSafeWebhookUrl() (SSRF gate) and a fetchFn that can be mocked in tests.

import { assertSafeWebhookUrl } from "./ssrf.js";

export const WEBHOOK_DLQ_SHIELD = Object.freeze({
  product: "Webhook DLQ Shield",
  priceUsd: 99,
  url: "https://pablian.gumroad.com/l/dtczmd"
});

const FINDING_CATALOG = Object.freeze({
  // --- static configuration findings ---
  non_https_endpoint: {
    severity: "critical",
    deduction: 25,
    title: "Endpoint is not served over HTTPS",
    remediation: "Serve the webhook over HTTPS with a valid certificate and redirect plain HTTP to https://."
  },
  missing_hmac_signature: {
    severity: "high",
    deduction: 20,
    title: "HMAC signature verification missing or weak",
    remediation: "Verify an HMAC signature (HMAC-SHA256 or stronger) over the raw body with a server-side secret; avoid md5/sha1."
  },
  missing_idempotency: {
    severity: "high",
    deduction: 15,
    title: "No idempotency / deduplication configured",
    remediation: "Accept and persist an idempotency key per event so replays and duplicate deliveries are safely ignored."
  },
  missing_dlq: {
    severity: "high",
    deduction: 20,
    title: "No dead-letter queue configured",
    remediation: "Route failed deliveries to a dead-letter queue with replay support instead of silently dropping them."
  },
  weak_retry_policy: {
    severity: "medium",
    deduction: 10,
    title: "Weak or missing retry policy",
    remediation: "Configure retries with exponential backoff (plus jitter) and a bounded maximum attempt count."
  },
  unsafe_timeout: {
    severity: "medium",
    deduction: 10,
    title: "Unsafe handler timeout",
    remediation: "Set timeoutMs between 500 and 15000 so slow consumers cannot pin delivery workers or truncate processing."
  },
  hardcoded_secret: {
    severity: "critical",
    deduction: 25,
    title: "Hardcoded secret detected in configuration",
    remediation: "Move secrets to environment variables or a secret manager and rotate every exposed value immediately."
  },

  // --- live probe findings ---
  http_no_tls: {
    severity: "critical",
    deduction: 25,
    title: "Live probe reached a non-TLS endpoint",
    remediation: "Enable TLS on the public webhook endpoint and update all producer URLs to https://."
  },
  redirect_hazard: {
    severity: "medium",
    deduction: 10,
    title: "Endpoint redirects",
    remediation: "Handle webhooks directly at the configured URL; redirects break signature binding and can leak payloads."
  },
  unsigned_post_accepted: {
    severity: "critical",
    deduction: 25,
    title: "Unsigned POST accepted",
    remediation: "Reject requests without a valid signature (401/403) — the endpoint accepted an unsigned dry-run POST."
  },
  server_error_5xx: {
    severity: "high",
    deduction: 20,
    title: "Server error on probe",
    remediation: "Harden the handler so harmless probes and malformed deliveries never produce 5xx; add DLQ + retries."
  },
  high_latency: {
    severity: "high",
    deduction: 15,
    title: "High response latency (>2000ms)",
    remediation: "Acknowledge webhooks fast (enqueue-and-return) instead of processing them inline."
  },
  elevated_latency: {
    severity: "medium",
    deduction: 8,
    title: "Elevated response latency (>800ms)",
    remediation: "Move slow work off the request path; target sub-800ms acknowledgement."
  },
  missing_hsts: {
    severity: "low",
    deduction: 5,
    title: "Missing Strict-Transport-Security",
    remediation: "Send Strict-Transport-Security with max-age >= 31536000 on all HTTPS responses."
  },
  missing_nosniff: {
    severity: "low",
    deduction: 5,
    title: "Missing X-Content-Type-Options: nosniff",
    remediation: "Send X-Content-Type-Options: nosniff on every response."
  },
  server_header_leak: {
    severity: "low",
    deduction: 3,
    title: "Version leak in Server / X-Powered-By",
    remediation: "Strip version numbers from Server and X-Powered-By response headers."
  },
  rate_limit_missing_retry_after: {
    severity: "medium",
    deduction: 8,
    title: "429/503 without Retry-After",
    remediation: "Return a Retry-After header on 429/503 so well-behaved senders can back off correctly."
  },
  endpoint_unreachable: {
    severity: "high",
    deduction: 20,
    title: "Probe failed (network error or timeout)",
    remediation: "Ensure the endpoint is publicly reachable and answers within the timeout window."
  }
});

// Findings that represent broken delivery reliability (not just hygiene).
const RELIABILITY_GAP_IDS = new Set([
  "non_https_endpoint",
  "missing_hmac_signature",
  "missing_idempotency",
  "missing_dlq",
  "weak_retry_policy",
  "unsigned_post_accepted",
  "server_error_5xx",
  "endpoint_unreachable",
  "rate_limit_missing_retry_after",
  "http_no_tls"
]);

const WEAK_HMAC_ALGOS = new Set(["md5", "sha1", "sha", "none", "plaintext"]);
const VERSION_RE = /\d+\.\d+/;

const CONFIG_LIMITATIONS = Object.freeze([
  "Static analysis only — no network requests are made by this audit.",
  "Secret detection relies on common key names and token patterns; obfuscated or custom-named secrets can be missed.",
  "Scoring is heuristic; treat findings as prioritized guidance, not a formal compliance attestation."
]);

const ENDPOINT_LIMITATIONS = Object.freeze([
  "Probe is non-destructive: HEAD/OPTIONS, or a single dry-run POST carrying no side-effect payload.",
  "DNS is resolved for SSRF validation, but the runtime performs the actual connection; TOCTOU DNS rebinding is mitigated, not eliminated.",
  "Latency is measured from the Actor's network region and may differ from your production vantage point.",
  "TLS certificate chain, expiry, and revocation are not deeply validated — only scheme and response header signals are evaluated."
]);

function makeFinding(id, message) {
  const def = FINDING_CATALOG[id];
  return {
    id,
    severity: def.severity,
    deduction: def.deduction,
    title: def.title,
    message,
    remediation: def.remediation
  };
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

export function clampTimeoutMs(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return 5000;
  return clamp(Math.round(num), 1000, 10000);
}

// ---------------------------------------------------------------------------
// Secret detection (redacted evidence only — raw secrets never leave the audit)
// ---------------------------------------------------------------------------

const SECRET_VALUE_PATTERNS = [
  { kind: "API key (sk-…)", regex: /\bsk-[A-Za-z0-9_-]{8,}/ },
  { kind: "webhook signing secret (whsec_…)", regex: /\bwhsec_[A-Za-z0-9]{8,}/ },
  { kind: "GitHub token (ghp_/gho_/ghu_/ghs_/ghr_…)", regex: /\bgh[posur]_[A-Za-z0-9]{16,}/ },
  { kind: "Bearer token", regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{8,}/i },
  { kind: "private key block", regex: /BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE KEY/ }
];

const SECRET_KEY_RE =
  /(^|[-_.])(api[-_]?key|apikey|secret|token|password|passwd|credentials?|authorization|auth)([-_.]|$)|^(authorization|x-api-key|x-auth-token|private[-_]?key)$/i;

const PLACEHOLDER_RE =
  /^\$\{[^}]*\}$|^\{\{[^}]*\}\}$|^<[^>]*>$|^\$[A-Z0-9_]+$|^process\.env\.[A-Z0-9_]+$|^env:[A-Z0-9_]+$|^your[-_\s]/i;

export function redactSecret(value) {
  const raw = String(value ?? "").trim();
  if (raw === "") return "(empty)";
  if (raw.length <= 8) return "***REDACTED***";
  return `${raw.slice(0, 4)}…***REDACTED*** (${raw.length} chars)`;
}

function collectSecretEvidence(node, path, out) {
  if (Array.isArray(node)) {
    node.forEach((item, index) => collectSecretEvidence(item, `${path}[${index}]`, out));
    return;
  }
  if (node === null || node === undefined || typeof node !== "object") {
    if (typeof node === "string") {
      for (const { kind, regex } of SECRET_VALUE_PATTERNS) {
        const match = node.match(regex);
        if (match) {
          out.push({ path: path || "(root)", kind, redacted: redactSecret(match[0]) });
          return;
        }
      }
    }
    return;
  }
  for (const [key, value] of Object.entries(node)) {
    const childPath = path ? `${path}.${key}` : key;
    if (
      typeof value === "string" &&
      SECRET_KEY_RE.test(key) &&
      value.trim().length >= 6 &&
      !PLACEHOLDER_RE.test(value.trim())
    ) {
      out.push({ path: childPath, kind: "credential field", redacted: redactSecret(value) });
      continue;
    }
    collectSecretEvidence(value, childPath, out);
  }
}

// ---------------------------------------------------------------------------
// Config parsing + individual checks
// ---------------------------------------------------------------------------

function parseConfigInput(configInput) {
  if (typeof configInput === "string") {
    try {
      const parsed = JSON.parse(configInput);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("top-level JSON value must be an object");
      }
      return parsed;
    } catch (error) {
      const wrapped = new Error(`Invalid webhook config: expected a JSON object (${error.message}).`);
      wrapped.code = "INVALID_CONFIG";
      throw wrapped;
    }
  }
  if (!configInput || typeof configInput !== "object" || Array.isArray(configInput)) {
    const error = new Error("Invalid webhook config: expected an object or a JSON string.");
    error.code = "INVALID_CONFIG";
    throw error;
  }
  return configInput;
}

function evaluateSignature(config) {
  const sig = config.signature ?? config.hmac ?? config.signatureVerification ?? null;

  if (sig === true) return { ok: true, weak: false };
  if (sig === false || sig === null || sig === undefined || sig === "") {
    return { ok: false, weak: false };
  }
  if (typeof sig === "string") {
    const algo = sig.trim().toLowerCase();
    const weak = WEAK_HMAC_ALGOS.has(algo);
    return { ok: algo !== "" && !weak, weak };
  }
  if (typeof sig !== "object") return { ok: false, weak: false };

  const enabled = sig.enabled !== false;
  const hasContent = Boolean(
    sig.secret || sig.secretRef || sig.secretEnv || sig.header || sig.headerName || sig.algo || sig.algorithm
  );
  const algo = String(sig.algo ?? sig.algorithm ?? sig.hash ?? "sha256").trim().toLowerCase();
  const weak = WEAK_HMAC_ALGOS.has(algo);
  return { ok: enabled && hasContent && !weak, weak };
}

function evaluateIdempotency(config) {
  const raw = config.idempotency ?? config.deduplication ?? null;
  if (raw === true) return true;
  if (raw === false || raw === null || raw === undefined || raw === "") return false;
  if (typeof raw === "string") return raw.trim().length > 0;
  if (typeof raw === "object") {
    if (raw.enabled === false) return false;
    return raw.enabled === true ||
      Boolean(raw.header || raw.key || raw.headerName || raw.strategy || raw.windowSeconds);
  }
  return false;
}

function evaluateDlq(config) {
  const raw = config.dlq ?? config.deadLetterQueue ?? null;
  if (raw === true) return true;
  if (raw === false || raw === null || raw === undefined || raw === "") return false;
  if (typeof raw === "string") return raw.trim().length > 0;
  if (typeof raw === "object") {
    if (raw.enabled === false) return false;
    return raw.enabled === true ||
      Boolean(raw.url || raw.queue || raw.topic || raw.table || raw.storage);
  }
  return false;
}

function evaluateRetryPolicy(config) {
  const raw = config.retryPolicy ?? config.retries ?? config.retry ?? null;
  if (raw === true) return true;
  if (raw === false || raw === null || raw === undefined) return false;
  const obj = typeof raw === "string" ? { type: raw } : (typeof raw === "object" ? raw : null);
  if (!obj) return false;
  const backoff = String(obj.type ?? obj.strategy ?? obj.backoff ?? obj.backoffStrategy ?? "").toLowerCase();
  return backoff.includes("exponential") || obj.exponential === true || obj.exponentialBackoff === true;
}

function evaluateTimeout(config) {
  const raw = config.timeoutMs;
  if (raw === undefined || raw === null || raw === "") return { ok: false, value: null };
  const value = Number(raw);
  if (!Number.isFinite(value)) return { ok: false, value: null };
  return { ok: value >= 500 && value <= 15000, value };
}

// ---------------------------------------------------------------------------
// Result assembly
// ---------------------------------------------------------------------------

function buildRecommendedSolution(findings, reliabilityScore) {
  const hasReliabilityGap = findings.some((finding) => RELIABILITY_GAP_IDS.has(finding.id));
  if (reliabilityScore >= 90 && !hasReliabilityGap) return undefined;
  const criticals = findings.filter((finding) => finding.severity === "critical").length;
  return {
    ...WEBHOOK_DLQ_SHIELD,
    reason:
      `Reliability score ${reliabilityScore}/100 with ${criticals} critical issue(s): ` +
      "Webhook DLQ Shield ($99) bundles dead-letter queueing, exponential-backoff retries, " +
      "and idempotency replay so failed webhook deliveries are captured, stored, and replayed instead of lost."
  };
}

function buildAuditResult({ mode, targetUrl, probe, findings, limitations }) {
  const totalDeduction = findings.reduce((sum, finding) => sum + finding.deduction, 0);
  const reliabilityScore = clamp(100 - totalDeduction, 0, 100);
  const grade =
    reliabilityScore >= 90 ? "A" :
    reliabilityScore >= 75 ? "B" :
    reliabilityScore >= 60 ? "C" :
    reliabilityScore >= 40 ? "D" : "F";

  const summary =
    `${mode === "endpoint" ? "Webhook endpoint audit" : "Webhook configuration audit"}: ` +
    `${findings.length} finding(s), reliability score ${reliabilityScore}/100 (grade ${grade}).`;

  const remediationSummary =
    findings.length === 0
      ? "No issues found — webhook reliability posture looks solid."
      : findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}: ${f.remediation}`).join(" | ");

  const result = {
    mode,
    targetUrl
  };

  if (probe !== undefined && probe !== null) {
    result.probe = probe;
  }

  result.reliabilityScore = reliabilityScore;
  result.scoreMax = 100;
  result.grade = grade;
  result.summary = summary;
  result.findings = findings;
  result.remediationSummary = remediationSummary;

  const recommendedSolution = buildRecommendedSolution(findings, reliabilityScore);
  if (recommendedSolution) {
    result.recommendedSolution = recommendedSolution;
  }

  result.limitations = limitations;
  return result;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Static audit of a webhook configuration. Accepts an object or a JSON string
 * with any of: url, method, headers, auth, signature, retryPolicy, dlq,
 * idempotency, timeoutMs, rateLimit, alerting.
 */
export function auditWebhookConfig(configInput) {
  const config = parseConfigInput(configInput);
  const findings = [];

  // 1. HTTPS enforcement
  const rawUrl = typeof config.url === "string" ? config.url.trim() : "";
  const tlsExplicitlyDisabled = config.tls === false;
  let nonHttps = tlsExplicitlyDisabled;
  if (!nonHttps && rawUrl !== "") {
    try {
      nonHttps = new URL(rawUrl).protocol !== "https:";
    } catch {
      nonHttps = false; // malformed URLs are not judged here; the live probe validates URLs
    }
  }
  if (nonHttps) {
    const detail = tlsExplicitlyDisabled && rawUrl === ""
      ? "tls is explicitly set to false."
      : `Endpoint URL ${rawUrl || "(missing)"} does not use https://.`;
    findings.push(makeFinding("non_https_endpoint", detail));
  }

  // 2. HMAC signature verification
  const signature = evaluateSignature(config);
  if (!signature.ok) {
    const detail = signature.weak
      ? "Signature verification is configured with a weak algorithm (md5/sha1 are forgeable); require HMAC-SHA256 or stronger."
      : "No enabled HMAC/signature verification found (looked at signature/hmac: enabled flag, secret, header, algorithm).";
    findings.push(makeFinding("missing_hmac_signature", detail));
  }

  // 3. Idempotency / deduplication
  if (!evaluateIdempotency(config)) {
    findings.push(makeFinding(
      "missing_idempotency",
      "No idempotency key or deduplication strategy configured; duplicate deliveries will be processed twice."
    ));
  }

  // 4. Dead-letter queue
  if (!evaluateDlq(config)) {
    findings.push(makeFinding(
      "missing_dlq",
      "No dead-letter queue configured; deliveries that fail all retries will be silently dropped."
    ));
  }

  // 5. Retry policy with exponential backoff
  if (!evaluateRetryPolicy(config)) {
    findings.push(makeFinding(
      "weak_retry_policy",
      "No retry policy with exponential backoff configured; transient receiver outages will cause permanent delivery loss."
    ));
  }

  // 6. Timeout sanity window
  const timeout = evaluateTimeout(config);
  if (!timeout.ok) {
    const detail = timeout.value === null
      ? "timeoutMs is not configured; an unbounded handler can pin delivery workers indefinitely."
      : timeout.value > 15000
        ? `timeoutMs is ${timeout.value} (>15000); slow consumers will stall the delivery pipeline.`
        : `timeoutMs is ${timeout.value} (<500); legitimate handlers will be killed mid-flight.`;
    findings.push(makeFinding("unsafe_timeout", detail));
  }

  // 7. Hardcoded secrets (redacted evidence)
  const evidence = [];
  collectSecretEvidence(config, "", evidence);
  if (evidence.length > 0) {
    const samples = evidence.slice(0, 5).map((item) => `${item.path} (${item.kind}): ${item.redacted}`).join("; ");
    findings.push(makeFinding(
      "hardcoded_secret",
      `${evidence.length} likely hardcoded secret(s) detected in the webhook configuration, redacted: ${samples}.`
    ));
  }

  return buildAuditResult({
    mode: "config",
    targetUrl: rawUrl === "" ? null : rawUrl,
    probe: null,
    findings,
    limitations: CONFIG_LIMITATIONS
  });
}

function headersToPlainObject(headers) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.forEach === "function") {
    headers.forEach((value, key) => {
      out[String(key).toLowerCase()] = String(value);
    });
    return out;
  }
  for (const [key, value] of Object.entries(headers)) {
    out[key.toLowerCase()] = String(value);
  }
  return out;
}

function evaluateProbeFindings(url, method, status, latencyMs, headers, findings) {
  const isHttps = url.protocol === "https:";
  const isPost = method === "POST";

  if (!isHttps) {
    findings.push(makeFinding(
      "http_no_tls",
      `Probe reached ${url.origin} over plain HTTP — payload integrity and confidentiality are not protected.`
    ));
  }
  if (status >= 300 && status <= 399) {
    findings.push(makeFinding(
      "redirect_hazard",
      `Endpoint responded HTTP ${status}; redirects break signature binding and can leak payloads to third parties.`
    ));
  }
  if (isPost && status >= 200 && status <= 299) {
    findings.push(makeFinding(
      "unsigned_post_accepted",
      `Endpoint accepted an unsigned dry-run POST with HTTP ${status} — signature verification is not enforced.`
    ));
  }
  if (status >= 500 && status <= 599) {
    findings.push(makeFinding("server_error_5xx", `Endpoint returned HTTP ${status} during a harmless probe.`));
  }

  if (latencyMs > 2000) {
    findings.push(makeFinding("high_latency", `Probe took ${latencyMs}ms (>2000ms); slow acknowledgement risks producer timeouts.`));
  } else if (latencyMs > 800) {
    findings.push(makeFinding("elevated_latency", `Probe took ${latencyMs}ms (>800ms); target sub-800ms acknowledgement.`));
  }

  if (isHttps && headers["strict-transport-security"] === undefined) {
    findings.push(makeFinding("missing_hsts", "HTTPS response without a Strict-Transport-Security header."));
  }
  if (String(headers["x-content-type-options"] ?? "").trim().toLowerCase() !== "nosniff") {
    findings.push(makeFinding("missing_nosniff", "Response is missing X-Content-Type-Options: nosniff."));
  }
  const leakyHeaders = ["server", "x-powered-by"].filter((header) => VERSION_RE.test(String(headers[header] ?? "")));
  if (leakyHeaders.length > 0) {
    const detail = leakyHeaders.map((header) => `${header}: ${headers[header]}`).join(", ");
    findings.push(makeFinding("server_header_leak", `Version disclosure in response header(s): ${detail}.`));
  }
  if ((status === 429 || status === 503) && headers["retry-after"] === undefined) {
    findings.push(makeFinding(
      "rate_limit_missing_retry_after",
      `HTTP ${status} without a Retry-After header; senders cannot back off correctly.`
    ));
  }
}

/**
 * SSRF-safe live probe of a webhook endpoint, optionally merged with a static
 * config audit. All network access is injectable via deps (fetchFn, lookupFn,
 * nowFn) for deterministic testing.
 */
export async function auditWebhookEndpoint(options = {}, deps = {}) {
  const safe = await assertSafeWebhookUrl(options.url, { lookupFn: deps.lookupFn });

  const timeoutMs = clampTimeoutMs(options.timeoutMs ?? 5000);
  const requestedMethod = String(options.probeMethod ?? "HEAD").toUpperCase();
  const usePost = options.dryRunPost === true || requestedMethod === "POST";
  const method = usePost ? "POST" : (requestedMethod === "OPTIONS" ? "OPTIONS" : "HEAD");
  const fetchFn = deps.fetchFn ?? globalThis.fetch;
  const nowFn = deps.nowFn ?? (() => Date.now());

  const requestHeaders = { "user-agent": "mcp-webhook-endpoint-auditor/1.0" };
  let requestBody;
  if (usePost) {
    Object.assign(requestHeaders, {
      "content-type": "application/json",
      "x-webhook-audit-dry-run": "true",
      "idempotency-key": "audit-dry-run-0001"
    });
    requestBody = JSON.stringify({ event: "webhook.audit.ping", dryRun: true });
  }

  const probe = {
    method,
    url: safe.url,
    hostname: safe.hostname,
    resolvedIps: safe.resolvedIps,
    dryRun: usePost,
    timeoutMs,
    status: null,
    latencyMs: null,
    responseHeaders: {},
    error: null
  };

  const findings = [];
  const startedAt = nowFn();

  try {
    const response = await fetchFn(safe.url, {
      method,
      headers: requestHeaders,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      ...(requestBody !== undefined ? { body: requestBody } : {})
    });
    probe.latencyMs = Math.max(0, nowFn() - startedAt);
    probe.status = response.status;
    probe.responseHeaders = headersToPlainObject(response.headers);
    evaluateProbeFindings(new URL(safe.url), method, probe.status, probe.latencyMs, probe.responseHeaders, findings);
  } catch (error) {
    probe.latencyMs = Math.max(0, nowFn() - startedAt);
    probe.error = `${error?.name ?? "Error"}: ${error?.message ?? String(error)}`;
    findings.push(makeFinding(
      "endpoint_unreachable",
      `Probe ${method} ${safe.url} failed before a response was received (${probe.error}).`
    ));
  }

  if (options.config !== undefined && options.config !== null) {
    const configAudit = auditWebhookConfig(options.config);
    const seenIds = new Set(findings.map((finding) => finding.id));
    for (const finding of configAudit.findings) {
      if (!seenIds.has(finding.id)) {
        findings.push(finding);
        seenIds.add(finding.id);
      }
    }
  }

  return buildAuditResult({
    mode: "endpoint",
    targetUrl: safe.url,
    probe,
    findings,
    limitations: ENDPOINT_LIMITATIONS
  });
}
