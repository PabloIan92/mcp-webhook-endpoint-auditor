// Apify Standby MCP Actor entrypoint for mcp-webhook-endpoint-auditor.
//
// Two run modes:
//  - Standby (APIFY_META_ORIGIN === "STANDBY" or no direct input): serves the
//    Model Context Protocol over Streamable HTTP at POST /mcp (JSON responses),
//    plus GET /health. Billed via Pay Per Event on every successful tool call.
//  - Direct (Actor input has `url` or `webhookConfig` and origin is not STANDBY):
//    runs a single audit, bills PPE, pushes the result to the default dataset,
//    and exits.

import http from "node:http";
import { pathToFileURL } from "node:url";

import { Actor } from "apify";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

import { auditWebhookConfig, auditWebhookEndpoint } from "./logic.js";

const SERVER_NAME = "mcp-webhook-endpoint-auditor";
const SERVER_VERSION = "1.0.0";
const AUDIT_EVENT_NAME = "webhook-endpoint-audit";
const MAX_BODY_BYTES = 128 * 1024; // 128 KB request body cap
const REQUEST_TIMEOUT_MS = 30_000; // 30s request timeout

function isPayPerEventEnabled() {
  return process.env.APIFY_IS_AT_HOME === "1" || process.env.ACTOR_TEST_PAY_PER_EVENT === "true";
}

/**
 * Charges one Pay Per Event unit when running on the Apify platform (or in
 * PPE test mode), then returns the result unchanged. A failed charge is logged
 * but never discards the client's paid-for audit result.
 */
export async function billAndReturn(eventName, result) {
  if (isPayPerEventEnabled()) {
    try {
      await Actor.charge({ eventName });
    } catch (error) {
      console.error(`[${SERVER_NAME}] Pay-per-event charge failed for "${eventName}":`, error?.message ?? error);
    }
  }
  return result;
}

function errorResult(error) {
  const payload = {
    error: error?.message ?? String(error),
    code: error?.code ?? "AUDIT_ERROR"
  };
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }]
  };
}

function textResult(result) {
  return {
    content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    structuredContent: result
  };
}

/**
 * Builds the MCP server with the two audit tools. `deps` (fetchFn, lookupFn,
 * nowFn) is forwarded to auditWebhookEndpoint so tests can inject mocks.
 */
export function createMcpServer(deps = {}) {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  server.registerTool(
    "audit_webhook_config",
    {
      title: "Audit webhook configuration",
      description:
        "Static audit of a webhook configuration for security and reliability gaps: HTTPS enforcement, HMAC signature " +
        "verification (weak-algo detection), idempotency, dead-letter queue, exponential retry policy, timeout window, " +
        "and hardcoded secrets (redacted). Returns findings, reliability score 0-100, grade, and remediation.",
      inputSchema: {
        config: z
          .union([z.string(), z.record(z.string(), z.unknown())])
          .describe("Webhook configuration object or JSON string (url, tls, signature, idempotency, dlq, retryPolicy, timeoutMs, headers, auth).")
      }
    },
    async ({ config }) => {
      try {
        const result = await billAndReturn(AUDIT_EVENT_NAME, auditWebhookConfig(config));
        return textResult(result);
      } catch (error) {
        return errorResult(error);
      }
    }
  );

  server.registerTool(
    "audit_webhook_endpoint",
    {
      title: "Audit live webhook endpoint",
      description:
        "SSRF-safe live probe of a webhook endpoint: blocks private/reserved targets, then checks TLS, redirects, " +
        "unsigned POST acceptance, 5xx, latency, HSTS/nosniff/version-leak headers, and 429/503 Retry-After. " +
        "Optionally merges a static config audit. Returns findings, score, grade, and remediation.",
      inputSchema: {
        url: z.string().min(1).describe("Public http(s) webhook endpoint URL to probe (SSRF-protected)."),
        probeMethod: z.enum(["HEAD", "OPTIONS", "POST"]).optional()
          .describe("Probe method (default HEAD; POST sends the dry-run payload)."),
        dryRunPost: z.boolean().optional()
          .describe("Send a harmless unsigned JSON dry-run POST to test signature enforcement (default false)."),
        timeoutMs: z.number().int().min(1000).max(10000).optional()
          .describe("Probe timeout in milliseconds, clamped to 1000-10000 (default 5000)."),
        config: z.union([z.string(), z.record(z.string(), z.unknown())]).optional()
          .describe("Optional webhook configuration to merge into the audit.")
      }
    },
    async ({ url, probeMethod, dryRunPost, timeoutMs, config }) => {
      try {
        const result = await billAndReturn(
          AUDIT_EVENT_NAME,
          await auditWebhookEndpoint({ url, probeMethod, dryRunPost, timeoutMs, config }, deps)
        );
        return textResult(result);
      } catch (error) {
        return errorResult(error);
      }
    }
  );

  return server;
}

function respondJson(res, statusCode, payload, extraHeaders = {}) {
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), { code: "BODY_TOO_LARGE" }));
        req.removeAllListeners("data");
        req.removeAllListeners("end");
        req.on("error", () => {});
        req.resume(); // drain the socket; the response has already been decided
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", (error) => reject(error));
  });
}

async function handleRequest(req, res, deps) {
  const pathname = new URL(req.url ?? "/", "http://localhost").pathname;

  if (pathname === "/health") {
    if (req.method !== "GET") {
      return respondJson(res, 405, { error: "Method not allowed. Use GET." }, { Allow: "GET" });
    }
    return respondJson(res, 200, { status: "ok" });
  }

  if (pathname !== "/mcp") {
    return respondJson(res, 404, { error: "Not found. This server exposes GET /health and POST /mcp." });
  }

  if (req.method !== "POST") {
    return respondJson(res, 405, { error: "Method not allowed. Use POST with JSON-RPC 2.0." }, { Allow: "POST" });
  }

  const contentLength = Number(req.headers["content-length"] ?? "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return respondJson(res, 413, { error: `Payload too large: body exceeds ${MAX_BODY_BYTES} bytes.` });
  }

  let rawBody;
  try {
    rawBody = await readBody(req, MAX_BODY_BYTES);
  } catch (error) {
    if (error?.code === "BODY_TOO_LARGE") {
      return respondJson(res, 413, { error: `Payload too large: body exceeds ${MAX_BODY_BYTES} bytes.` });
    }
    return respondJson(res, 400, { error: "Failed to read request body." });
  }

  let jsonBody;
  try {
    jsonBody = JSON.parse(rawBody.toString("utf8"));
  } catch {
    return respondJson(res, 400, { error: "Invalid JSON body." });
  }

  // Stateless JSON-mode MCP: a fresh server + transport per request.
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true
  });
  const mcpServer = createMcpServer(deps);
  res.on("close", () => {
    void Promise.allSettled([transport.close(), mcpServer.close()]);
  });

  await mcpServer.connect(transport);
  await transport.handleRequest(req, res, jsonBody);
}

/**
 * Creates the Standby web server (not bound to a port yet).
 * GET /health -> 200 {"status":"ok"}; POST /mcp -> MCP JSON-RPC 2.0.
 * 404 for unknown paths, 405 for wrong methods, 413 over the 128 KB body cap.
 */
export function createHttpServer(deps = {}) {
  const httpServer = http.createServer((req, res) => {
    handleRequest(req, res, deps).catch((error) => {
      console.error(`[${SERVER_NAME}] Request handling failed:`, error);
      if (!res.headersSent) {
        respondJson(res, 500, { error: "Internal server error." });
      } else {
        res.end();
      }
    });
  });
  httpServer.requestTimeout = REQUEST_TIMEOUT_MS;
  httpServer.headersTimeout = REQUEST_TIMEOUT_MS;
  return httpServer;
}

function normalizeDirectInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const hasUrl = typeof input.url === "string" && input.url.trim() !== "";
  const hasConfig =
    input.webhookConfig !== undefined && input.webhookConfig !== null && input.webhookConfig !== "";
  if (!hasUrl && !hasConfig) return null;
  if (hasUrl) {
    return {
      mode: "endpoint",
      options: {
        url: input.url,
        probeMethod: input.probeMethod,
        dryRunPost: input.dryRunPost === true,
        timeoutMs: input.timeoutMs,
        config: input.webhookConfig ?? input.config
      }
    };
  }
  return { mode: "config", config: input.webhookConfig };
}

/**
 * Actor entrypoint. Initializes the Apify SDK, runs a direct one-shot audit if
 * the run input contains `url` or `webhookConfig` (billing PPE, pushing the
 * result to the dataset, then exiting) — otherwise serves the Standby MCP
 * HTTP server on ACTOR_WEB_SERVER_PORT (default 3000).
 */
export async function startServer(deps = {}) {
  await Actor.init();

  if (process.env.APIFY_META_ORIGIN !== "STANDBY") {
    const input = await Actor.getInput();
    const direct = normalizeDirectInput(input);
    if (direct) {
      try {
        const result = direct.mode === "config"
          ? await billAndReturn(AUDIT_EVENT_NAME, auditWebhookConfig(direct.config))
          : await billAndReturn(AUDIT_EVENT_NAME, await auditWebhookEndpoint(direct.options, deps));
        await Actor.pushData(result);
        await Actor.exit();
        return null;
      } catch (error) {
        console.error(`[${SERVER_NAME}] Direct audit failed:`, error);
        await Actor.pushData({
          error: error?.message ?? String(error),
          code: error?.code ?? "AUDIT_ERROR"
        });
        await Actor.exit(`Audit failed: ${error?.message ?? error}`, { exitCode: 1 });
        return null;
      }
    }
  }

  const port = Number(process.env.ACTOR_WEB_SERVER_PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid ACTOR_WEB_SERVER_PORT: ${process.env.ACTOR_WEB_SERVER_PORT}`);
  }

  const httpServer = createHttpServer(deps);
  await new Promise((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, "0.0.0.0", () => resolve());
  });
  console.log(`[${SERVER_NAME}] Standby MCP server listening on 0.0.0.0:${port} (GET /health, POST /mcp)`);

  const shutdown = async () => {
    httpServer.close();
    httpServer.closeAllConnections?.();
    await Actor.exit();
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);

  return httpServer;
}

const invokedDirectly = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  startServer().catch((error) => {
    console.error(`[${SERVER_NAME}] Fatal:`, error);
    process.exitCode = 1;
  });
}
