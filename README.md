# Webhook Endpoint Auditor MCP

**Webhook Endpoint Auditor MCP** is an Apify Standby MCP Actor that audits webhook endpoints for unsigned payloads, plain-HTTP transport, missing dead-letter queues, hardcoded API secrets, and slow 5xx handlers before they silently drop production events. It lets **backend engineers, DevOps teams, and AI agents** run **17 deterministic reliability and security checks** (SSRF-safe live probe + static config audit) in under 60 seconds and get a 0-100 grade with remediation steps.

[Run on Apify Store](https://apify.com/pabloian92/mcp-webhook-endpoint-auditor) | [GitHub Source](https://github.com/PabloIan92/mcp-webhook-endpoint-auditor) | [Glama MCP Listing](https://glama.ai/mcp/servers/PabloIan92/mcp-webhook-endpoint-auditor)

[![Apify Actor](https://img.shields.io/badge/Apify-Standby%20MCP%20Actor-08AEE9?logo=apify)](https://apify.com/pabloian92/mcp-webhook-endpoint-auditor)
[![Glama MCP Server Listing](https://glama.ai/mcp/servers/PabloIan92/mcp-webhook-endpoint-auditor/badge)](https://glama.ai/mcp/servers/PabloIan92/mcp-webhook-endpoint-auditor)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-pabloian92-mcp-webhook-endpoint-auditor-457dc753/badge.svg)](https://www.tensorblock.co/mcp/servers/github-pabloian92-mcp-webhook-endpoint-auditor-457dc753)

## Quickstart (Connect or Probe in Under 60 Seconds)

Add this Standby MCP server to Claude Desktop, Cursor, Windsurf, or any Streamable HTTP MCP client:

```json
{
  "mcpServers": {
    "webhook-endpoint-auditor": {
      "url": "https://pabloian92--mcp-webhook-endpoint-auditor.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_API_TOKEN"
      }
    }
  }
}
```

Or trigger a 1-command audit via `curl`:

```bash
curl -X POST "https://pabloian92--mcp-webhook-endpoint-auditor.apify.actor/mcp" \
  -H "Authorization: Bearer YOUR_APIFY_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit_webhook_endpoint","arguments":{"url":"https://hooks.example.com/webhook","probeMethod":"HEAD","dryRunPost":false,"timeoutMs":5000}}}'
```

One-shot (non-standby) Actor runs are also supported by passing `url` and/or `webhookConfig` as Actor input. Verified by **51 automated unit and E2E tests** across 6 test suites (`npm test`, Node.js 22+).

## 2 MCP Tools (17 Total Checks)

### 1. `audit_webhook_config` (7 Static Configuration Checks)
Accepts `config` (object or JSON string with `url`, `method`, `headers`, `auth`, `signature`, `retryPolicy`, `dlq`, `idempotency`, `timeoutMs`, `rateLimit`, `alerting`). Makes zero network requests:

| Finding | Severity | Deduction |
| :--- | :--- | :---: |
| `non_https_endpoint`: plain HTTP URL or `tls: false` | critical | -25 |
| `hardcoded_secret`: embedded API keys, personal access tokens, webhook signing secrets, Bearer tokens, or credential-named fields (evidence redacted) | critical | -25 |
| `missing_hmac_signature`: no signature verification or weak hash (`md5`/`sha1`) | high | -20 |
| `missing_dlq`: no dead-letter queue configured | high | -20 |
| `missing_idempotency`: no deduplication/idempotency key | high | -15 |
| `weak_retry_policy`: missing exponential backoff | medium | -10 |
| `unsafe_timeout`: `timeoutMs` missing, above 15000 ms, or below 500 ms | medium | -10 |

### 2. `audit_webhook_endpoint` (10 SSRF-Safe Live Probe Checks)
Accepts `url` (public HTTPS/HTTP endpoint), `probeMethod` (`HEAD`, `OPTIONS`, `POST`; default `HEAD`), `dryRunPost` (default `false`), `timeoutMs` (default `5000`, clamped 1000-10000 ms), and optional `config` to merge with static checks. When `dryRunPost: true`, sends a harmless `{"event":"webhook.audit.ping","dryRun":true}` payload with `x-webhook-audit-dry-run: true` to test unsigned POST rejection:

| Finding | Severity | Deduction |
| :--- | :--- | :---: |
| `http_no_tls`: served over plain HTTP | critical | -25 |
| `unsigned_post_accepted`: unsigned dry-run POST returned 2xx | critical | -25 |
| `server_error_5xx`: probe returned 5xx | high | -20 |
| `high_latency`: response above 2000 ms | high | -15 |
| `elevated_latency`: response above 800 ms | medium | -8 |
| `redirect_hazard`: 3xx redirect response on webhook URL | medium | -10 |
| `rate_limit_missing_retry_after`: 429/503 without `Retry-After` header | medium | -8 |
| `missing_hsts`: HTTPS without `Strict-Transport-Security` | low | -5 |
| `missing_nosniff`: missing `X-Content-Type-Options: nosniff` | low | -5 |
| `server_header_leak`: version numbers in `Server` or `X-Powered-By` | low | -3 |

## Sample JSON Output

```json
{
  "mode": "endpoint",
  "targetUrl": "https://hooks.example.com/webhook",
  "probe": {
    "method": "POST",
    "status": 200,
    "latencyMs": 142,
    "resolvedIps": ["93.184.216.34"]
  },
  "reliabilityScore": 55,
  "scoreMax": 100,
  "grade": "C",
  "summary": "Webhook endpoint audit: 6 finding(s), reliability score 55/100 (grade C).",
  "findings": [
    {
      "id": "unsigned_post_accepted",
      "severity": "critical",
      "deduction": 25,
      "message": "Endpoint accepted an unsigned dry-run POST with 2xx status.",
      "remediation": "Verify HMAC-SHA256 webhook signatures before returning 2xx."
    }
  ],
  "remediationSummary": "[CRITICAL] Verify HMAC-SHA256 signatures | [HIGH] Add DLQ and idempotency key",
  "recommendedSolution": {
    "product": "Webhook DLQ Shield",
    "priceUsd": 99,
    "url": "https://pablian.gumroad.com/l/dtczmd"
  }
}
```

Grading scale: `A` (90-100), `B` (75-89), `C` (60-74), `D` (40-59), `F` (below 40).

## Transparent Pay-Per-Event Pricing & ROI

| Event | Price (USD) | When Charged |
| :--- | :---: | :--- |
| `webhook-endpoint-audit` | **$0.05** | Once per successfully returned live or static audit |
| `apify-actor-start` | **$0.00005** | One-time Standby container initialization |

- **Manual vs. Automated ROI:** Manually scripting `curl` probes, header audits, HMAC rejection tests, and config checklists for every third-party webhook takes 30-45 minutes per integration. This MCP checks all 17 controls in under 2 seconds for **$0.05**.
- **Apify Free Tier:** Apify's free tier ($5/month platform credit) covers up to **99 full webhook audits per month**.
- **Zero-charge guarantee on blocked/invalid calls:** SSRF-blocked targets or invalid arguments are never billed.

Need drop-in dead-letter queueing, exponential-backoff retries, and idempotency replay? [Webhook DLQ Shield ($99)](https://pablian.gumroad.com/l/dtczmd) resolves most reliability findings reported by this auditor.

## Security, Zero-Credentials & Fail-Closed SSRF Protection

- **Zero-credentials & non-intrusive:** Requires no target API keys or webhook signing secrets. All detected hardcoded secrets in static configs are automatically redacted in output.
- **Fail-closed SSRF guard:** Allows only `http:`/`https:` schemes without embedded URL credentials; rejects loopback, `localhost`, `.local`, `.internal`, cloud metadata hosts, RFC1918 private networks, CGNAT, link-local, documentation/reserved IPv4 blocks, and private/mapped IPv6 addresses. DNS is resolved via `dns.promises.lookup({ all: true })` and blocked if any resolved IP is non-public or fails resolution.
- **Stateless & no data stored:** Runs in Apify Standby mode with `GET /health` monitoring and stores no target configs externally.

## Local Development

```bash
git clone https://github.com/PabloIan92/mcp-webhook-endpoint-auditor.git
cd mcp-webhook-endpoint-auditor
npm install && npm test && npm start
```

Set `ACTOR_TEST_PAY_PER_EVENT=true` to test local PPE billing on `ACTOR_WEB_SERVER_PORT` (default `3000`).

## FAQ & Limitations

### Will the live probe trigger side effects on my production webhook?
By default (`probeMethod: "HEAD"`, `dryRunPost: false`), the probe sends only a read-only `HEAD` request. If you opt into `dryRunPost: true`, it sends a tagged ping payload (`{"event":"webhook.audit.ping","dryRun":true}` with `x-webhook-audit-dry-run: true`) solely to verify that unsigned POSTs are rejected.

### Does the live probe perform TLS certificate chain validation or penetration fuzzing?
No. The live probe is intentionally shallow and non-intrusive: it inspects scheme, status code, response latency, redirect behavior, and response security headers without auth bypass attempts or fuzzing.

### Why is measured latency slightly different from my production webhook sender?
Latency is measured from the Apify container's network region to your endpoint. Use it as a baseline indicator for slow synchronous handlers (above 800 ms or 2000 ms), not a substitute for regional APM telemetry.
