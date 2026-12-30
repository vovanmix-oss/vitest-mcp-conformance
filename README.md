# vitest-mcp-conformance

MIT-licensed, zero-telemetry **dual-revision (`2025-11-25` stateful + `2026-07-28` stateless) Model Context Protocol wire-conformance runner**, **local OAuth 2.1 DCR + PKCE `S256` mock server**, **sanitized HAR 1.2 trace recorder**, and **Vitest custom matcher plugin**.

## Why `vitest-mcp-conformance`?

- **Dual-Revision Lifecycle Coverage in One Run:** Tests both `2025-11-25` stateful `initialize` -> `notifications/initialized` -> `Mcp-Session-Id` negotiation and `2026-07-28` stateless `_meta.protocolVersion` direct calls across **In-Memory handlers**, **Streamable HTTP (`application/json` + `text/event-stream` SSE)**, and **Stdio subprocesses**.
- **Native Vitest Assertion + Expected-Failure Baselines:** Plugs directly into `expect.extend(mcpConformanceMatchers)` with `expectedFailures: ['MCP-004']` regression gates and UUID/timestamp-normalized wire transcript snapshots.
- **Built-in OAuth 2.1 Loopback Mock Server (`startMockOAuth21Server`):** Exercises RFC 8414 metadata, RFC 9728 Protected Resource Metadata, RFC 7591 Dynamic Client Registration (`/register`), and mandatory PKCE `S256` token exchange completely offline.
- **Automatic HAR 1.2 Secret Redaction & SARIF/JUnit Output:** Powered by [`har-kit`](https://github.com/vovanmix-oss/har-kit) and [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit).

## Installation

```bash
npm install -D vitest-mcp-conformance
```

## Vitest Matcher Usage

```ts
import { expect, test } from 'vitest';
import { mcpConformanceMatchers } from 'vitest-mcp-conformance';

expect.extend(mcpConformanceMatchers);

test('MCP server passes 2025-11-25 and 2026-07-28 wire conformance', async () => {
  await expect({
    kind: 'http',
    url: 'http://127.0.0.1:8999/mcp',
  }).toPassMcpConformance({
    revisions: ['2025-11-25', '2026-07-28'],
    sampleToolCalls: [{ name: 'health_check', arguments: {} }],
  });
});
```

## CLI & GitHub Action

```bash
# Test a Streamable HTTP MCP server and save a redacted HAR 1.2 wire trace
npx vitest-mcp-conformance --url http://127.0.0.1:8999/mcp --har artifacts/mcp.har --format junit -o junit.xml

# Test a Stdio MCP server command across both protocol revisions
npx vitest-mcp-conformance --stdio "node ./dist/mcp-server.js"
```

```yaml
- uses: vovanmix-oss/vitest-mcp-conformance@v0.1.0
  with:
    stdio: 'node ./dist/mcp-server.js'
    revisions: '2025-11-25,2026-07-28'
    format: 'sarif'
    output: 'mcp-conformance.sarif'
```

## Ecosystem (`vovanmix-oss`)

- [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — Zero-dep OASIS SARIF 2.1.0 & JUnit XML engine
- [`har-kit`](https://github.com/vovanmix-oss/har-kit) — Zero-dep HAR 1.2 validator & deterministic secret/OPSEC redactor
- [`mcp-schema-budget`](https://github.com/vovanmix-oss/mcp-schema-budget) — Cross-client MCP tool-schema validator & token-budget CI gate
- [`agent-config-guard`](https://github.com/vovanmix-oss/agent-config-guard) — Static security & OPSEC scanner for `.claude/`, `.codex/`, `.cursor/`, `AGENTS.md`, and `.mcp.json`
- [`vitest-mcp-conformance`](https://github.com/vovanmix-oss/vitest-mcp-conformance) — Dual-revision (`2025-11-25` & `2026-07-28`) MCP protocol conformance runner

## License

MIT
