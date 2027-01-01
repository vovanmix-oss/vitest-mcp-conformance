# vitest-mcp-conformance

MIT-licensed, zero-telemetry **Model Context Protocol wire-conformance runner (`2025-11-25` stateful default + opt-in `2026-07-28` stateless)**, **local OAuth 2.1 DCR + PKCE `S256` mock server**, **sanitized HAR 1.2 trace recorder**, and **Vitest custom matcher plugin**.

## Why `vitest-mcp-conformance`?

- **Production `2025-11-25` Default + Full `2026-07-28` Dual-Revision Coverage:** Verifies `2025-11-25` stateful `initialize` -> `notifications/initialized` -> `Mcp-Session-Id` (with clean HTTP `DELETE` teardown) out of the box so official `@modelcontextprotocol/sdk` servers pass immediately, and supports `revisions: ['2025-11-25', '2026-07-28']` for stateless `2026-07-28` (`server/discover`, `_meta["io.modelcontextprotocol/protocolVersion"]`, `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` `=?base64?...?=` headers, and `CacheableResult`) across **In-Memory SDK transports (`kind: 'in-memory'`)**, **in-process handlers (`kind: 'handler'`)**, **streaming HTTP/SSE (`kind: 'http'`)**, and **Stdio subprocesses (`kind: 'stdio'`)**.
- **Native Vitest Assertion + TypeScript Augmentation:** `import 'vitest-mcp-conformance/vitest'` registers `toPassMcpConformance` and augments `expect(...)` types automatically, with `expectedFailures: ['MCP-004']` regression gates and UUID/timestamp-normalized wire transcript snapshots.
- **Built-in OAuth 2.1 Loopback Mock Server (`startMockOAuth21Server`):** Exercises RFC 8414 metadata, RFC 9728 Protected Resource Metadata (root and path-scoped `/.well-known/oauth-protected-resource/*`), RFC 7591 Dynamic Client Registration (`/register`), RFC 9207 `iss`, RFC 8707 `resource` indicators, and mandatory PKCE `S256` token exchange completely offline.
- **Automatic HAR 1.2 Secret/OPSEC Redaction & SARIF/JUnit Output:** Powered by [`har-kit`](https://github.com/vovanmix-oss/har-kit) and [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit).

## Installation

```bash
npm install -D vitest-mcp-conformance
```

## Vitest Matcher Usage

```ts
import { expect, test } from 'vitest';
import 'vitest-mcp-conformance/vitest';

test('MCP server passes 2025-11-25 wire conformance out of the box', async () => {
  await expect({
    kind: 'http',
    url: 'http://127.0.0.1:8999/mcp',
  }).toPassMcpConformance({
    // Defaults to revisions: ['2025-11-25']; pass ['2025-11-25', '2026-07-28'] for dual-revision servers
    sampleToolCalls: [{ name: 'health_check', arguments: {} }],
  });
});

test('SDK InMemoryTransport.createLinkedPair() works natively without HTTP/Stdio overhead', async () => {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await mcpServer.connect(serverTransport);

  await expect({
    kind: 'in-memory',
    transport: clientTransport,
  }).toPassMcpConformance();
});
```

## CLI & GitHub Action

```bash
# Test a Streamable HTTP MCP server (2025-11-25 default) and save a redacted HAR 1.2 wire trace
npx vitest-mcp-conformance --url http://127.0.0.1:8999/mcp --har artifacts/mcp.har --format junit -o junit.xml

# Test a Stdio MCP server command across both 2025-11-25 and 2026-07-28 protocol revisions
npx vitest-mcp-conformance --stdio "node ./dist/mcp-server.js" --revisions 2025-11-25,2026-07-28
```

```yaml
- uses: vovanmix-oss/vitest-mcp-conformance@v1
  with:
    stdio: 'node ./dist/mcp-server.js'
    revisions: '2025-11-25'
    format: 'sarif'
    output: 'mcp-conformance.sarif'
```

## Live Wire-Protocol Verification (`npm run verify:real`)

Run a live loopback Streamable HTTP MCP `2025-11-25` server through the full initialize, tool-discovery, tool-invocation, unknown-method error-code, and `DELETE` session-teardown wire suite in one command:

```bash
npm run build && npm run verify:real
```

## Ecosystem (`vovanmix-oss`)

- [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — Zero-dep OASIS SARIF 2.1.0 & JUnit XML engine
- [`har-kit`](https://github.com/vovanmix-oss/har-kit) — Zero-dep HAR 1.2 validator & deterministic secret/OPSEC redactor
- [`mcp-schema-budget`](https://github.com/vovanmix-oss/mcp-schema-budget) — Cross-client MCP tool-schema validator & token-budget CI gate
- [`agent-config-guard`](https://github.com/vovanmix-oss/agent-config-guard) — Static security & OPSEC scanner for `.claude/`, `.codex/`, `.cursor/`, `AGENTS.md`, and `.mcp.json`
- [`vitest-mcp-conformance`](https://github.com/vovanmix-oss/vitest-mcp-conformance) — Dual-revision (`2025-11-25` & `2026-07-28`) MCP protocol conformance runner

## License

MIT
