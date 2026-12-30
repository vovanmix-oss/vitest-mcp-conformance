# Architecture — `vitest-mcp-conformance`

## Design Invariants

1. **Dual-Revision Wire Harness (`src/conformance.ts`, `src/transports.ts`):**
   Executes protocol conformance checks across both `2025-11-25` (stateful `initialize` + `notifications/initialized` + `Mcp-Session-Id`) and `2026-07-28` (stateless `_meta.protocolVersion` direct requests) over In-Memory handlers, Streamable HTTP (`application/json` + `text/event-stream` SSE), and Stdio subprocesses.
2. **Loopback OAuth 2.1 + PKCE `S256` Fixture (`src/oauth-mock.ts`):**
   Provides an in-process `127.0.0.1:0` RFC 8414 / RFC 9728 / RFC 7591 Dynamic Client Registration and PKCE `S256` authorization server so authenticated MCP servers can be verified in CI without external network dependencies.
3. **Sanitized Trace & Report Export (`src/snapshot.ts`):**
   Normalizes dynamic UUIDs and timestamps in wire transcripts for Vitest snapshot stability, scrubs recorded HTTP HAR 1.2 traces via `har-kit`, and emits SARIF 2.1.0 and JUnit XML via `ci-report-kit`.
