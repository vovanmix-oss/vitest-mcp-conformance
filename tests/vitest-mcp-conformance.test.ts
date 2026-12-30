import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { validateSarifLog } from 'ci-report-kit';
import { scanHarLeaks, validateHar } from 'har-kit';
import { describe, expect, it } from 'vitest';
import {
  computePkceS256Challenge,
  conformanceReportToSarif,
  mcpConformanceMatchers,
  runMcpConformance,
  startMockOAuth21Server,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from '../src/index.js';

expect.extend(mcpConformanceMatchers);

function createReferenceMcpDispatcher() {
  return (msg: JsonRpcRequest | JsonRpcNotification): JsonRpcResponse | null => {
    if (!('id' in msg)) {
      return null;
    }
    switch (msg.method) {
      case 'initialize':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: (msg.params?.['protocolVersion'] as string | undefined) ?? '2025-11-25',
            capabilities: { tools: {} },
            serverInfo: { name: 'reference-mcp', version: '1.0.0' },
          },
        };
      case 'ping':
        return { jsonrpc: '2.0', id: msg.id, result: {} };
      case 'tools/list':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            tools: [
              {
                name: 'add_numbers',
                description: 'Add two numbers deterministically',
                inputSchema: {
                  type: 'object',
                  required: ['a', 'b'],
                  properties: {
                    a: { type: 'number', description: 'First operand' },
                    b: { type: 'number', description: 'Second operand' },
                  },
                },
              },
            ],
          },
        };
      case 'tools/call': {
        const name = msg.params?.['name'];
        const args = (msg.params?.['arguments'] as Record<string, number> | undefined) ?? {};
        if (name !== 'add_numbers') {
          return {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              isError: true,
              content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }],
            },
          };
        }
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            content: [{ type: 'text', text: String((args['a'] ?? 0) + (args['b'] ?? 0)) }],
          },
        };
      }
      default:
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32601, message: `Method not found: ${msg.method}` },
        };
    }
  };
}

describe('vitest-mcp-conformance — dual-revision HTTP + SSE + OAuth 2.1 DCR/PKCE + HAR redaction', () => {
  it('verifies a live OAuth 2.1-protected Streamable HTTP MCP server across both 2025-11-25 and 2026-07-28 revisions and redacts bearer tokens in recorded HARs', async () => {
    const oauth = await startMockOAuth21Server();
    const dispatch = createReferenceMcpDispatcher();

    // Perform full RFC 8414 discovery -> RFC 7591 DCR -> PKCE S256 Authorization Code exchange
    const metaResp = await fetch(`${oauth.issuerUrl}/.well-known/oauth-authorization-server`);
    expect(metaResp.status).toBe(200);

    const regResp = await fetch(oauth.registerEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['http://127.0.0.1:54321/callback'] }),
    });
    expect(regResp.status).toBe(201);
    const { client_id } = (await regResp.json()) as { client_id: string };

    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = computePkceS256Challenge(verifier);
    const authUrl = new URL(oauth.authorizeEndpoint);
    authUrl.searchParams.set('client_id', client_id);
    authUrl.searchParams.set('redirect_uri', 'http://127.0.0.1:54321/callback');
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    const authResp = await fetch(authUrl, { redirect: 'manual' });
    expect(authResp.status).toBe(302);
    const code = new URL(authResp.headers.get('location')!).searchParams.get('code')!;

    const tokResp = await fetch(oauth.tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        code_verifier: verifier,
        client_id,
        redirect_uri: 'http://127.0.0.1:54321/callback',
      }),
    });
    expect(tokResp.status).toBe(200);
    const { access_token } = (await tokResp.json()) as { access_token: string };

    // Spin up Streamable HTTP MCP server using SSE framing for tools/list and JSON for other requests
    const httpServer = createServer((req, res) => {
      if (!oauth.verifyBearerHeader(req.headers.authorization)) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as JsonRpcRequest | JsonRpcNotification;
        const reply = dispatch(msg);
        if (reply === null) {
          res.writeHead(202).end();
          return;
        }
        if ('method' in msg && msg.method === 'tools/list') {
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'mcp-session-id': '550e8400-e29b-41d4-a716-446655440000',
          });
          res.end(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(reply));
      });
    });

    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (httpServer.address() as AddressInfo).port;
    const mcpUrl = `http://127.0.0.1:${port}/mcp`;

    try {
      const report = await runMcpConformance(
        {
          kind: 'http',
          url: mcpUrl,
          headers: { Authorization: `Bearer ${access_token}` },
        },
        {
          revisions: ['2025-11-25', '2026-07-28'],
          sampleToolCalls: [{ name: 'add_numbers', arguments: { a: 19, b: 23 } }],
          recordHar: true,
        },
      );

      expect(report.passed).toBe(true);
      expect(report.revisions).toHaveLength(2);
      expect(report.sanitizedHar).toBeDefined();
      expect(validateHar(report.sanitizedHar).valid).toBe(true);
      // Verify live Bearer token was scrubbed out of the recorded HAR trace by har-kit
      expect(JSON.stringify(report.sanitizedHar)).not.toContain(access_token);
      expect(scanHarLeaks(report.sanitizedHar!)).toHaveLength(0);

      const sarif = conformanceReportToSarif(report);
      expect(validateSarifLog(sarif).valid).toBe(true);
    } finally {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      await oauth.close();
    }
  });

  it('catches non-conformant servers that reply to notifications or lack -32601 error codes and supports expectedFailures baseline', async () => {
    const buggyTarget = {
      kind: 'handler' as const,
      name: 'buggy-mcp',
      handle: (msg: JsonRpcRequest | JsonRpcNotification): JsonRpcResponse | null => {
        if (!('id' in msg)) {
          // Violation: returning a response to a notification!
          return { jsonrpc: '2.0', id: null, result: { bad: true } };
        }
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            serverInfo: { name: 'buggy', version: '0.0.1' },
            tools: [],
          },
        };
      },
    };

    const failing = await runMcpConformance(buggyTarget, { revisions: ['2025-11-25'] });
    expect(failing.passed).toBe(false);

    // With expectedFailures baseline gate, known tracked bugs pass CI cleanly as XFAIL
    await (expect(buggyTarget) as unknown as {
      toPassMcpConformance: (opts: unknown) => Promise<void>;
    }).toPassMcpConformance({
      revisions: ['2025-11-25'],
      expectedFailures: ['MCP-002', 'MCP-004'],
    });
  });
});
