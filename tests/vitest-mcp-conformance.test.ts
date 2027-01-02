import { execFile } from 'node:child_process';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { validateSarifLog } from 'ci-report-kit';
import { scanHarLeaks, validateHar } from 'har-kit';
import { describe, expect, it } from 'vitest';
import { runCli, splitCommandLine } from '../src/cli.js';
import {
  computePkceS256Challenge,
  conformanceReportToSarif,
  decodeMcpHttpHeaderValue,
  encodeMcpHttpHeaderValue,
  isValidRedirectUri,
  parseLastSseJsonFrame,
  runMcpConformance,
  startMockOAuth21Server,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

import '../src/vitest.js';

/**
 * Strict Dual-era MCP dispatcher enforcing BOTH:
 * - Legacy `2025-11-25` stateful initialize + ping + Mcp-Session-Id
 * - Official `2026-07-28` stateless wire contract:
 *   - `_meta["io.modelcontextprotocol/protocolVersion"] === "2026-07-28"`
 *   - `_meta["io.modelcontextprotocol/clientCapabilities"]` object required
 *   - HTTP `Mcp-Method` required on all requests + `Mcp-Name` on `tools/call` + `Mcp-Param-*` for `x-mcp-header`
 *   - `ping` removed (returns -32601 / HTTP 404)
 *   - `server/discover` implemented with `resultType: "complete"`, `ttlMs` (integer), `cacheScope`
 *   - No `Mcp-Session-Id` accepted or emitted on `2026-07-28`
 */
function createStrictDualEraDispatcher(isHttp: boolean) {
  return (
    msg: JsonRpcRequest | JsonRpcNotification,
    headers: Record<string, string>,
  ): { status: number; response: JsonRpcResponse | null } => {
    const rev = headers['mcp-protocol-version'] ?? '2025-11-25';

    if (!('id' in msg)) {
      if (rev === '2026-07-28' && isHttp) {
        return { status: 202, response: null };
      }
      return { status: 202, response: null };
    }

    if (rev === '2026-07-28') {
      if (headers['mcp-session-id']) {
        return {
          status: 400,
          response: {
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32600, message: 'Mcp-Session-Id is forbidden on 2026-07-28' },
          },
        };
      }

      const meta = msg.params?.['_meta'] as Record<string, unknown> | undefined;
      if (
        !meta ||
        meta['io.modelcontextprotocol/protocolVersion'] !== '2026-07-28' ||
        typeof meta['io.modelcontextprotocol/clientCapabilities'] !== 'object' ||
        meta['io.modelcontextprotocol/clientCapabilities'] === null
      ) {
        return {
          status: 400,
          response: {
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32021, message: 'Missing required 2026-07-28 _meta fields' },
          },
        };
      }

      if (isHttp) {
        if (headers['mcp-method'] !== msg.method) {
          return {
            status: 400,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              error: { code: -32020, message: 'HeaderMismatch: missing or mismatched Mcp-Method' },
            },
          };
        }
        if (msg.method === 'tools/call') {
          const expectedName = String(msg.params?.['name'] ?? '');
          const actualHeader = headers['mcp-name'] ? decodeMcpHttpHeaderValue(headers['mcp-name']) : '';
          if (actualHeader !== expectedName) {
            return {
              status: 400,
              response: {
                jsonrpc: '2.0',
                id: msg.id,
                error: { code: -32020, message: 'HeaderMismatch: missing or mismatched Mcp-Name' },
              },
            };
          }
        }
      }

      switch (msg.method) {
        case 'server/discover':
          return {
            status: 200,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                resultType: 'complete',
                supportedVersions: ['2026-07-28', '2025-11-25'],
                capabilities: { tools: {} },
                _meta: {
                  'io.modelcontextprotocol/serverInfo': { name: 'strict-dual-era-mcp', version: '1.0.0' },
                },
                ttlMs: 60000,
                cacheScope: 'public',
              },
            },
          };
        case 'tools/list':
          return {
            status: 200,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                resultType: 'complete',
                ttlMs: 60000,
                cacheScope: 'public',
                tools: [
                  {
                    name: 'add_numbers',
                    description: 'Add two numbers deterministically with x-mcp-header region routing',
                    inputSchema: {
                      type: 'object',
                      required: ['a', 'b', 'region'],
                      properties: {
                        a: { type: 'number', description: 'First operand' },
                        b: { type: 'number', description: 'Second operand' },
                        region: {
                          type: 'string',
                          description: 'Target region mirrored into Mcp-Param-Region',
                          'x-mcp-header': 'Region',
                        },
                      },
                    },
                  },
                ],
              },
            },
          };
        case 'tools/call': {
          const name = msg.params?.['name'];
          const args = (msg.params?.['arguments'] as Record<string, unknown> | undefined) ?? {};
          if (name !== 'add_numbers') {
            return {
              status: 200,
              response: {
                jsonrpc: '2.0',
                id: msg.id,
                result: {
                  resultType: 'complete',
                  isError: true,
                  content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }],
                },
              },
            };
          }
          if (isHttp && headers['mcp-param-region'] !== String(args['region'] ?? '')) {
            return {
              status: 400,
              response: {
                jsonrpc: '2.0',
                id: msg.id,
                error: { code: -32020, message: 'HeaderMismatch: missing Mcp-Param-Region from x-mcp-header' },
              },
            };
          }
          const sum = Number(args['a'] ?? 0) + Number(args['b'] ?? 0);
          return {
            status: 200,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                resultType: 'complete',
                content: [{ type: 'text', text: String(sum) }],
              },
            },
          };
        }
        default:
          // Includes removed 'ping'! Must return 404 + -32601 on 2026-07-28 HTTP
          return {
            status: 404,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              error: { code: -32601, message: `Method not found on 2026-07-28: ${msg.method}` },
            },
          };
      }
    }

    // Legacy 2025-11-25 branch
    switch (msg.method) {
      case 'initialize':
        return {
          status: 200,
          response: {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              protocolVersion: '2025-11-25',
              capabilities: { tools: {} },
              serverInfo: { name: 'strict-dual-era-mcp', version: '1.0.0' },
            },
          },
        };
      case 'ping':
        return { status: 200, response: { jsonrpc: '2.0', id: msg.id, result: {} } };
      case 'tools/list':
        return {
          status: 200,
          response: {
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
          },
        };
      case 'tools/call': {
        const name = msg.params?.['name'];
        const args = (msg.params?.['arguments'] as Record<string, number> | undefined) ?? {};
        if (name !== 'add_numbers') {
          return {
            status: 200,
            response: {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }],
              },
            },
          };
        }
        return {
          status: 200,
          response: {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              content: [{ type: 'text', text: String((args['a'] ?? 0) + (args['b'] ?? 0)) }],
            },
          },
        };
      }
      default:
        return {
          status: 200,
          response: {
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32601, message: `Method not found: ${msg.method}` },
          },
        };
    }
  };
}

describe('vitest-mcp-conformance — authentic 2025-11-25 & 2026-07-28 HTTP/SSE + OAuth 2.1 + HAR redaction', () => {
  it('verifies a strict Dual-era OAuth 2.1 Streamable HTTP server (Mcp-Method, Mcp-Name, x-mcp-header, server/discover, RFC 9207 iss) and redacts HAR tokens', async () => {
    const oauth = await startMockOAuth21Server();
    const dispatch = createStrictDualEraDispatcher(true);

    try {
      // Negative OAuth resilience checks: malformed JSON & dangerous redirect_uri schemes must return 400
      const badReg = await fetch(oauth.registerEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{invalid-json',
      });
      expect(badReg.status).toBe(400);

      expect(isValidRedirectUri('javascript:alert(1)')).toBe(false);
      expect(isValidRedirectUri('data:text/html,hi')).toBe(false);
      expect(isValidRedirectUri('http://evil.example.com/cb')).toBe(false);
      expect(isValidRedirectUri('https://app.example.com/cb#frag')).toBe(false);
      expect(isValidRedirectUri('cursor://anysphere.cursor-mcp/oauth/callback')).toBe(true);
      expect(isValidRedirectUri('vscode://mcp.client/callback')).toBe(true);
      expect(isValidRedirectUri('com.example.app:/oauth2redirect')).toBe(true);

      const xssReg = await fetch(oauth.registerEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['javascript:alert(1)'] }),
      });
      expect(xssReg.status).toBe(400);

      const badTok = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{broken-json',
      });
      expect(badTok.status).toBe(400);

      const metaResp = await fetch(`${oauth.issuerUrl}/.well-known/oauth-authorization-server`);
      expect(metaResp.status).toBe(200);
      const metaJson = (await metaResp.json()) as { authorization_response_iss_parameter_supported?: boolean };
      expect(metaJson.authorization_response_iss_parameter_supported).toBe(true);

      const regResp = await fetch(oauth.registerEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: ['http://127.0.0.1:54321/callback', 'cursor://anysphere.cursor-mcp/oauth/callback'],
          application_type: 'native',
        }),
      });
      expect(regResp.status).toBe(201);
      const { client_id } = (await regResp.json()) as { client_id: string };

      // PKCE plain method must be rejected
      const plainAttempt = new URL(oauth.authorizeEndpoint);
      plainAttempt.searchParams.set('client_id', client_id);
      plainAttempt.searchParams.set('redirect_uri', 'http://127.0.0.1:54321/callback');
      plainAttempt.searchParams.set('code_challenge', 'abc');
      plainAttempt.searchParams.set('code_challenge_method', 'plain');
      expect((await fetch(plainAttempt, { redirect: 'manual' })).status).toBe(400);

      const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
      const challenge = computePkceS256Challenge(verifier);

      // RFC 8707: dropping `resource` at /token when bound at /authorize MUST fail with 400 invalid_target
      const dropCode = oauth.issueCodeWithPkce({
        clientId: client_id,
        redirectUri: 'http://127.0.0.1:54321/callback',
        codeChallenge: challenge,
        resource: oauth.issuerUrl,
      });
      const dropResp = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: dropCode,
          code_verifier: verifier,
          client_id,
          redirect_uri: 'http://127.0.0.1:54321/callback',
        }),
      });
      expect(dropResp.status).toBe(400);

      // RFC 8707 §2.2: downscoping an unbound grant at /token MUST succeed and bind the token audience
      const unboundCode = oauth.issueCodeWithPkce({
        clientId: client_id,
        redirectUri: 'http://127.0.0.1:54321/callback',
        codeChallenge: challenge,
      });
      const downscopeResp = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: unboundCode,
          code_verifier: verifier,
          client_id,
          redirect_uri: 'http://127.0.0.1:54321/callback',
          resource: 'https://downscoped.example.com/mcp',
        }),
      });
      expect(downscopeResp.status).toBe(200);
      const { access_token: downscopedTok } = (await downscopeResp.json()) as { access_token: string };
      expect(oauth.verifyBearerHeader(`Bearer ${downscopedTok}`, 'https://downscoped.example.com/mcp')).toBe(true);
      expect(oauth.verifyBearerHeader(`Bearer ${downscopedTok}`, oauth.issuerUrl)).toBe(false);

      const authUrl = new URL(oauth.authorizeEndpoint);
      authUrl.searchParams.set('client_id', client_id);
      authUrl.searchParams.set('redirect_uri', 'http://127.0.0.1:54321/callback');
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('resource', oauth.issuerUrl);

      const authResp = await fetch(authUrl, { redirect: 'manual' });
      expect(authResp.status).toBe(302);
      const locUrl = new URL(authResp.headers.get('location')!);
      expect(locUrl.searchParams.get('iss')).toBe(oauth.issuerUrl);
      const code = locUrl.searchParams.get('code')!;

      const tokResp = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          code_verifier: verifier,
          client_id,
          redirect_uri: 'http://127.0.0.1:54321/callback',
          resource: oauth.issuerUrl,
        }),
      });
      expect(tokResp.status).toBe(200);
      const { access_token } = (await tokResp.json()) as { access_token: string };

      // Single-use code replay must fail
      const replayResp = await fetch(oauth.tokenEndpoint, {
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
      expect(replayResp.status).toBe(400);

      const httpServer = createServer((req, res) => {
        if (!oauth.verifyBearerHeader(req.headers.authorization, oauth.issuerUrl)) {
          res.writeHead(401, {
            'content-type': 'application/json',
            'www-authenticate': oauth.wwwAuthenticateHeader,
          });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        if (req.method === 'DELETE') {
          res.writeHead(204).end();
          return;
        }
        if (req.method !== 'POST') {
          res.writeHead(405).end();
          return;
        }
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as JsonRpcRequest | JsonRpcNotification;
          const normHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(req.headers)) {
            if (typeof v === 'string') normHeaders[k.toLowerCase()] = v;
          }
          const { status, response: reply } = dispatch(msg, normHeaders);
          if (reply === null) {
            res.writeHead(status).end();
            return;
          }
          const rev = normHeaders['mcp-protocol-version'];
          if ('method' in msg && msg.method === 'tools/list') {
            res.writeHead(status, {
              'content-type': 'text/event-stream',
              ...(rev === '2025-11-25' ? { 'mcp-session-id': '550e8400-e29b-41d4-a716-446655440000' } : {}),
            });
            // Include SSE keepalive comment and trailing [DONE] frame to verify resilient SSE parsing
            res.end(`: keepalive\n\nevent: message\ndata: ${JSON.stringify(reply)}\n\ndata: [DONE]\n\n`);
            return;
          }
          res.writeHead(status, {
            'content-type': 'application/json',
            ...(rev === '2025-11-25' && 'method' in msg && msg.method === 'initialize'
              ? { 'mcp-session-id': '550e8400-e29b-41d4-a716-446655440000' }
              : {}),
          });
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
            sampleToolCalls: [{ name: 'add_numbers', arguments: { a: 19, b: 23, region: 'us-west1' } }],
            recordHar: true,
          },
        );

        expect(report.passed).toBe(true);
        expect(report.revisions).toHaveLength(2);
        expect(report.sanitizedHar).toBeDefined();
        expect(validateHar(report.sanitizedHar).valid).toBe(true);
        expect(JSON.stringify(report.sanitizedHar)).not.toContain(access_token);
        expect(scanHarLeaks(report.sanitizedHar!)).toHaveLength(0);

        const sarif = conformanceReportToSarif(report);
        expect(validateSarifLog(sarif).valid).toBe(true);
      } finally {
        await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      }
    } finally {
      await oauth.close();
    }
  });

  it('handles MCP 2026-07-28 =?base64?...?= HTTP header encoding, integer ttlMs validation, and CLI empty quoted args', async () => {
    expect(encodeMcpHttpHeaderValue('us-west1')).toBe('us-west1');
    expect(encodeMcpHttpHeaderValue('Hello, 世界')).toBe('=?base64?SGVsbG8sIOS4lueVjA==?=');
    expect(encodeMcpHttpHeaderValue(' padded ')).toBe('=?base64?IHBhZGRlZCA=?=');
    expect(encodeMcpHttpHeaderValue('=?base64?literal?=')).toBe('=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=');
    expect(decodeMcpHttpHeaderValue('=?base64?SGVsbG8sIOS4lueVjA==?=')).toBe('Hello, 世界');

    expect(splitCommandLine('node server.js "" \'\' "arg with spaces"')).toEqual([
      'node',
      'server.js',
      '',
      '',
      'arg with spaces',
    ]);
    expect(await runCli(['--unknown-flag'])).toBe(2);
    expect(await runCli(['--url=http://127.0.0.1:1/mcp', '--format=bogus'])).toBe(2);

    const sse = parseLastSseJsonFrame('event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\ndata: [DONE]\n\n');
    expect(sse).toEqual({ jsonrpc: '2.0', id: 1, result: {} });

    // Fractional ttlMs (e.g. 1.5) violates official MCP 2026-07-28 schema.json ("type": "integer")
    const floatTtlTarget = {
      kind: 'handler' as const,
      name: 'float-ttl-mcp',
      handle: (msg: JsonRpcRequest | JsonRpcNotification): JsonRpcResponse | null => {
        if (!('id' in msg)) return null;
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            resultType: 'complete',
            supportedVersions: ['2026-07-28'],
            capabilities: {},
            ttlMs: 1.5,
            cacheScope: 'public',
          },
        };
      },
    };
    const floatReport = await runMcpConformance(floatTtlTarget, { revisions: ['2026-07-28'] });
    expect(floatReport.passed).toBe(false);
    expect(floatReport.revisions[0]?.checks[0]?.message).toContain('integer ttlMs >= 0');
  });

  it('catches JSON-RPC id correlation mismatches, notification violations, and supports native Vitest toPassMcpConformance typing', async () => {
    const mismatchedIdTarget = {
      kind: 'handler' as const,
      name: 'bad-id-mcp',
      handle: (msg: JsonRpcRequest | JsonRpcNotification): JsonRpcResponse | null => {
        if (!('id' in msg)) return null;
        return {
          jsonrpc: '2.0',
          id: 999999,
          result: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            serverInfo: { name: 'bad-id', version: '0.0.1' },
          },
        };
      },
    };
    const idReport = await runMcpConformance(mismatchedIdTarget, { revisions: ['2025-11-25'] });
    expect(idReport.passed).toBe(false);
    expect(idReport.revisions[0]?.checks[0]?.message).toContain('id mismatch');

    const buggyTarget = {
      kind: 'handler' as const,
      name: 'buggy-mcp',
      handle: (msg: JsonRpcRequest | JsonRpcNotification): JsonRpcResponse | null => {
        if (!('id' in msg)) {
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

    // Native TypeScript augmentation — zero `as unknown as` cast needed!
    await expect(buggyTarget).toPassMcpConformance({
      revisions: ['2025-11-25'],
      expectedFailures: ['MCP-002', 'MCP-004'],
    });
  });

  it('ignores server-sent Stdio JSON-RPC notifications before replies, fails fast on early exit, drains >300 KB stderr, and runs CLI via symlink', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'vmc-stdio-'));
    try {
      const serverScript = join(dir, 'stdio-mcp-server.mjs');
      await writeFile(
        serverScript,
        `import { createInterface } from 'node:readline';
// Write 320 KB to stderr on startup to test pipe backpressure draining
process.stderr.write('S'.repeat(320 * 1024) + '\\n');
process.stdout.write('non-json startup banner\\n');
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const msg = JSON.parse(line);
  if (!('id' in msg)) return;
  // Emit an unsolicited server-initiated JSON-RPC notification BEFORE every response!
  process.stdout.write(JSON.stringify({
    jsonrpc: '2.0',
    method: 'notifications/message',
    params: { level: 'info', data: 'progress for ' + msg.method }
  }) + '\\n');
  // Emit another 64 KB to stderr per request
  process.stderr.write('R'.repeat(64 * 1024) + '\\n');
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: 'stdio-heavy-stderr', version: '1.0.0' }
      }
    }) + '\\n');
  } else if (msg.method === 'ping') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }) + '\\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [{ name: 'echo_utf8', description: 'UTF-8 echo', inputSchema: { type: 'object', properties: {} } }]
      }
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    if (msg.params?.name !== 'echo_utf8') {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Unknown tool' } }) + '\\n');
    } else {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { content: [{ type: 'text', text: '🚀héllo-мир' }] }
      }) + '\\n');
    }
  } else {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Not found' } }) + '\\n');
  }
});
`,
        'utf8',
      );

      const stdioReport = await runMcpConformance(
        {
          kind: 'stdio',
          command: process.execPath,
          args: [serverScript],
        },
        {
          revisions: ['2025-11-25'],
          sampleToolCalls: [{ name: 'echo_utf8' }],
        },
      );
      expect(stdioReport.passed).toBe(true);

      // Early-exiting Stdio server must fail all subsequent checks quickly (< 1000ms, never waiting 5000ms timeouts per check)
      const crashScript = join(dir, 'crash-stdio.mjs');
      await writeFile(crashScript, 'process.stderr.write("fatal boot failure\\n"); process.exit(2);\n', 'utf8');
      const t0 = performance.now();
      const crashReport = await runMcpConformance(
        { kind: 'stdio', command: process.execPath, args: [crashScript], timeoutMs: 4000 },
        { revisions: ['2025-11-25'] },
      );
      const crashElapsed = performance.now() - t0;
      expect(crashReport.passed).toBe(false);
      expect(crashElapsed).toBeLessThan(1500);
      expect(crashReport.revisions[0]?.checks[0]?.message).toContain('exited early');

      // Test symlinked bin CLI with quoted --stdio path and --flag=value syntax
      const symlinkBin = join(dir, 'vitest-mcp-conformance-bin');
      await symlink(resolve('dist/cli.js'), symlinkBin);
      const { stdout } = await execFileAsync(process.execPath, [
        symlinkBin,
        `--stdio="${process.execPath}" "${serverScript}"`,
        '--revisions=2025-11-25',
        '--format=json',
      ]);
      const parsedCli = JSON.parse(stdout) as { passed: boolean };
      expect(parsedCli.passed).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('streams keep-alive SSE without hanging, ignores trailing SSE notifications, sends 2025-11-25 HTTP DELETE teardown, and redacts .ts.net / ULA IPv6 via har-kit v0.1.1', async () => {
    // 1. Unit test parseLastSseJsonFrame with trailing server notification + colliding-id server request
    const rawWithTrailing = [
      'event: message\ndata: {"jsonrpc":"2.0","id":7,"method":"roots/list"}',
      'event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}',
      'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"trailing"}}',
    ].join('\n\n') + '\n\n';
    expect(parseLastSseJsonFrame(rawWithTrailing, 7)).toEqual({
      jsonrpc: '2.0',
      id: 7,
      result: { ok: true },
    });

    // 2. RFC 9728 path-scoped protected resource metadata (/.well-known/oauth-protected-resource/mcp)
    const oauth = await startMockOAuth21Server();
    try {
      const scopedMeta = await fetch(`${oauth.issuerUrl}/.well-known/oauth-protected-resource/mcp`);
      expect(scopedMeta.status).toBe(200);
      const scopedJson = (await scopedMeta.json()) as { resource: string; authorization_servers: string[] };
      expect(scopedJson.resource).toBe(`${oauth.issuerUrl}/mcp`);
      expect(scopedJson.authorization_servers).toEqual([oauth.issuerUrl]);
    } finally {
      await oauth.close();
    }

    // 3. Keep-alive SSE HTTP server that NEVER calls res.end() on SSE responses + tracks HTTP DELETE teardown
    const openSockets = new Set<import('node:net').Socket>();
    const openResponses = new Set<import('node:http').ServerResponse>();
    let deleteSessionHeader: string | undefined;

    const sseKeepAliveServer = createServer((req, res) => {
      if (req.method === 'DELETE') {
        deleteSessionHeader = typeof req.headers['mcp-session-id'] === 'string' ? req.headers['mcp-session-id'] : undefined;
        res.writeHead(204).end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as JsonRpcRequest | JsonRpcNotification;
        if (!('id' in msg)) {
          res.writeHead(202).end();
          return;
        }

        let reply: JsonRpcResponse;
        if (msg.method === 'initialize') {
          reply = {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              protocolVersion: '2025-11-25',
              capabilities: { tools: {} },
              serverInfo: { name: 'keepalive-sse-mcp', version: '1.0.0' },
            },
          };
        } else if (msg.method === 'ping') {
          reply = { jsonrpc: '2.0', id: msg.id, result: {} };
        } else if (msg.method === 'tools/list') {
          reply = {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              tools: [
                {
                  name: 'net_diag',
                  description: 'Returns internal host info',
                  inputSchema: { type: 'object', properties: {} },
                },
              ],
            },
          };
        } else if (msg.method === 'tools/call') {
          if (msg.params?.['name'] !== 'net_diag') {
            reply = { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Unknown tool' } };
          } else {
            reply = {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                content: [
                  {
                    type: 'text',
                    text: 'Connected to build-node.tail99a1.ts.net on [fd00::1234]:8443',
                  },
                ],
              },
            };
          }
        } else {
          reply = { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } };
        }

        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'cache-control': 'no-cache',
          connection: 'keep-alive',
          'mcp-session-id': 'sess-keepalive-2025',
        });
        openResponses.add(res);
        res.on('close', () => openResponses.delete(res));

        // Emit leading notification, actual response, and trailing notification in open SSE stream (NO res.end()!)
        res.write(
          'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":10}}\n\n',
        );
        setTimeout(() => {
          if (!res.writableEnded && !res.destroyed) {
            res.write(
              `event: message\ndata: ${JSON.stringify(reply)}\n\n` +
                'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"after-reply"}}\n\n',
            );
          }
        }, 10);
      });
    });
    sseKeepAliveServer.on('connection', (sock) => {
      openSockets.add(sock);
      sock.on('close', () => openSockets.delete(sock));
    });

    await new Promise<void>((resolve) => sseKeepAliveServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (sseKeepAliveServer.address() as AddressInfo).port;

    try {
      const t0 = performance.now();
      // Omit revisions option to verify default revisions === ['2025-11-25']
      const report = await runMcpConformance(
        {
          kind: 'http',
          url: `http://127.0.0.1:${port}/mcp`,
          timeoutMs: 3000,
        },
        {
          sampleToolCalls: [{ name: 'net_diag' }],
          recordHar: true,
        },
      );
      const elapsed = performance.now() - t0;

      expect(report.passed).toBe(true);
      expect(report.revisions.map((r) => r.revision)).toEqual(['2025-11-25']);
      expect(elapsed).toBeLessThan(1500);
      expect(deleteSessionHeader).toBe('sess-keepalive-2025');

      const harJson = JSON.stringify(report.sanitizedHar);
      expect(harJson).not.toContain('tail99a1.ts.net');
      expect(harJson).not.toContain('fd00::1234');
      expect(scanHarLeaks(report.sanitizedHar!)).toHaveLength(0);
    } finally {
      for (const r of openResponses) {
        r.destroy();
      }
      for (const s of openSockets) {
        s.destroy();
      }
      await new Promise<void>((resolve) => sseKeepAliveServer.close(() => resolve()));
    }
  });

  it('supports SDK-compatible { kind: "in-memory", transport } linked pairs and warns when --har is combined with --stdio', async () => {
    // Minimal linked transport pair matching @modelcontextprotocol/sdk InMemoryTransport.createLinkedPair()
    function createLinkedInMemoryPair() {
      const client: import('../src/types.js').McpJsonRpcTransportLike = {
        async start() {},
        async send(msg) {
          queueMicrotask(() => server.onmessage?.(msg));
        },
        async close() {
          client.onclose?.();
          server.onclose?.();
        },
      };
      const server: import('../src/types.js').McpJsonRpcTransportLike = {
        async start() {},
        async send(msg) {
          queueMicrotask(() => client.onmessage?.(msg));
        },
        async close() {
          server.onclose?.();
          client.onclose?.();
        },
      };
      return [client, server] as const;
    }

    const dispatch = createStrictDualEraDispatcher(false);
    const [clientTransport, serverTransport] = createLinkedInMemoryPair();
    let closed = false;
    clientTransport.onclose = () => {
      closed = true;
    };

    serverTransport.onmessage = (raw) => {
      const msg = raw as JsonRpcRequest | JsonRpcNotification;
      if ('id' in msg) {
        // Send an unsolicited notification first to ensure in-memory transport ignores it
        void serverTransport.send({
          jsonrpc: '2.0',
          method: 'notifications/message',
          params: { level: 'debug', data: 'in-memory progress' },
        });
      }
      const { response } = dispatch(msg, { 'mcp-protocol-version': '2025-11-25' });
      if (response) {
        void serverTransport.send(response as unknown as JsonRpcRequest);
      }
    };

    const report = await runMcpConformance(
      {
        kind: 'in-memory',
        name: 'sdk-linked-pair',
        transport: clientTransport,
      },
      {
        sampleToolCalls: [{ name: 'add_numbers', arguments: { a: 4, b: 5 } }],
      },
    );
    expect(report.passed).toBe(true);
    expect(report.targetDescription).toBe('sdk-linked-pair');
    expect(closed).toBe(true);

    // Verify CLI warning on --stdio + --har
    const dir = await mkdtemp(join(tmpdir(), 'vmc-warn-'));
    try {
      const script = join(dir, 'noop-mcp.mjs');
      await writeFile(
        script,
        `import { createInterface } from 'node:readline';
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const m = JSON.parse(line);
  if (!('id' in m)) return;
  if (m.method === 'initialize') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'noop', version: '1.0.0' } } }) + '\\n');
  } else if (m.method === 'ping') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: {} }) + '\\n');
  } else if (m.method === 'tools/list') {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { tools: [] } }) + '\\n');
  } else {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'Not found' } }) + '\\n');
  }
});
`,
        'utf8',
      );
      const stderrChunks: string[] = [];
      const origWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: string | Uint8Array) => {
        stderrChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
        return true;
      }) as typeof process.stderr.write;
      try {
        const code = await runCli([
          '--stdio',
          `"${process.execPath}" "${script}"`,
          '--har',
          join(dir, 'ignored.har'),
          '--format',
          'json',
          '-o',
          join(dir, 'report.json'),
        ]);
        expect(code).toBe(0);
      } finally {
        process.stderr.write = origWrite;
      }
      expect(stderrChunks.join('')).toContain('ignoring --har for --stdio target');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('fails fast on illegal notification reply over keep-alive SSE and on in-memory transport close', async () => {
    const sockets = new Set<import('node:net').Socket>();
    const badNotifServer = createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
        res.write('event: message\ndata: {"jsonrpc":"2.0","id":null,"result":{"illegal":true}}\n\n');
      });
    });
    badNotifServer.on('connection', (s) => {
      sockets.add(s);
      s.on('close', () => sockets.delete(s));
    });
    await new Promise<void>((resolve) => badNotifServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (badNotifServer.address() as AddressInfo).port;
    try {
      const t0 = performance.now();
      const rep = await runMcpConformance({
        kind: 'http',
        url: `http://127.0.0.1:${port}/mcp`,
        timeoutMs: 2500,
      });
      const elapsed = performance.now() - t0;
      const mcp002 = rep.revisions[0]?.checks.find((c) => c.id === 'MCP-002');
      expect(mcp002?.status).toBe('failed');
      expect(elapsed).toBeLessThan(1500);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => badNotifServer.close(() => resolve()));
    }

    const closingTransport: import('../src/types.js').McpJsonRpcTransportLike = {
      async send() {
        queueMicrotask(() => closingTransport.onclose?.());
      },
    };
    const t1 = performance.now();
    const closeRep = await runMcpConformance({
      kind: 'in-memory',
      transport: closingTransport,
      timeoutMs: 2500,
    });
    expect(closeRep.passed).toBe(false);
    expect(closeRep.revisions[0]?.checks[0]?.message).toContain('closed while awaiting response');
    expect(performance.now() - t1).toBeLessThan(1000);
  });
});
