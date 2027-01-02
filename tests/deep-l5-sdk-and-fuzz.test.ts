import { createServer } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import '../src/vitest.js';
import {
  computePkceS256Challenge,
  conformanceReportToJUnit,
  conformanceReportToSarif,
  createTransportSession,
  decodeMcpHttpHeaderValue,
  encodeMcpHttpHeaderValue,
  formatConformanceMarkdownReport,
  isValidRedirectUri,
  mcpConformanceMatchers,
  normalizeTranscript,
  renderConformanceBadgeSvg,
  runMcpConformance,
  startMockOAuth21Server,
  type ConformanceSuiteReport,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from '../src/index.js';
import { runCli, splitCommandLine } from '../src/cli.js';
import { PACKAGE_VERSION } from '../src/version.js';

describe('Deep L5: Real @modelcontextprotocol/sdk Interoperability & Adversarial Coverage', () => {
  it('passes full conformance against a real @modelcontextprotocol/sdk McpServer over InMemoryTransport and StreamableHTTPServerTransport (SSE & JSON)', async () => {
    const buildSdkServer = (): McpServer => {
      const srv = new McpServer({ name: 'real-sdk-server', version: '1.0.0' });
      srv.tool('sum_ints', 'Add two integers', { a: z.number(), b: z.number() }, async ({ a, b }) => ({
        content: [{ type: 'text', text: String(a + b) }],
      }));
      return srv;
    };

    // 1. Real SDK InMemoryTransport
    const memServer = buildSdkServer();
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    await memServer.connect(serverTx);
    try {
      await expect({
        kind: 'in-memory',
        name: 'real-mcp-sdk-inmemory',
        transport: clientTx as never,
      }).toPassMcpConformance({
        sampleToolCalls: [{ name: 'sum_ints', arguments: { a: 7, b: 13 } }],
      });
    } finally {
      await memServer.close();
    }

    // 2. Real SDK StreamableHTTPServerTransport (SSE mode + JSON mode)
    for (const enableJsonResponse of [false, true]) {
      const httpMcp = buildSdkServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => 'sdk-sess-0001',
        enableJsonResponse,
      });
      await httpMcp.connect(transport);
      const httpServer = createServer((req, res) => {
        void transport.handleRequest(req, res);
      });
      await new Promise<void>((r) => httpServer.listen(0, '127.0.0.1', () => r()));
      const port = (httpServer.address() as AddressInfo).port;
      try {
        await expect(`http://127.0.0.1:${port}/mcp`).toPassMcpConformance({
          sampleToolCalls: [{ name: 'sum_ints', arguments: { a: 10, b: 32 } }],
        });
      } finally {
        await transport.close();
        await httpMcp.close();
        await new Promise<void>((r) => httpServer.close(() => r()));
      }
    }
  });

  it('escapes XML injection in SVG badges and pipe/backtick/newline injection in Markdown tables', () => {
    const fakeReport: ConformanceSuiteReport = {
      passed: false,
      targetDescription: 'http://evil.test/mcp`\n|injected',
      revisions: [
        {
          revision: '2025-11-25"><script>alert(1)</script>' as never,
          passed: false,
          checks: [
            {
              id: 'MCP-001|X',
              revision: '2025-11-25',
              title: 'Check `title` | with\nnewline',
              status: 'failed',
              durationMs: 12,
              message: 'boom',
            },
          ],
        },
      ],
      normalizedTranscript: [],
    };
    const svg = renderConformanceBadgeSvg(fakeReport);
    expect(svg).not.toContain('<script>');
    expect(svg).toContain('&lt;script&gt;');
    expect(svg).toContain('#b91c1c');
    expect(svg).toContain('conformance failing');

    const emptyRevSvg = renderConformanceBadgeSvg({ ...fakeReport, passed: true, revisions: [] });
    expect(emptyRevSvg).toContain('MCP 2025-11-25');

    const md = formatConformanceMarkdownReport(fakeReport);
    expect(md).toContain('Check \\`title\\` \\| with newline');
    expect(md).toContain('MCP-001\\|X');
  });

  it('reaps grandchild processes spawned by a wrapper stdio command on session close/timeout', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'vmc-pgid-'));
    const portFile = join(dir, 'grandchild.port');
    const gcJs = join(dir, 'grandchild.mjs');
    const wrapperJs = join(dir, 'wrapper.mjs');
    await writeFile(
      gcJs,
      [
        "import { createServer } from 'node:http';",
        "import { writeFileSync } from 'node:fs';",
        "const srv = createServer((_req, res) => res.end('alive'));",
        `srv.listen(0, '127.0.0.1', () => writeFileSync(${JSON.stringify(portFile)}, String(srv.address().port)));`,
      ].join('\n'),
      'utf8',
    );
    await writeFile(
      wrapperJs,
      [
        "import { spawn } from 'node:child_process';",
        `spawn(process.execPath, [${JSON.stringify(gcJs)}], { stdio: 'ignore' });`,
        'setInterval(() => {}, 10000);',
      ].join('\n'),
      'utf8',
    );

    try {
      const report = await runMcpConformance({
        kind: 'stdio',
        command: process.execPath,
        args: [wrapperJs],
        timeoutMs: 250,
      });
      expect(report.passed).toBe(false);
      const gcPort = Number((await readFile(portFile, 'utf8')).trim());
      expect(Number.isInteger(gcPort) && gcPort > 0).toBe(true);

      // Verify grandchild listening socket is torn down immediately by process-group kill
      let reachable = true;
      for (let i = 0; i < 15; i++) {
        try {
          await fetch(`http://127.0.0.1:${gcPort}/`, { signal: AbortSignal.timeout(100) });
          await new Promise((r) => setTimeout(r, 20));
        } catch {
          reachable = false;
          break;
        }
      }
      expect(reachable).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('validates MCP-001 protocolVersion/capabilities, MCP-002 HTTP 202 requirement, MCP-005 nextCursor pagination, and SSE id matching', async () => {
    // 1. Bogus protocolVersion & HTTP 200 notification must fail MCP-001 & MCP-002
    const badSrv = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as JsonRpcRequest | JsonRpcNotification;
        if (!('id' in msg)) {
          res.writeHead(200).end(); // Illegal HTTP 200 for notification!
          return;
        }
        if (msg.method === 'initialize') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: { protocolVersion: '1999-01-01', serverInfo: { name: 'bad' } },
            }),
          );
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nf' } }));
      });
    });
    await new Promise<void>((r) => badSrv.listen(0, '127.0.0.1', () => r()));
    const badPort = (badSrv.address() as AddressInfo).port;
    try {
      const rep = await runMcpConformance({ kind: 'http', url: `http://127.0.0.1:${badPort}/mcp` });
      expect(rep.passed).toBe(false);
      const byId = new Map(rep.revisions[0]!.checks.map((c) => [c.id, c]));
      expect(byId.get('MCP-001')?.status).toBe('failed');
      expect(byId.get('MCP-002')?.status).toBe('failed');

      const matchRes = await mcpConformanceMatchers.toPassMcpConformance(
        `http://127.0.0.1:${badPort}/mcp`,
      );
      expect(matchRes.pass).toBe(false);
      expect(matchRes.message()).toContain('found failures:');
    } finally {
      await new Promise<void>((r) => badSrv.close(() => r()));
    }

    // 2. Paginated tools/list + SSE stream emitting an earlier mismatched id frame before the matching id frame
    const pagedSrv = createServer((req, res) => {
      if (req.method === 'DELETE') {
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
            result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'paged', version: '1' } },
          };
        } else if (msg.method === 'ping') {
          reply = { jsonrpc: '2.0', id: msg.id, result: {} };
        } else if (msg.method === 'tools/list') {
          const cursor = msg.params?.['cursor'];
          if (!cursor) {
            reply = {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                tools: [{ name: 't1', inputSchema: { type: 'object', properties: {} } }],
                nextCursor: 'page-2',
              },
            };
          } else {
            reply = {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                tools: [{ name: 't2', inputSchema: { type: 'object', properties: {} } }],
              },
            };
          }
        } else if (msg.method === 'tools/call') {
          const name = msg.params?.['name'];
          reply =
            name === 't2'
              ? { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'from-page-2' }] } }
              : { jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: 'unknown' }] } };
        } else {
          reply = { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nf' } };
        }

        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: 99999, result: {} })}\n\n`);
        res.end(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
      });
    });
    await new Promise<void>((r) => pagedSrv.listen(0, '127.0.0.1', () => r()));
    const pagedPort = (pagedSrv.address() as AddressInfo).port;
    try {
      const rep = await runMcpConformance(
        { kind: 'http', url: `http://127.0.0.1:${pagedPort}/mcp` },
        { sampleToolCalls: [{ name: 't2' }] },
      );
      expect(rep.passed).toBe(true);
      expect(rep.sanitizedHar?.log.creator.version).toBe(PACKAGE_VERSION);
    } finally {
      await new Promise<void>((r) => pagedSrv.close(() => r()));
    }

    // 3. Cycle in nextCursor fails MCP-005 cleanly
    const cycleRep = await runMcpConformance({
      kind: 'handler',
      handle(msg) {
        if (!('id' in msg)) return null;
        if (msg.method === 'initialize') {
          return {
            jsonrpc: '2.0',
            id: msg.id,
            result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'c', version: '1' } },
          };
        }
        if (msg.method === 'ping') return { jsonrpc: '2.0', id: msg.id, result: {} };
        if (msg.method === 'tools/list') {
          return { jsonrpc: '2.0', id: msg.id, result: { tools: [], nextCursor: 'same-cursor' } };
        }
        return { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nf' } };
      },
    });
    expect(cycleRep.passed).toBe(false);
    expect(cycleRep.revisions[0]!.checks.find((c) => c.id === 'MCP-005')?.message).toContain('cycle');
  });

  it('enforces OAuth 2.1 access token & auth code TTLs and exercises error branches', async () => {
    const oauth = await startMockOAuth21Server({ tokenTtlMs: 40, codeTtlMs: 40 });
    try {
      // Invalid registration bodies
      const badJsonReg = await fetch(oauth.registerEndpoint, { method: 'POST', body: '{bad' });
      expect(badJsonReg.status).toBe(400);
      const arrReg = await fetch(oauth.registerEndpoint, { method: 'POST', body: '[]' });
      expect(arrReg.status).toBe(400);
      const badUriReg = await fetch(oauth.registerEndpoint, {
        method: 'POST',
        body: JSON.stringify({ redirect_uris: ['javascript:alert(1)'] }),
      });
      expect(badUriReg.status).toBe(400);

      // Valid registration + code expiration test
      const reg = (await (
        await fetch(oauth.registerEndpoint, {
          method: 'POST',
          body: JSON.stringify({ redirect_uris: ['http://127.0.0.1:9999/cb'] }),
        })
      ).json()) as { client_id: string };
      const verifier = 'v'.repeat(43);
      const challenge = computePkceS256Challenge(verifier);

      // Bad resource indicator at /authorize
      const badAuthRes = await fetch(
        `${oauth.authorizeEndpoint}?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/cb')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://127.0.0.1/res#frag')}`,
        { redirect: 'manual' },
      );
      expect(badAuthRes.status).toBe(400);

      // Expired code
      const expCode = oauth.issueCodeWithPkce({
        clientId: reg.client_id,
        redirectUri: 'http://127.0.0.1:9999/cb',
        codeChallenge: challenge,
      });
      await new Promise((r) => setTimeout(r, 60));
      const expCodeResp = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: expCode,
          code_verifier: verifier,
          client_id: reg.client_id,
          redirect_uri: 'http://127.0.0.1:9999/cb',
        }),
      });
      expect(expCodeResp.status).toBe(400);

      // Valid token that expires after 40ms
      const freshCode = oauth.issueCodeWithPkce({
        clientId: reg.client_id,
        redirectUri: 'http://127.0.0.1:9999/cb',
        codeChallenge: challenge,
      });
      const tokResp = (await (
        await fetch(oauth.tokenEndpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            grant_type: 'authorization_code',
            code: freshCode,
            code_verifier: verifier,
            client_id: reg.client_id,
            redirect_uri: 'http://127.0.0.1:9999/cb',
          }),
        })
      ).json()) as { access_token: string };
      expect(oauth.verifyBearerHeader(`Bearer ${tokResp.access_token}`)).toBe(true);
      await new Promise((r) => setTimeout(r, 60));
      expect(oauth.verifyBearerHeader(`Bearer ${tokResp.access_token}`)).toBe(false);

      // Bad /token payloads & 404
      expect((await fetch(oauth.tokenEndpoint, { method: 'POST', body: '{bad' })).status).toBe(400);
      expect((await fetch(oauth.tokenEndpoint, { method: 'POST', body: '[]' })).status).toBe(400);
      expect(
        (await fetch(oauth.tokenEndpoint, { method: 'POST', body: 'grant_type=client_credentials' })).status,
      ).toBe(400);
      expect((await fetch(`${oauth.issuerUrl}/unknown`)).status).toBe(404);
    } finally {
      await oauth.close();
    }

    expect(isValidRedirectUri('https://app.example.com/cb')).toBe(true);
    expect(isValidRedirectUri('cursor://mcp/callback')).toBe(true);
    expect(isValidRedirectUri('http://evil.example.com/cb')).toBe(false);
    expect(isValidRedirectUri('not a url')).toBe(false);
  });

  it('exercises CLI formats, badge, HAR, GITHUB_STEP_SUMMARY, and exit code 2 on usage/transport errors', async () => {
    expect(splitCommandLine('node "my \\"quoted\\" arg.js" \'single\'')).toEqual([
      'node',
      'my "quoted" arg.js',
      'single',
    ]);
    expect(() => splitCommandLine('node "unterminated')).toThrow(/Unterminated quote/);

    expect(await runCli(['--help'])).toBe(0);
    expect(await runCli(['--unknown'])).toBe(2);
    expect(await runCli(['positional'])).toBe(2);
    expect(await runCli(['--url'])).toBe(2);
    expect(await runCli(['--url', '--stdio'])).toBe(2);
    expect(await runCli(['--stdio', '   '])).toBe(2);
    expect(await runCli(['--url', 'http://127.0.0.1:9', '--stdio', 'echo'])).toBe(2);
    expect(await runCli(['--url', 'http://127.0.0.1:9', '--revisions', '1999-01-01'])).toBe(2);
    expect(await runCli(['--url', 'http://127.0.0.1:9', '--format', 'bogus'])).toBe(2);

    // Unreachable port returns exit code 2 (TransportConnectionError)
    expect(await runCli(['--url', 'http://127.0.0.1:1/mcp', '--format', 'json'])).toBe(2);
    // Missing binary on --stdio returns exit code 2
    expect(await runCli(['--stdio', '/nonexistent_mcp_binary_xyz'])).toBe(2);

    // Live server CLI run across sarif, junit, markdown, json, text + badge + har + GITHUB_STEP_SUMMARY
    const srv = createServer((req, res) => {
      if (req.method === 'DELETE') {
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
        if (msg.method === 'initialize') {
          res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'cli-sess' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: { protocolVersion: '2025-11-25', capabilities: {}, serverInfo: { name: 'cli', version: '1' } },
            }),
          );
          return;
        }
        if (msg.method === 'ping') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }));
          return;
        }
        if (msg.method === 'tools/list') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nf' } }));
      });
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as AddressInfo).port;
    const dir = await mkdtemp(join(tmpdir(), 'vmc-cli-'));
    const prevSummary = process.env['GITHUB_STEP_SUMMARY'];
    const summaryPath = join(dir, 'summary.md');
    process.env['GITHUB_STEP_SUMMARY'] = summaryPath;

    try {
      const url = `http://127.0.0.1:${port}/mcp`;
      for (const fmt of ['text', 'json', 'sarif', 'junit', 'markdown']) {
        const out = join(dir, `out.${fmt}`);
        const badge = join(dir, `badge-${fmt}.svg`);
        const har = join(dir, `trace-${fmt}.har`);
        const code = await runCli([
          `--url=${url}`,
          '--auth-header',
          'Bearer secret-tok',
          '--revisions',
          '2025-11-25',
          '--format',
          fmt,
          '--badge',
          badge,
          '--har',
          har,
          '-o',
          out,
        ]);
        expect(code).toBe(0);
        expect((await readFile(out, 'utf8')).length).toBeGreaterThan(10);
      }
      expect((await readFile(summaryPath, 'utf8'))).toContain('MCP Wire Conformance');
    } finally {
      if (prevSummary === undefined) delete process.env['GITHUB_STEP_SUMMARY'];
      else process.env['GITHUB_STEP_SUMMARY'] = prevSummary;
      await new Promise<void>((r) => srv.close(() => r()));
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('exercises SEP-2243 x-mcp-header validation, transport session helpers, expectedFailures SARIF/JUnit, and fast-check properties', async () => {
    // 1. Property fuzzing: encodeMcpHttpHeaderValue -> decodeMcpHttpHeaderValue roundtrip & normalizeTranscript key-order invariance
    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 120 }), (s) => {
        expect(decodeMcpHttpHeaderValue(encodeMcpHttpHeaderValue(s))).toBe(s);
      }),
      { numRuns: 300 },
    );

    fc.assert(
      fc.property(fc.dictionary(fc.string({ minLength: 1, maxLength: 12 }), fc.string()), (dict) => {
        const keys = Object.keys(dict);
        const revObj: Record<string, string> = {};
        for (const k of [...keys].reverse()) revObj[k] = dict[k]!;
        const n1 = normalizeTranscript([{ revision: '2025-11-25', direction: 'client->server', payload: dict }]);
        const n2 = normalizeTranscript([{ revision: '2025-11-25', direction: 'client->server', payload: revObj }]);
        expect(JSON.stringify(n1)).toBe(JSON.stringify(n2));
      }),
      { numRuns: 200 },
    );

    // 2. UUID + ISO timestamp normalization
    const norm = normalizeTranscript([
      {
        revision: '2025-11-25',
        direction: 'server->client',
        payload: {
          b: '2027-01-01T12:00:00.123Z',
          a: '550e8400-e29b-41d4-a716-446655440000',
        },
      },
    ]);
    expect(JSON.stringify(norm[0]!.payload)).toBe('{"a":"<UUID_1>","b":"<TIMESTAMP_1>"}');

    // 3. Expected failures SARIF & JUnit conversion + 2026-07-28 x-mcp-header validation branches
    const rep = await runMcpConformance(
      {
        kind: 'handler',
        handle(msg) {
          if (!('id' in msg)) return null;
          if (msg.method === 'server/discover') {
            return {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                resultType: 'complete',
                ttlMs: 1000,
                cacheScope: 'public',
                supportedVersions: ['2026-07-28'],
                capabilities: { tools: {} },
              },
            };
          }
          if (msg.method === 'tools/list') {
            return {
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                resultType: 'complete',
                ttlMs: 1000,
                cacheScope: 'private',
                tools: [
                  {
                    name: 'bad_hdr',
                    inputSchema: {
                      type: 'object',
                      anyOf: [{ properties: { x: { type: 'string', 'x-mcp-header': 'BadLoc' } } }],
                    },
                  },
                ],
              },
            };
          }
          return { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'nf' } };
        },
      },
      { revisions: ['2026-07-28'], expectedFailures: ['2026-07-28:MCP-005'] },
    );
    expect(rep.passed).toBe(true);
    const sarif = conformanceReportToSarif(rep);
    expect(sarif.runs[0]!.results[0]!.level).toBe('note');
    const junit = conformanceReportToJUnit(rep);
    expect(junit.failures).toBe(0);

    // 4. Transport session direct helpers (sendRequest, setSessionId, getSessionId, resources/read mcp-name)
    const txTranscript: never[] = [];
    const sess = await createTransportSession(
      {
        kind: 'handler',
        handle(msg, headers) {
          if (!('id' in msg)) return null;
          return { jsonrpc: '2.0', id: msg.id, result: { headers } };
        },
      },
      '2026-07-28',
      txTranscript,
      false,
    );
    sess.setSessionId('ignored-in-2026');
    expect(sess.getSessionId()).toBeUndefined();
    const resRead = await sess.sendRequest('resources/read', { uri: 'file:///hello-世界.txt' });
    expect((resRead.result as { headers: Record<string, string> }).headers['mcp-name']).toContain('=?base64?');
    await sess.close();
  });
});
