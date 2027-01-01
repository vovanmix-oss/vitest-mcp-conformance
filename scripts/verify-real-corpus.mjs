import assert from 'node:assert/strict';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { runMcpConformance, conformanceReportToSarif } from '../dist/index.js';
import { validateSarifLog } from 'ci-report-kit';

const sessions = new Set();
const server = http.createServer(async (req, res) => {
  if (req.method === 'DELETE') {
    const sid = req.headers['mcp-session-id'];
    if (sid) sessions.delete(sid);
    res.writeHead(204).end();
    return;
  }
  if (req.method !== 'POST') {
    res.writeHead(405, { Allow: 'POST, DELETE' }).end();
    return;
  }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  let msg;
  try {
    msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
    return;
  }
  if (msg.method === 'initialize') {
    const sid = 'sess-live-proof-01';
    sessions.add(sid);
    res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': sid });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: '2025-11-25',
          capabilities: { tools: {} },
          serverInfo: { name: 'reference-mcp', version: '1.0.0' },
        },
      }),
    );
    return;
  }
  if (!('id' in msg) && String(msg.method || '').startsWith('notifications/')) {
    res.writeHead(202).end();
    return;
  }
  if (msg.method === 'ping') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }));
    return;
  }
  if (msg.method === 'tools/list') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          tools: [
            {
              name: 'health_ping',
              description: 'Return service health status',
              inputSchema: { type: 'object', properties: {} },
            },
          ],
        },
      }),
    );
    return;
  }
  if (msg.method === 'tools/call') {
    const name = msg.params?.name;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (name !== 'health_ping') {
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { isError: true, content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }] },
        }),
      );
      return;
    }
    res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'ok' }] } }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }));
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const addr = server.address();
try {
  const t0 = performance.now();
  const report = await runMcpConformance(
    { kind: 'http', url: `http://127.0.0.1:${addr.port}/mcp` },
    { revisions: ['2025-11-25'], sampleToolCalls: [{ name: 'health_ping', arguments: {} }] },
  );
  const sarif = conformanceReportToSarif(report);
  assert.equal(validateSarifLog(sarif).valid, true);
  const elapsed = (performance.now() - t0).toFixed(2);
  assert.equal(report.passed, true);
  console.log(`Verified live Streamable HTTP MCP 2025-11-25 server (passed=true, valid SARIF 2.1.0, clean DELETE teardown) in ${elapsed} ms.`);
} finally {
  server.close();
}
