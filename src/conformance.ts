import { mergeHarList, normalizeTranscript } from './snapshot.js';
import { createTransportSession } from './transports.js';
import type {
  ConformanceCheckResult,
  ConformanceOptions,
  ConformanceRevisionReport,
  ConformanceSuiteReport,
  JsonRpcResponse,
  McpProtocolRevision,
  McpTransportTarget,
  TranscriptStep,
} from './types.js';
import { SarifBuilder, sarifToJUnit, type JUnitTestSuites, type SarifLog } from 'ci-report-kit';
import type { Har } from 'har-kit';

/**
 * Executes the dual-revision (`2025-11-25` stateful + `2026-07-28` stateless)
 * Model Context Protocol wire-conformance suite against an in-memory, HTTP, or Stdio server.
 */
export async function runMcpConformance(
  target: McpTransportTarget,
  options: ConformanceOptions = {},
): Promise<ConformanceSuiteReport> {
  const revisions: McpProtocolRevision[] = options.revisions ?? ['2025-11-25', '2026-07-28'];
  const expectedFailures = new Set(options.expectedFailures ?? []);
  const maxLatency = options.maxCheckLatencyMs ?? 5000;
  const recordHar = options.recordHar ?? target.kind === 'http';

  const rawTranscript: TranscriptStep[] = [];
  const revisionReports: ConformanceRevisionReport[] = [];
  const collectedHars: Har[] = [];

  for (const revision of revisions) {
    const checks: ConformanceCheckResult[] = [];
    const session = await createTransportSession(target, revision, rawTranscript, recordHar);
    let serverCapabilities: Record<string, unknown> = {};

    const runCheck = async (id: string, title: string, fn: () => Promise<void>): Promise<void> => {
      const fullKey = `${revision}:${id}`;
      const t0 = performance.now();
      try {
        await fn();
        const durationMs = Number((performance.now() - t0).toFixed(2));
        if (durationMs > maxLatency) {
          throw new Error(`Check latency ${durationMs}ms exceeded maxCheckLatencyMs (${maxLatency}ms)`);
        }
        checks.push({ id, revision, title, status: 'passed', durationMs });
      } catch (err) {
        const durationMs = Number((performance.now() - t0).toFixed(2));
        const msg = err instanceof Error ? err.message : String(err);
        const isExpected = expectedFailures.has(id) || expectedFailures.has(fullKey);
        checks.push({
          id,
          revision,
          title,
          status: isExpected ? 'expected-failure' : 'failed',
          durationMs,
          message: msg,
        });
      }
    };

    try {
      // MCP-001: Lifecycle handshake (2025-11-25 stateful initialize vs 2026-07-28 stateless readiness)
      await runCheck('MCP-001', `Lifecycle negotiation (${revision})`, async () => {
        if (revision === '2025-11-25') {
          const initResp = await session.sendRequest('initialize', {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'vitest-mcp-conformance', version: '0.1.0' },
          });
          assertValidJsonRpcEnvelope(initResp);
          if (initResp.error) {
            throw new Error(`initialize returned JSON-RPC error ${initResp.error.code}: ${initResp.error.message}`);
          }
          const res = asObj(initResp.result, 'initialize.result');
          if (typeof res['protocolVersion'] !== 'string') {
            throw new Error('initialize.result.protocolVersion must be a string');
          }
          if (!isObj(res['serverInfo']) || typeof res['serverInfo']['name'] !== 'string') {
            throw new Error('initialize.result.serverInfo.name must be a string');
          }
          serverCapabilities = isObj(res['capabilities']) ? res['capabilities'] : {};
        } else {
          // 2026-07-28 stateless lifecycle: direct request with _meta.protocolVersion without prior initialize
          const pingResp = await session.sendRequest('ping', {});
          assertValidJsonRpcEnvelope(pingResp);
          if (pingResp.error) {
            throw new Error(
              `Stateless 2026-07-28 direct request failed before initialize (${pingResp.error.code}: ${pingResp.error.message})`,
            );
          }
        }
      });

      // MCP-002: Notification silence invariant
      await runCheck('MCP-002', 'JSON-RPC notification silence invariant', async () => {
        const noteMethod = revision === '2025-11-25' ? 'notifications/initialized' : 'notifications/cancelled';
        const noteParams = revision === '2025-11-25' ? {} : { requestId: 'noop-0', reason: 'conformance-probe' };
        const res = await session.sendNotification(noteMethod, noteParams);
        if (res.httpStatus !== undefined && res.httpStatus !== 200 && res.httpStatus !== 202 && res.httpStatus !== 204) {
          throw new Error(`Expected HTTP 202/204 for JSON-RPC notification, got HTTP ${res.httpStatus}`);
        }
        if (res.body !== null && res.body !== undefined) {
          throw new Error('Server returned a JSON-RPC response payload to a notification lacking an id');
        }
      });

      // MCP-003: Ping liveness & envelope correlation
      await runCheck('MCP-003', 'ping liveness & JSON-RPC 2.0 id correlation', async () => {
        const resp = await session.sendRequest('ping');
        assertValidJsonRpcEnvelope(resp);
        if (resp.error) {
          throw new Error(`ping failed with ${resp.error.code}: ${resp.error.message}`);
        }
        if (!isObj(resp.result)) {
          throw new Error('ping result must be a JSON object {}');
        }
      });

      // MCP-004: Unknown method error code (-32601)
      await runCheck('MCP-004', 'Unknown method returns JSON-RPC -32601', async () => {
        const resp = await session.sendRequest('mcp_conformance/nonexistent_method');
        assertValidJsonRpcEnvelope(resp);
        if (!resp.error) {
          throw new Error('Server returned a success result for an unknown method');
        }
        if (resp.error.code !== -32601) {
          throw new Error(`Expected JSON-RPC error code -32601, received ${resp.error.code}`);
        }
      });

      // MCP-005: tools/list schema conformance
      let discoveredToolsCount = 0;
      await runCheck('MCP-005', 'tools/list schema & envelope conformance', async () => {
        const resp = await session.sendRequest('tools/list', {});
        assertValidJsonRpcEnvelope(resp);
        if (resp.error) {
          if (resp.error.code === -32601 && !serverCapabilities['tools'] && revision === '2025-11-25') {
            return;
          }
          throw new Error(`tools/list failed: ${resp.error.code} ${resp.error.message}`);
        }
        const res = asObj(resp.result, 'tools/list.result');
        if (!Array.isArray(res['tools'])) {
          throw new Error('tools/list.result.tools must be an array');
        }
        discoveredToolsCount = res['tools'].length;
        for (const [idx, t] of res['tools'].entries()) {
          const toolObj = asObj(t, `tools[${idx}]`);
          if (typeof toolObj['name'] !== 'string' || toolObj['name'].trim().length === 0) {
            throw new Error(`tools[${idx}].name must be a non-empty string`);
          }
          const schema = asObj(toolObj['inputSchema'], `tools[${idx}].inputSchema`);
          if (schema['type'] !== 'object') {
            throw new Error(`tools[${idx}] ("${toolObj['name']}") inputSchema.type must be "object"`);
          }
        }
      });

      // MCP-006: Unknown tools/call structured error handling
      if (discoveredToolsCount > 0 || serverCapabilities['tools'] !== undefined || revision === '2026-07-28') {
        await runCheck('MCP-006', 'tools/call unknown-tool error safety', async () => {
          const resp = await session.sendRequest('tools/call', {
            name: '__mcp_conformance_unknown_tool__',
            arguments: {},
          });
          assertValidJsonRpcEnvelope(resp);
          if (resp.error) {
            if (resp.error.code !== -32602 && resp.error.code !== -32601) {
              throw new Error(`Unexpected JSON-RPC error code ${resp.error.code} for unknown tool`);
            }
            return;
          }
          const res = asObj(resp.result, 'tools/call.result');
          if (res['isError'] !== true || !Array.isArray(res['content'])) {
            throw new Error(
              'Unknown tools/call must either return JSON-RPC error (-32602/-32601) or result { isError: true, content: [...] }',
            );
          }
        });
      }

      // MCP-007: Sample tool invocations
      for (const sample of options.sampleToolCalls ?? []) {
        await runCheck(`MCP-007:${sample.name}`, `Sample tools/call "${sample.name}" content blocks`, async () => {
          const resp = await session.sendRequest('tools/call', {
            name: sample.name,
            arguments: sample.arguments ?? {},
          });
          assertValidJsonRpcEnvelope(resp);
          if (resp.error) {
            if (sample.expectError) return;
            throw new Error(`tools/call "${sample.name}" returned error ${resp.error.code}: ${resp.error.message}`);
          }
          const res = asObj(resp.result, 'tools/call.result');
          if (!Array.isArray(res['content']) || res['content'].length === 0) {
            throw new Error(`tools/call "${sample.name}" must return a non-empty content[] array`);
          }
          if (sample.expectError && res['isError'] !== true) {
            throw new Error(`Expected tools/call "${sample.name}" to set isError: true`);
          }
          for (const [idx, block] of res['content'].entries()) {
            const b = asObj(block, `content[${idx}]`);
            if (b['type'] === 'text' && typeof b['text'] !== 'string') {
              throw new Error(`content[${idx}] of type "text" must include string "text"`);
            }
          }
        });
      }

      const sessionHar = session.getHar();
      if (sessionHar) {
        collectedHars.push(sessionHar);
      }
    } finally {
      await session.close();
    }

    const revPassed = checks.every((c) => c.status !== 'failed');
    revisionReports.push({
      revision,
      passed: revPassed,
      checks,
    });
  }

  const targetDescription =
    target.kind === 'http'
      ? target.url
      : target.kind === 'stdio'
        ? `${target.command} ${(target.args ?? []).join(' ')}`.trim()
        : (target.name ?? 'in-memory-mcp-handler');

  const mergedHar = collectedHars.length > 0 ? mergeHarList(collectedHars) : undefined;

  return {
    passed: revisionReports.every((r) => r.passed),
    targetDescription,
    revisions: revisionReports,
    normalizedTranscript: normalizeTranscript(rawTranscript),
    ...(mergedHar ? { sanitizedHar: mergedHar } : {}),
  };
}

export function conformanceReportToSarif(report: ConformanceSuiteReport): SarifLog {
  const builder = new SarifBuilder({
    toolName: 'vitest-mcp-conformance',
    toolVersion: '0.1.0',
    informationUri: 'https://github.com/vovanmix-oss/vitest-mcp-conformance',
  });

  for (const rev of report.revisions) {
    for (const check of rev.checks) {
      builder.addRule({
        id: check.id,
        shortDescription: { text: check.title },
        defaultConfiguration: { level: 'error' },
      });
      if (check.status === 'failed') {
        builder.addFinding({
          ruleId: check.id,
          level: 'error',
          message: `[MCP ${rev.revision}] ${check.title}: ${check.message ?? 'Check failed'}`,
          lineContentForFingerprint: `${rev.revision}:${check.id}:${report.targetDescription}`,
        });
      } else if (check.status === 'expected-failure') {
        builder.addFinding({
          ruleId: check.id,
          level: 'note',
          message: `[Expected failure on MCP ${rev.revision}] ${check.title}: ${check.message ?? ''}`,
          lineContentForFingerprint: `${rev.revision}:${check.id}:expected`,
        });
      }
    }
  }

  return builder.build();
}

export function conformanceReportToJUnit(report: ConformanceSuiteReport): JUnitTestSuites {
  return sarifToJUnit(conformanceReportToSarif(report), { failOnLevel: 'error' });
}

function assertValidJsonRpcEnvelope(resp: JsonRpcResponse): void {
  if (!isObj(resp)) {
    throw new Error('Response is not a JSON object');
  }
  if (resp.jsonrpc !== '2.0') {
    throw new Error(`Expected jsonrpc: "2.0", received ${JSON.stringify(resp.jsonrpc)}`);
  }
  const hasResult = 'result' in resp && resp.result !== undefined;
  const hasError = 'error' in resp && resp.error !== undefined;
  if (hasResult === hasError) {
    throw new Error('JSON-RPC 2.0 response must contain either "result" or "error", never both or neither');
  }
}

function asObj(val: unknown, label: string): Record<string, unknown> {
  if (!isObj(val)) {
    throw new Error(`Expected ${label} to be an object`);
  }
  return val;
}

function isObj(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}
