import { SarifBuilder, sarifToJUnit, type JUnitTestSuites, type SarifLog } from 'ci-report-kit';
import type { Har } from 'har-kit';
import { mergeHarList, normalizeTranscript } from './snapshot.js';
import { createTransportSession, encodeMcpHttpHeaderValue, TransportConnectionError } from './transports.js';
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
import { PACKAGE_VERSION } from './version.js';

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SUPPORTED_STATEFUL_VERSIONS = new Set(['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']);
const MAX_PAGINATION_PAGES = 50;

function extractAndValidateMcpHeaderMappings(
  toolName: string,
  inputSchema: Record<string, unknown>,
): Array<{ headerName: string; path: string[]; type: string }> {
  const mappings: Array<{ headerName: string; path: string[]; type: string }> = [];
  const seenHeaderLower = new Set<string>();

  const checkDisallowedSubtree = (node: unknown, loc: string): void => {
    if (!isObj(node)) {
      if (Array.isArray(node)) {
        node.forEach((item, idx) => checkDisallowedSubtree(item, `${loc}[${idx}]`));
      }
      return;
    }
    if (node['x-mcp-header'] !== undefined) {
      throw new Error(
        `Tool "${toolName}" defines x-mcp-header at "${loc}" outside a direct static properties chain`,
      );
    }
    for (const [k, v] of Object.entries(node)) {
      checkDisallowedSubtree(v, `${loc}.${k}`);
    }
  };

  const walkPropertiesChain = (schemaNode: Record<string, unknown>, propPath: string[]): void => {
    for (const forbidden of [
      'items',
      'prefixItems',
      'oneOf',
      'anyOf',
      'allOf',
      'not',
      'if',
      'then',
      'else',
      '$defs',
      'definitions',
    ]) {
      if (schemaNode[forbidden] !== undefined) {
        checkDisallowedSubtree(schemaNode[forbidden], `${propPath.join('.') || '<root>'}.${forbidden}`);
      }
    }

    const props = schemaNode['properties'];
    if (!isObj(props)) return;

    for (const [propKey, rawProp] of Object.entries(props)) {
      if (!isObj(rawProp)) continue;
      const nextPath = [...propPath, propKey];
      if (rawProp['$ref'] !== undefined && rawProp['x-mcp-header'] !== undefined) {
        throw new Error(`Tool "${toolName}" cannot combine $ref and x-mcp-header on "${nextPath.join('.')}"`);
      }
      if (rawProp['x-mcp-header'] !== undefined) {
        const hdr = rawProp['x-mcp-header'];
        if (typeof hdr !== 'string' || hdr.length === 0 || !HTTP_TOKEN_RE.test(hdr)) {
          throw new Error(
            `Tool "${toolName}" has invalid x-mcp-header "${String(hdr)}" on "${nextPath.join('.')}"; expected non-empty RFC 9110 token`,
          );
        }
        const lower = hdr.toLowerCase();
        if (seenHeaderLower.has(lower)) {
          throw new Error(`Tool "${toolName}" has duplicate case-insensitive x-mcp-header "${hdr}"`);
        }
        seenHeaderLower.add(lower);

        const pType = rawProp['type'];
        if (pType !== 'string' && pType !== 'integer' && pType !== 'boolean') {
          throw new Error(
            `Tool "${toolName}" x-mcp-header "${hdr}" on "${nextPath.join('.')}" must use primitive type string, integer, or boolean (found ${JSON.stringify(pType)})`,
          );
        }
        mappings.push({ headerName: `Mcp-Param-${hdr}`, path: nextPath, type: pType });
      }

      walkPropertiesChain(rawProp, nextPath);
    }
  };

  walkPropertiesChain(inputSchema, []);
  return mappings;
}

function buildToolParamHeaders(
  mappings: ReadonlyArray<{ headerName: string; path: string[]; type: string }>,
  args: Record<string, unknown> | undefined,
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!args || mappings.length === 0) return headers;

  for (const m of mappings) {
    let curr: unknown = args;
    for (const seg of m.path) {
      if (!isObj(curr)) {
        curr = undefined;
        break;
      }
      curr = curr[seg];
    }
    if (curr === undefined || curr === null) continue;
    if (m.type === 'string' && typeof curr === 'string') {
      headers[m.headerName] = encodeMcpHttpHeaderValue(curr);
    } else if (m.type === 'integer' && typeof curr === 'number' && Number.isSafeInteger(curr)) {
      headers[m.headerName] = String(curr);
    } else if (m.type === 'boolean' && typeof curr === 'boolean') {
      headers[m.headerName] = curr ? 'true' : 'false';
    }
  }
  return headers;
}

function assertModernResultEnvelope(
  res: Record<string, unknown>,
  label: string,
  requireCacheable: boolean,
): void {
  const rt = res['resultType'];
  if (rt !== 'complete' && rt !== 'input_required') {
    throw new Error(
      `${label} on MCP 2026-07-28 must include resultType: "complete" | "input_required" (received ${JSON.stringify(rt)})`,
    );
  }
  if (requireCacheable && rt === 'complete') {
    if (typeof res['ttlMs'] !== 'number' || !Number.isSafeInteger(res['ttlMs']) || res['ttlMs'] < 0) {
      throw new Error(`${label} on MCP 2026-07-28 CacheableResult must include integer ttlMs >= 0`);
    }
    if (res['cacheScope'] !== 'public' && res['cacheScope'] !== 'private') {
      throw new Error(
        `${label} on MCP 2026-07-28 CacheableResult must include cacheScope: "public" | "private" (received ${JSON.stringify(res['cacheScope'])})`,
      );
    }
  }
}

export async function runMcpConformance(
  target: McpTransportTarget,
  options: ConformanceOptions = {},
): Promise<ConformanceSuiteReport> {
  const revisions: McpProtocolRevision[] = options.revisions ?? ['2025-11-25'];
  const expectedFailures = new Set(options.expectedFailures ?? []);
  const maxLatency = options.maxCheckLatencyMs ?? 5000;
  const recordHar = options.recordHar ?? target.kind === 'http';

  const rawTranscript: TranscriptStep[] = [];
  const revisionReports: ConformanceRevisionReport[] = [];
  const collectedHars: Har[] = [];
  let fatalTransportError: string | undefined;

  for (const revision of revisions) {
    const checks: ConformanceCheckResult[] = [];
    const session = await createTransportSession(target, revision, rawTranscript, recordHar);
    let serverCapabilities: Record<string, unknown> = {};
    const toolHeaderMappings = new Map<string, Array<{ headerName: string; path: string[]; type: string }>>();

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
        if (err instanceof TransportConnectionError && !fatalTransportError) {
          fatalTransportError = msg;
        }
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
      await runCheck('MCP-001', `Lifecycle & discovery (${revision})`, async () => {
        if (revision === '2025-11-25') {
          const { requestId, response: initResp } = await session.sendRequestDetailed('initialize', {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'vitest-mcp-conformance', version: PACKAGE_VERSION },
          });
          assertValidJsonRpcEnvelope(initResp, requestId);
          if (initResp.error) {
            throw new Error(`initialize returned JSON-RPC error ${initResp.error.code}: ${initResp.error.message}`);
          }
          const res = asObj(initResp.result, 'initialize.result');
          if (typeof res['protocolVersion'] !== 'string' || !SUPPORTED_STATEFUL_VERSIONS.has(res['protocolVersion'])) {
            throw new Error(
              `initialize.result.protocolVersion must be a valid MCP protocol version (received ${JSON.stringify(res['protocolVersion'])})`,
            );
          }
          if (!isObj(res['capabilities'])) {
            throw new Error('initialize.result.capabilities must be an object');
          }
          if (!isObj(res['serverInfo']) || typeof res['serverInfo']['name'] !== 'string') {
            throw new Error('initialize.result.serverInfo.name must be a string');
          }
          serverCapabilities = res['capabilities'];
        } else {
          const { requestId, response: discResp, httpHeaders } = await session.sendRequestDetailed(
            'server/discover',
            {},
          );
          assertValidJsonRpcEnvelope(discResp, requestId);
          if (discResp.error) {
            throw new Error(
              `Stateless 2026-07-28 server/discover failed (${discResp.error.code}: ${discResp.error.message})`,
            );
          }
          if (httpHeaders?.['mcp-session-id']) {
            throw new Error(
              'MCP 2026-07-28 removed protocol-level sessions (SEP-2567), but server emitted Mcp-Session-Id header',
            );
          }
          const res = asObj(discResp.result, 'server/discover.result');
          assertModernResultEnvelope(res, 'server/discover.result', true);
          if (!Array.isArray(res['supportedVersions']) || !res['supportedVersions'].includes('2026-07-28')) {
            throw new Error('server/discover.result.supportedVersions must be an array containing "2026-07-28"');
          }
          if (!isObj(res['capabilities'])) {
            throw new Error('server/discover.result.capabilities must be an object');
          }
          serverCapabilities = res['capabilities'];
        }
      });

      await runCheck('MCP-002', 'JSON-RPC notification response invariant', async () => {
        if (revision === '2025-11-25') {
          const res = await session.sendNotification('notifications/initialized', {});
          if (res.httpStatus !== undefined && res.httpStatus !== 202 && res.httpStatus !== 204) {
            throw new Error(`Expected HTTP 202/204 for JSON-RPC notification, got HTTP ${res.httpStatus}`);
          }
          if (res.body !== null && res.body !== undefined) {
            throw new Error('Server returned a JSON-RPC response payload to a notification lacking an id');
          }
        } else {
          const res = await session.sendNotification('notifications/cancelled', {
            requestId: 'noop-0',
            reason: 'conformance-probe',
          });
          if (res.httpStatus !== undefined) {
            const accepted = res.httpStatus === 202 || res.httpStatus === 204;
            const rejected4xx = res.httpStatus >= 400 && res.httpStatus < 500;
            if (!accepted && !rejected4xx) {
              throw new Error(
                `Expected HTTP 202 Accepted or 4xx rejection for 2026-07-28 HTTP notification POST, got HTTP ${res.httpStatus}`,
              );
            }
            if (accepted && res.body !== null && res.body !== undefined) {
              throw new Error('HTTP 202 Accepted notification response must have an empty body');
            }
          }
          if (isObj(res.body)) {
            if ('result' in res.body && res.body['result'] !== undefined) {
              throw new Error('Server must never return a JSON-RPC result payload to a notification');
            }
            if (res.body['id'] !== undefined && res.body['id'] !== null) {
              throw new Error('Notification error response must not carry a request id');
            }
          }
        }
      });

      await runCheck(
        'MCP-003',
        revision === '2025-11-25'
          ? 'ping liveness & JSON-RPC 2.0 id correlation'
          : 'Stateless request correlation & envelope repeatability',
        async () => {
          if (revision === '2025-11-25') {
            const { requestId, response: resp } = await session.sendRequestDetailed('ping');
            assertValidJsonRpcEnvelope(resp, requestId);
            if (resp.error) {
              throw new Error(`ping failed with ${resp.error.code}: ${resp.error.message}`);
            }
            if (!isObj(resp.result)) {
              throw new Error('ping result must be a JSON object {}');
            }
          } else {
            const { requestId, response: resp } = await session.sendRequestDetailed('server/discover', {});
            assertValidJsonRpcEnvelope(resp, requestId);
            if (resp.error) {
              throw new Error(`Second stateless server/discover failed with ${resp.error.code}: ${resp.error.message}`);
            }
            const res = asObj(resp.result, 'server/discover.result');
            assertModernResultEnvelope(res, 'server/discover.result', true);
          }
        },
      );

      await runCheck(
        'MCP-004',
        revision === '2026-07-28' && target.kind === 'http'
          ? 'Unknown method returns HTTP 404 + JSON-RPC -32601'
          : 'Unknown method returns JSON-RPC -32601',
        async () => {
          const { requestId, response: resp, httpStatus } = await session.sendRequestDetailed(
            'mcp_conformance/nonexistent_method',
          );
          if (revision === '2026-07-28' && target.kind === 'http' && httpStatus !== 404) {
            throw new Error(
              `MCP 2026-07-28 Streamable HTTP requires HTTP 404 Not Found for unimplemented methods (received HTTP ${String(httpStatus)})`,
            );
          }
          assertValidJsonRpcEnvelope(resp, requestId);
          if (!resp.error) {
            throw new Error('Server returned a success result for an unknown method');
          }
          if (resp.error.code !== -32601) {
            throw new Error(`Expected JSON-RPC error code -32601, received ${resp.error.code}`);
          }
        },
      );

      let discoveredToolsCount = 0;
      await runCheck('MCP-005', 'tools/list schema & envelope conformance', async () => {
        let cursor: string | undefined;
        const seenCursors = new Set<string>();
        let page = 0;

        while (true) {
          page += 1;
          if (page > MAX_PAGINATION_PAGES) {
            throw new Error(`tools/list pagination exceeded ${MAX_PAGINATION_PAGES} pages without terminating`);
          }
          const params: Record<string, unknown> = cursor !== undefined ? { cursor } : {};
          const { requestId, response: resp, httpStatus } = await session.sendRequestDetailed('tools/list', params);
          if (
            page === 1 &&
            revision === '2026-07-28' &&
            !serverCapabilities['tools'] &&
            resp?.error?.code === -32601 &&
            (target.kind !== 'http' || httpStatus === 404)
          ) {
            return;
          }
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (page === 1 && resp.error.code === -32601 && !serverCapabilities['tools']) {
              return;
            }
            throw new Error(`tools/list failed: ${resp.error.code} ${resp.error.message}`);
          }
          const res = asObj(resp.result, 'tools/list.result');
          if (revision === '2026-07-28') {
            assertModernResultEnvelope(res, 'tools/list.result', true);
          }
          if (!Array.isArray(res['tools'])) {
            throw new Error('tools/list.result.tools must be an array');
          }
          for (const [idx, t] of res['tools'].entries()) {
            const globalIdx = discoveredToolsCount + idx;
            const toolObj = asObj(t, `tools[${globalIdx}]`);
            if (typeof toolObj['name'] !== 'string' || toolObj['name'].trim().length === 0) {
              throw new Error(`tools[${globalIdx}].name must be a non-empty string`);
            }
            const schema = asObj(toolObj['inputSchema'], `tools[${globalIdx}].inputSchema`);
            if (schema['type'] !== 'object') {
              throw new Error(`tools[${globalIdx}] ("${toolObj['name']}") inputSchema.type must be "object"`);
            }
            if (revision === '2026-07-28') {
              const mappings = extractAndValidateMcpHeaderMappings(toolObj['name'], schema);
              if (mappings.length > 0) {
                toolHeaderMappings.set(toolObj['name'], mappings);
              }
            }
          }
          discoveredToolsCount += res['tools'].length;

          const nextCursor = res['nextCursor'];
          if (nextCursor === undefined || nextCursor === null) {
            break;
          }
          if (typeof nextCursor !== 'string' || nextCursor.length === 0) {
            throw new Error('tools/list.result.nextCursor must be a non-empty string when present');
          }
          if (seenCursors.has(nextCursor)) {
            throw new Error(`tools/list pagination cycle detected on nextCursor "${nextCursor}"`);
          }
          seenCursors.add(nextCursor);
          cursor = nextCursor;
        }
      });

      if (discoveredToolsCount > 0 || serverCapabilities['tools'] !== undefined) {
        await runCheck('MCP-006', 'tools/call unknown-tool error safety', async () => {
          const { requestId, response: resp } = await session.sendRequestDetailed('tools/call', {
            name: '__mcp_conformance_unknown_tool__',
            arguments: {},
          });
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (resp.error.code !== -32602 && resp.error.code !== -32601) {
              throw new Error(`Unexpected JSON-RPC error code ${resp.error.code} for unknown tool`);
            }
            return;
          }
          const res = asObj(resp.result, 'tools/call.result');
          if (revision === '2026-07-28') {
            assertModernResultEnvelope(res, 'tools/call.result', false);
          }
          if (res['isError'] !== true || !Array.isArray(res['content'])) {
            throw new Error(
              'Unknown tools/call must either return JSON-RPC error (-32602/-32601) or result { isError: true, content: [...] }',
            );
          }
        });
      }

      for (const sample of options.sampleToolCalls ?? []) {
        await runCheck(`MCP-007:${sample.name}`, `Sample tools/call "${sample.name}" content blocks`, async () => {
          const paramHeaders =
            revision === '2026-07-28'
              ? buildToolParamHeaders(toolHeaderMappings.get(sample.name) ?? [], sample.arguments)
              : undefined;
          const { requestId, response: resp } = await session.sendRequestDetailed(
            'tools/call',
            {
              name: sample.name,
              arguments: sample.arguments ?? {},
            },
            paramHeaders,
          );
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (sample.expectError) return;
            throw new Error(`tools/call "${sample.name}" returned error ${resp.error.code}: ${resp.error.message}`);
          }
          const res = asObj(resp.result, 'tools/call.result');
          if (revision === '2026-07-28') {
            assertModernResultEnvelope(res, 'tools/call.result', false);
          }
          if (res['resultType'] === 'input_required') {
            if (!Array.isArray(res['inputRequests'])) {
              throw new Error(`tools/call "${sample.name}" with resultType "input_required" must include inputRequests[]`);
            }
            return;
          }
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
        : target.kind === 'in-memory'
          ? (target.name ?? 'in-memory-mcp-transport')
          : (target.name ?? 'in-memory-mcp-handler');

  const mergedHar = collectedHars.length > 0 ? mergeHarList(collectedHars) : undefined;

  return {
    passed: revisionReports.every((r) => r.passed),
    targetDescription,
    revisions: revisionReports,
    normalizedTranscript: normalizeTranscript(rawTranscript),
    ...(mergedHar ? { sanitizedHar: mergedHar } : {}),
    ...(fatalTransportError ? { fatalTransportError } : {}),
  };
}

export function conformanceReportToSarif(report: ConformanceSuiteReport): SarifLog {
  const builder = new SarifBuilder({
    toolName: 'vitest-mcp-conformance',
    toolVersion: PACKAGE_VERSION,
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

function assertValidJsonRpcEnvelope(
  resp: JsonRpcResponse | null,
  expectedId: string | number,
): asserts resp is JsonRpcResponse {
  if (!isObj(resp)) {
    throw new Error('Response is not a JSON-RPC 2.0 object');
  }
  if (resp.jsonrpc !== '2.0') {
    throw new Error(`Expected jsonrpc: "2.0", received ${JSON.stringify(resp.jsonrpc)}`);
  }
  if (resp.id !== expectedId) {
    throw new Error(
      `JSON-RPC 2.0 response id mismatch: expected ${JSON.stringify(expectedId)}, received ${JSON.stringify(resp.id)}`,
    );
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
