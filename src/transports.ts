import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';
import { redactHar, validateHar, type Har, type HarEntry } from 'har-kit';
import type {
  JsonRpcNotification,
  JsonRpcRequest,
  JsonRpcResponse,
  McpProtocolRevision,
  McpTransportTarget,
  TranscriptStep,
} from './types.js';
import { PACKAGE_VERSION } from './version.js';

export class TransportConnectionError extends Error {
  readonly isTransportError = true;
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'TransportConnectionError';
  }
}

export interface DetailedRequestOutcome {
  requestId: string | number;
  response: JsonRpcResponse | null;
  httpStatus?: number;
  httpHeaders?: Record<string, string>;
}

export interface TransportSession {
  sendRequest(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse>;
  sendRequestDetailed(
    method: string,
    params?: Record<string, unknown>,
    extraHeaders?: Record<string, string>,
  ): Promise<DetailedRequestOutcome>;
  sendNotification(method: string, params?: Record<string, unknown>): Promise<{ httpStatus?: number; body: unknown }>;
  setSessionId(id: string | undefined): void;
  getSessionId(): string | undefined;
  getHar(): Har | undefined;
  close(): Promise<void>;
}

export function encodeMcpHttpHeaderValue(value: string): string {
  const hasLeadingOrTrailingSpace = value !== value.trim() || /^[\t ]|[\t ]$/.test(value);
  const matchesSentinel = value.startsWith('=?base64?') && value.endsWith('?=');
  let isSafePlainAscii = !hasLeadingOrTrailingSpace && !matchesSentinel;

  if (isSafePlainAscii) {
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      const validChar = code === 0x09 || (code >= 0x20 && code <= 0x7e);
      if (!validChar) {
        isSafePlainAscii = false;
        break;
      }
    }
  }

  if (isSafePlainAscii) {
    return value;
  }
  const b64 = Buffer.from(value, 'utf8').toString('base64');
  return `=?base64?${b64}?=`;
}

export function decodeMcpHttpHeaderValue(headerVal: string): string {
  if (headerVal.startsWith('=?base64?') && headerVal.endsWith('?=')) {
    const inner = headerVal.slice('=?base64?'.length, -2);
    return Buffer.from(inner, 'base64').toString('utf8');
  }
  return headerVal;
}

function buildModernRequestHeaders(
  method: string,
  params: Record<string, unknown> | undefined,
  extraHeaders?: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {
    'mcp-method': method,
  };
  if (method === 'tools/call' || method === 'prompts/get') {
    const name = params?.['name'];
    if (typeof name === 'string' && name.length > 0) {
      out['mcp-name'] = encodeMcpHttpHeaderValue(name);
    }
  } else if (method === 'resources/read') {
    const uri = params?.['uri'];
    if (typeof uri === 'string' && uri.length > 0) {
      out['mcp-name'] = encodeMcpHttpHeaderValue(uri);
    }
  }
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      out[k] = v;
    }
  }
  return out;
}

function isServerInitiatedMessage(obj: Record<string, unknown>): boolean {
  return typeof obj['method'] === 'string' && !Object.hasOwn(obj, 'result') && !Object.hasOwn(obj, 'error');
}

function parseSseEventBlock(evt: string): Record<string, unknown> | null {
  let eventType = 'message';
  const dataLines: string[] = [];
  for (const line of evt.split(/\r?\n/)) {
    if (line.startsWith(':')) continue;
    if (line.startsWith('event:')) {
      eventType = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (dataLines.length > 0 && (eventType === 'message' || eventType === '')) {
    const joined = dataLines.join('\n').trim();
    if (!joined || joined === '[DONE]') return null;
    try {
      const candidate: unknown = JSON.parse(joined);
      if (candidate !== null && typeof candidate === 'object' && !Array.isArray(candidate)) {
        return candidate as Record<string, unknown>;
      }
    } catch {
      // Ignore non-JSON keepalive or sentinel SSE frames
    }
  }
  return null;
}

export async function createTransportSession(
  target: McpTransportTarget,
  revision: McpProtocolRevision,
  transcript: TranscriptStep[],
  recordHar: boolean,
): Promise<TransportSession> {
  let reqSeq = 1;
  let sessionId: string | undefined;

  const buildRequestParams = (params?: Record<string, unknown>): Record<string, unknown> | undefined => {
    if (revision === '2026-07-28') {
      const existingMeta =
        params && typeof params['_meta'] === 'object' && params['_meta'] !== null && !Array.isArray(params['_meta'])
          ? (params['_meta'] as Record<string, unknown>)
          : {};
      return {
        ...(params ?? {}),
        _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientInfo': {
            name: 'vitest-mcp-conformance',
            version: PACKAGE_VERSION,
          },
          'io.modelcontextprotocol/clientCapabilities': {},
          ...existingMeta,
        },
      };
    }
    return params;
  };

  if (target.kind === 'handler') {
    const buildHeaders = (
      isRequest: boolean,
      method: string,
      params: Record<string, unknown> | undefined,
      extraHeaders?: Record<string, string>,
    ): Record<string, string> => ({
      'mcp-protocol-version': revision,
      ...(revision === '2025-11-25' && sessionId ? { 'mcp-session-id': sessionId } : {}),
      ...(revision === '2026-07-28' && isRequest ? buildModernRequestHeaders(method, params, extraHeaders) : {}),
    });

    const sendRequestDetailed = async (
      method: string,
      params?: Record<string, unknown>,
      extraHeaders?: Record<string, string>,
    ): Promise<DetailedRequestOutcome> => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method,
        ...(builtParams !== undefined ? { params: builtParams } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: req });
      const resp = await target.handle(req, buildHeaders(true, method, builtParams, extraHeaders));
      if (resp) {
        transcript.push({ revision, direction: 'server->client', payload: resp });
      }
      return { requestId: id, response: resp };
    };

    return {
      sendRequestDetailed,
      async sendRequest(method, params) {
        const { response } = await sendRequestDetailed(method, params);
        if (!response) {
          throw new Error(`Handler returned null for request method "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        const builtParams = revision === '2026-07-28' ? buildRequestParams(params) : params;
        const note: JsonRpcNotification = {
          jsonrpc: '2.0',
          method,
          ...(builtParams !== undefined ? { params: builtParams } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: note });
        const resp = await target.handle(note, buildHeaders(false, method, builtParams));
        if (resp !== null) {
          transcript.push({ revision, direction: 'server->client', payload: resp });
        }
        return { body: resp };
      },
      setSessionId(id) {
        if (revision === '2025-11-25') sessionId = id;
      },
      getSessionId() {
        return revision === '2025-11-25' ? sessionId : undefined;
      },
      getHar() {
        return undefined;
      },
      async close() {},
    };
  }

  if (target.kind === 'in-memory') {
    const timeoutMs = target.timeoutMs ?? 5000;
    const transport = typeof target.transport === 'function' ? await target.transport() : target.transport;
    const pending = new Map<
      string | number,
      { resolve: (val: JsonRpcResponse) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
    >();
    let notificationReply: unknown = null;

    transport.onmessage = (rawMsg: unknown) => {
      if (rawMsg === null || typeof rawMsg !== 'object' || Array.isArray(rawMsg)) return;
      const msg = rawMsg as Record<string, unknown>;
      if (isServerInitiatedMessage(msg)) {
        return;
      }
      if (!Object.hasOwn(msg, 'id')) {
        return;
      }
      if (pending.size === 0) {
        notificationReply = msg;
        return;
      }
      const rpcResp = msg as unknown as JsonRpcResponse;
      if (rpcResp.id !== undefined && rpcResp.id !== null && pending.has(rpcResp.id)) {
        const entry = pending.get(rpcResp.id)!;
        clearTimeout(entry.timer);
        pending.delete(rpcResp.id);
        entry.resolve(rpcResp);
      } else if (pending.size === 1) {
        const [firstId, entry] = pending.entries().next().value!;
        clearTimeout(entry.timer);
        pending.delete(firstId);
        entry.resolve(rpcResp);
      }
    };

    const prevOnClose = transport.onclose;
    transport.onerror = (err: Error) => {
      for (const [, entry] of pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(err);
      }
      pending.clear();
    };
    transport.onclose = () => {
      for (const [, entry] of pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error('In-memory MCP transport closed while awaiting response'));
      }
      pending.clear();
      prevOnClose?.();
    };

    if (typeof transport.start === 'function') {
      try {
        await transport.start();
      } catch (err) {
        if (!/already started/i.test(String(err))) {
          throw err;
        }
      }
    }

    const sendRequestDetailed = async (
      method: string,
      params?: Record<string, unknown>,
    ): Promise<DetailedRequestOutcome> => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method,
        ...(builtParams !== undefined ? { params: builtParams } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: req });

      const resp = await new Promise<JsonRpcResponse>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`In-memory MCP request "${method}" timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer });
        Promise.resolve(transport.send(req)).catch((sendErr: unknown) => {
          if (pending.has(id)) {
            clearTimeout(timer);
            pending.delete(id);
            reject(sendErr instanceof Error ? sendErr : new Error(String(sendErr)));
          }
        });
      });

      transcript.push({ revision, direction: 'server->client', payload: resp });
      return { requestId: id, response: resp };
    };

    return {
      sendRequestDetailed,
      async sendRequest(method, params) {
        const { response } = await sendRequestDetailed(method, params);
        if (!response) {
          throw new Error(`In-memory transport returned null response for "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        notificationReply = null;
        const builtParams = revision === '2026-07-28' ? buildRequestParams(params) : params;
        const note: JsonRpcNotification = {
          jsonrpc: '2.0',
          method,
          ...(builtParams !== undefined ? { params: builtParams } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: note });
        await transport.send(note);
        await Promise.resolve();
        if (notificationReply !== null) {
          transcript.push({ revision, direction: 'server->client', payload: notificationReply });
        }
        return { body: notificationReply };
      },
      setSessionId(id) {
        if (revision === '2025-11-25') sessionId = id;
      },
      getSessionId() {
        return revision === '2025-11-25' ? sessionId : undefined;
      },
      getHar() {
        return undefined;
      },
      async close() {
        for (const [, entry] of pending.entries()) {
          clearTimeout(entry.timer);
        }
        pending.clear();
        transport.onmessage = undefined;
        transport.onerror = undefined;
        transport.onclose = prevOnClose;
        if (typeof transport.close === 'function') {
          await transport.close();
        }
      },
    };
  }

  if (target.kind === 'http') {
    const harEntries: HarEntry[] = [];
    const timeoutMs = target.timeoutMs ?? 5000;

    const doHttpPost = async (
      payload: JsonRpcRequest | JsonRpcNotification,
      isRequest: boolean,
      extraHeaders?: Record<string, string>,
    ): Promise<{ status: number; headers: Headers; parsedBody: unknown }> => {
      const bodyText = JSON.stringify(payload);
      const reqHeaders: Record<string, string> = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': revision,
        ...(revision === '2025-11-25' && sessionId ? { 'mcp-session-id': sessionId } : {}),
        ...(revision === '2026-07-28' && isRequest
          ? buildModernRequestHeaders(payload.method, payload.params, extraHeaders)
          : {}),
        ...(target.headers ?? {}),
      };

      const startedIso = new Date().toISOString();
      const t0 = performance.now();
      let resp: Response;
      try {
        resp = await fetch(target.url, {
          method: 'POST',
          headers: reqHeaders,
          body: bodyText,
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        const causeMsg =
          err instanceof Error && err.cause instanceof Error
            ? `${err.message} (${err.cause.message})`
            : err instanceof Error
              ? err.message
              : String(err);
        throw new TransportConnectionError(`Failed to connect to HTTP MCP endpoint "${target.url}": ${causeMsg}`, {
          cause: err,
        });
      }

      const ct = (resp.headers.get('content-type') ?? '').toLowerCase();
      const expectedRequestId = isRequest && 'id' in payload ? payload.id : undefined;
      let rawText = '';
      let parsedBody: unknown = null;

      if (ct.includes('text/event-stream') && resp.body) {
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let sseBuffer = '';
        let matchedResponse: Record<string, unknown> | null = null;
        let fallbackResponse: Record<string, unknown> | null = null;

        const processBufferedEvents = (flushTail: boolean): boolean => {
          const normalized = sseBuffer.replace(/\r\n/g, '\n');
          const blocks = normalized.split('\n\n');
          sseBuffer = flushTail ? '' : (blocks.pop() ?? '');
          for (const block of blocks) {
            if (!block.trim()) continue;
            const obj = parseSseEventBlock(block);
            if (!obj || isServerInitiatedMessage(obj)) continue;
            if (Object.hasOwn(obj, 'id')) {
              if (expectedRequestId === undefined || obj['id'] === null || obj['id'] === expectedRequestId) {
                matchedResponse = obj;
                return true;
              }
              fallbackResponse = obj;
            } else if (Object.hasOwn(obj, 'result') || Object.hasOwn(obj, 'error')) {
              fallbackResponse = obj;
            }
          }
          return false;
        };

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (value) {
              const chunkStr = decoder.decode(value, { stream: !done });
              rawText += chunkStr;
              sseBuffer += chunkStr;
              if (processBufferedEvents(false)) {
                await reader.cancel().catch(() => {});
                break;
              }
            }
            if (done) {
              const tail = decoder.decode();
              if (tail) {
                rawText += tail;
                sseBuffer += tail;
              }
              processBufferedEvents(true);
              break;
            }
          }
        } finally {
          reader.releaseLock();
        }
        parsedBody = matchedResponse ?? fallbackResponse;
      } else {
        rawText = await resp.text();
        if (rawText.trim().length > 0) {
          if (ct.includes('text/event-stream')) {
            parsedBody = parseLastSseJsonFrame(rawText, expectedRequestId);
          } else {
            try {
              parsedBody = JSON.parse(rawText);
            } catch {
              parsedBody = null;
            }
          }
        }
      }

      const elapsed = Number((performance.now() - t0).toFixed(2));

      if (revision === '2025-11-25') {
        const returnedSession = resp.headers.get('mcp-session-id');
        if (returnedSession) {
          sessionId = returnedSession;
        }
      }

      if (recordHar) {
        harEntries.push({
          startedDateTime: startedIso,
          time: elapsed,
          request: {
            method: 'POST',
            url: target.url,
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: Object.entries(reqHeaders).map(([name, value]) => ({ name, value })),
            queryString: [],
            postData: { mimeType: 'application/json', text: bodyText },
            headersSize: -1,
            bodySize: new TextEncoder().encode(bodyText).byteLength,
          },
          response: {
            status: resp.status,
            statusText: resp.statusText || 'OK',
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: Array.from(resp.headers.entries()).map(([name, value]) => ({ name, value })),
            content: {
              size: new TextEncoder().encode(rawText).byteLength,
              mimeType: resp.headers.get('content-type') ?? 'application/json',
              text: rawText,
            },
            redirectURL: '',
            headersSize: -1,
            bodySize: new TextEncoder().encode(rawText).byteLength,
          },
          cache: {},
          timings: { send: 0.1, wait: Math.max(0, Number((elapsed - 0.2).toFixed(2))), receive: 0.1 },
        });
      }

      return { status: resp.status, headers: resp.headers, parsedBody };
    };

    const sendRequestDetailed = async (
      method: string,
      params?: Record<string, unknown>,
      extraHeaders?: Record<string, string>,
    ): Promise<DetailedRequestOutcome> => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method,
        ...(builtParams !== undefined ? { params: builtParams } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: req });
      const { parsedBody, status, headers } = await doHttpPost(req, true, extraHeaders);
      const headerMap: Record<string, string> = {};
      headers.forEach((v, k) => {
        headerMap[k.toLowerCase()] = v;
      });
      const respObj =
        parsedBody !== null && typeof parsedBody === 'object' && !Array.isArray(parsedBody)
          ? (parsedBody as JsonRpcResponse)
          : null;
      if (respObj) {
        transcript.push({ revision, direction: 'server->client', payload: respObj });
      }
      return {
        requestId: id,
        response: respObj,
        httpStatus: status,
        httpHeaders: headerMap,
      };
    };

    return {
      sendRequestDetailed,
      async sendRequest(method, params) {
        const { response, httpStatus } = await sendRequestDetailed(method, params);
        if (!response) {
          throw new Error(`HTTP ${String(httpStatus)}: expected JSON-RPC response object for "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        const builtParams = revision === '2026-07-28' ? buildRequestParams(params) : params;
        const note: JsonRpcNotification = {
          jsonrpc: '2.0',
          method,
          ...(builtParams !== undefined ? { params: builtParams } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: note });
        const { status, parsedBody } = await doHttpPost(note, false);
        if (parsedBody !== null) {
          transcript.push({ revision, direction: 'server->client', payload: parsedBody });
        }
        return { httpStatus: status, body: parsedBody };
      },
      setSessionId(id) {
        if (revision === '2025-11-25') sessionId = id;
      },
      getSessionId() {
        return revision === '2025-11-25' ? sessionId : undefined;
      },
      getHar() {
        if (!recordHar) return undefined;
        const rawHar: Har = {
          log: {
            version: '1.2',
            creator: { name: 'vitest-mcp-conformance', version: PACKAGE_VERSION },
            entries: harEntries,
          },
        };
        const sanitized = redactHar(rawHar);
        const check = validateHar(sanitized);
        if (!check.valid) {
          throw new Error(`Generated HAR failed validation: ${check.errors[0]?.message}`);
        }
        return sanitized;
      },
      async close() {
        if (revision === '2025-11-25' && sessionId && target.terminateSessionOnClose !== false) {
          try {
            await fetch(target.url, {
              method: 'DELETE',
              headers: {
                'mcp-protocol-version': revision,
                'mcp-session-id': sessionId,
                ...(target.headers ?? {}),
              },
              signal: AbortSignal.timeout(Math.min(timeoutMs, 2000)),
            });
          } catch {
            // Best-effort MCP 2025-11-25 session teardown
          }
        }
      },
    };
  }

  const timeoutMs = target.timeoutMs ?? 5000;
  const useProcessGroup = process.platform !== 'win32';
  const child: ChildProcessWithoutNullStreams = spawn(target.command, target.args ?? [], {
    cwd: target.cwd,
    env: { ...process.env, ...(target.env ?? {}) },
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: useProcessGroup,
  });

  const killChildTree = (sig: NodeJS.Signals): void => {
    if (useProcessGroup && child.pid !== undefined) {
      try {
        process.kill(-child.pid, sig);
        return;
      } catch {
        // Fall through to direct child kill if PGID already exited
      }
    }
    try {
      child.kill(sig);
    } catch {
      // Ignore already-exited child
    }
  };

  let stderrTail = '';
  const MAX_STDERR_TAIL = 4096;
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk: string) => {
    stderrTail += chunk;
    if (stderrTail.length > MAX_STDERR_TAIL) {
      stderrTail = stderrTail.slice(-MAX_STDERR_TAIL);
    }
  });

  let spawnError: Error | undefined;
  let exited = false;
  let exitCode: number | null = null;
  let exitSignal: NodeJS.Signals | null = null;

  const formatEarlyExitError = (context: string): Error => {
    const stderrHint = stderrTail.trim() ? ` (stderr: ${stderrTail.trim().slice(-300)})` : '';
    const reason = exitSignal ? `signal ${exitSignal}` : `code ${String(exitCode ?? child.exitCode)}`;
    return new Error(`Stdio MCP process exited early (${reason}) ${context}${stderrHint}`);
  };

  const pending = new Map<
    string | number,
    { resolve: (val: JsonRpcResponse) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
  >();

  child.on('error', (err) => {
    spawnError = err;
    for (const [, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(
        new TransportConnectionError(`Failed to spawn Stdio MCP server "${target.command}": ${err.message}`, {
          cause: err,
        }),
      );
    }
    pending.clear();
  });

  const rl = createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) return;
    try {
      const msg = JSON.parse(trimmed) as Record<string, unknown>;
      if (isServerInitiatedMessage(msg) || !Object.hasOwn(msg, 'id')) {
        return;
      }
      const rpcResp = msg as unknown as JsonRpcResponse;
      if (rpcResp.id !== undefined && rpcResp.id !== null && pending.has(rpcResp.id)) {
        const entry = pending.get(rpcResp.id)!;
        clearTimeout(entry.timer);
        pending.delete(rpcResp.id);
        entry.resolve(rpcResp);
      } else if (pending.size === 1) {
        const [firstId, entry] = pending.entries().next().value!;
        clearTimeout(entry.timer);
        pending.delete(firstId);
        entry.resolve(rpcResp);
      }
    } catch {
      // ignore non-JSON log lines on stdout
    }
  });

  child.on('exit', (code, signal) => {
    exited = true;
    exitCode = code;
    exitSignal = signal;
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(formatEarlyExitError(`while awaiting id=${String(id)}`));
    }
    pending.clear();
  });

  const assertStdioAlive = (method: string): void => {
    if (spawnError) {
      throw new TransportConnectionError(
        `Failed to spawn Stdio MCP server "${target.command}": ${spawnError.message}`,
        { cause: spawnError },
      );
    }
    if (exited || child.exitCode !== null || child.signalCode !== null || child.stdin.destroyed || !child.stdin.writable) {
      throw formatEarlyExitError(`before "${method}" could be sent`);
    }
  };

  const sendRequestDetailed = async (
    method: string,
    params?: Record<string, unknown>,
  ): Promise<DetailedRequestOutcome> => {
    assertStdioAlive(method);
    const id = reqSeq++;
    const builtParams = buildRequestParams(params);
    const req: JsonRpcRequest = {
      jsonrpc: '2.0',
      id,
      method,
      ...(builtParams !== undefined ? { params: builtParams } : {}),
    };
    transcript.push({ revision, direction: 'client->server', payload: req });

    const resp = await new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        const stderrHint = stderrTail.trim() ? ` (stderr: ${stderrTail.trim().slice(-300)})` : '';
        reject(new Error(`Stdio MCP request "${method}" timed out after ${timeoutMs}ms${stderrHint}`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      child.stdin.write(JSON.stringify(req) + '\n', (writeErr) => {
        if (writeErr && pending.has(id)) {
          clearTimeout(timer);
          pending.delete(id);
          if (spawnError) {
            reject(
              new TransportConnectionError(
                `Failed to spawn Stdio MCP server "${target.command}": ${spawnError.message}`,
                { cause: spawnError },
              ),
            );
          } else {
            reject(formatEarlyExitError(`while writing "${method}"`));
          }
        }
      });
    });
    transcript.push({ revision, direction: 'server->client', payload: resp });
    return { requestId: id, response: resp };
  };

  return {
    sendRequestDetailed,
    async sendRequest(method, params) {
      const { response } = await sendRequestDetailed(method, params);
      if (!response) {
        throw new Error(`Stdio transport returned null response for "${method}"`);
      }
      return response;
    },
    async sendNotification(method, params) {
      assertStdioAlive(method);
      const builtParams = revision === '2026-07-28' ? buildRequestParams(params) : params;
      const note: JsonRpcNotification = {
        jsonrpc: '2.0',
        method,
        ...(builtParams !== undefined ? { params: builtParams } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: note });
      await new Promise<void>((resolve, reject) => {
        child.stdin.write(JSON.stringify(note) + '\n', (writeErr) => {
          if (writeErr) reject(formatEarlyExitError(`while writing notification "${method}"`));
          else resolve();
        });
      });
      return { body: null };
    },
    setSessionId(id) {
      if (revision === '2025-11-25') sessionId = id;
    },
    getSessionId() {
      return revision === '2025-11-25' ? sessionId : undefined;
    },
    getHar() {
      return undefined;
    },
    async close() {
      rl.close();
      if (!exited && child.exitCode === null) {
        const waitExit = new Promise<void>((resolve) => {
          child.once('exit', () => resolve());
        });
        try {
          child.stdin.end();
        } catch {
          // ignore already-closed stdin
        }
        killChildTree('SIGTERM');
        const killTimer = setTimeout(() => {
          if (!exited && child.exitCode === null) {
            killChildTree('SIGKILL');
          }
        }, 500);
        killTimer.unref();
        await waitExit;
        clearTimeout(killTimer);
        killChildTree('SIGKILL');
      } else {
        killChildTree('SIGKILL');
      }
    },
  };
}

export function parseLastSseJsonFrame(rawSse: string, expectedRequestId?: string | number): unknown {
  const events = rawSse.split(/\r?\n\r?\n/);
  let matchedById: Record<string, unknown> | null = null;
  let lastResponseWithId: Record<string, unknown> | null = null;
  let lastAnyObject: Record<string, unknown> | null = null;

  for (const evt of events) {
    const obj = parseSseEventBlock(evt);
    if (!obj) continue;
    lastAnyObject = obj;
    if (isServerInitiatedMessage(obj)) continue;
    if (Object.hasOwn(obj, 'id')) {
      lastResponseWithId = obj;
      if (expectedRequestId !== undefined && obj['id'] === expectedRequestId) {
        matchedById = obj;
      }
    }
  }
  return matchedById ?? lastResponseWithId ?? lastAnyObject;
}
