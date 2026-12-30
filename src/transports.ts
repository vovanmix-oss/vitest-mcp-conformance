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

export interface TransportSession {
  sendRequest(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse>;
  sendNotification(method: string, params?: Record<string, unknown>): Promise<{ httpStatus?: number; body: unknown }>;
  setSessionId(id: string | undefined): void;
  getSessionId(): string | undefined;
  getHar(): Har | undefined;
  close(): Promise<void>;
}

export async function createTransportSession(
  target: McpTransportTarget,
  revision: McpProtocolRevision,
  transcript: TranscriptStep[],
  recordHar: boolean,
): Promise<TransportSession> {
  let reqSeq = 1;
  let sessionId: string | undefined;

  const buildParams = (params?: Record<string, unknown>): Record<string, unknown> | undefined => {
    if (revision === '2026-07-28') {
      return {
        ...(params ?? {}),
        _meta: {
          ...((params?.['_meta'] as Record<string, unknown> | undefined) ?? {}),
          protocolVersion: '2026-07-28',
        },
      };
    }
    return params;
  };

  if (target.kind === 'handler') {
    const buildHeaders = (): Record<string, string> => ({
      'mcp-protocol-version': revision,
      ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
    });

    return {
      async sendRequest(method, params) {
        const req: JsonRpcRequest = {
          jsonrpc: '2.0',
          id: reqSeq++,
          method,
          ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: req });
        const resp = await target.handle(req, buildHeaders());
        if (!resp) {
          throw new Error(`Handler returned null for request method "${method}"`);
        }
        transcript.push({ revision, direction: 'server->client', payload: resp });
        return resp;
      },
      async sendNotification(method, params) {
        const note: JsonRpcNotification = {
          jsonrpc: '2.0',
          method,
          ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: note });
        const resp = await target.handle(note, buildHeaders());
        if (resp !== null) {
          transcript.push({ revision, direction: 'server->client', payload: resp });
        }
        return { body: resp };
      },
      setSessionId(id) {
        sessionId = id;
      },
      getSessionId() {
        return sessionId;
      },
      getHar() {
        return undefined;
      },
      async close() {},
    };
  }

  if (target.kind === 'http') {
    const harEntries: HarEntry[] = [];
    const timeoutMs = target.timeoutMs ?? 5000;

    const doHttpPost = async (
      payload: JsonRpcRequest | JsonRpcNotification,
    ): Promise<{ status: number; headers: Headers; parsedBody: unknown }> => {
      const bodyText = JSON.stringify(payload);
      const reqHeaders: Record<string, string> = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': revision,
        ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
        ...(target.headers ?? {}),
      };

      const startedIso = new Date().toISOString();
      const t0 = performance.now();
      const resp = await fetch(target.url, {
        method: 'POST',
        headers: reqHeaders,
        body: bodyText,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const rawText = await resp.text();
      const elapsed = Number((performance.now() - t0).toFixed(2));

      const returnedSession = resp.headers.get('mcp-session-id');
      if (returnedSession) {
        sessionId = returnedSession;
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

      const ct = (resp.headers.get('content-type') ?? '').toLowerCase();
      let parsedBody: unknown = null;
      if (rawText.trim().length > 0) {
        if (ct.includes('text/event-stream')) {
          parsedBody = parseLastSseJsonFrame(rawText);
        } else {
          parsedBody = JSON.parse(rawText);
        }
      }

      return { status: resp.status, headers: resp.headers, parsedBody };
    };

    return {
      async sendRequest(method, params) {
        const req: JsonRpcRequest = {
          jsonrpc: '2.0',
          id: reqSeq++,
          method,
          ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: req });
        const { parsedBody, status } = await doHttpPost(req);
        if (!parsedBody || typeof parsedBody !== 'object') {
          throw new Error(`HTTP ${status}: expected JSON-RPC response object for "${method}"`);
        }
        transcript.push({ revision, direction: 'server->client', payload: parsedBody });
        return parsedBody as JsonRpcResponse;
      },
      async sendNotification(method, params) {
        const note: JsonRpcNotification = {
          jsonrpc: '2.0',
          method,
          ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
        };
        transcript.push({ revision, direction: 'client->server', payload: note });
        const { status, parsedBody } = await doHttpPost(note);
        if (parsedBody !== null) {
          transcript.push({ revision, direction: 'server->client', payload: parsedBody });
        }
        return { httpStatus: status, body: parsedBody };
      },
      setSessionId(id) {
        sessionId = id;
      },
      getSessionId() {
        return sessionId;
      },
      getHar() {
        if (!recordHar) return undefined;
        const rawHar: Har = {
          log: {
            version: '1.2',
            creator: { name: 'vitest-mcp-conformance', version: '0.1.0' },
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
      async close() {},
    };
  }

  // Stdio child process transport
  const timeoutMs = target.timeoutMs ?? 5000;
  const child: ChildProcessWithoutNullStreams = spawn(target.command, target.args ?? [], {
    cwd: target.cwd,
    env: { ...process.env, ...(target.env ?? {}) },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const pending = new Map<
    string | number,
    { resolve: (val: JsonRpcResponse) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
  >();

  const rl = createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) return;
    try {
      const msg = JSON.parse(trimmed) as JsonRpcResponse;
      if (msg.id !== undefined && msg.id !== null && pending.has(msg.id)) {
        const entry = pending.get(msg.id)!;
        clearTimeout(entry.timer);
        pending.delete(msg.id);
        entry.resolve(msg);
      }
    } catch {
      // ignore non-JSON log lines
    }
  });

  child.on('exit', (code) => {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(`Stdio MCP process exited early (code ${String(code)}) while awaiting id=${String(id)}`));
    }
    pending.clear();
  });

  return {
    async sendRequest(method, params) {
      const id = reqSeq++;
      const req: JsonRpcRequest = {
        jsonrpc: '2.0',
        id,
        method,
        ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: req });

      const resp = await new Promise<JsonRpcResponse>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`Stdio MCP request "${method}" timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer });
        child.stdin.write(JSON.stringify(req) + '\n');
      });
      transcript.push({ revision, direction: 'server->client', payload: resp });
      return resp;
    },
    async sendNotification(method, params) {
      const note: JsonRpcNotification = {
        jsonrpc: '2.0',
        method,
        ...(buildParams(params) !== undefined ? { params: buildParams(params) } : {}),
      };
      transcript.push({ revision, direction: 'client->server', payload: note });
      child.stdin.write(JSON.stringify(note) + '\n');
      return { body: null };
    },
    setSessionId(id) {
      sessionId = id;
    },
    getSessionId() {
      return sessionId;
    },
    getHar() {
      return undefined;
    },
    async close() {
      rl.close();
      if (!child.killed) {
        child.stdin.end();
        child.kill('SIGTERM');
      }
    },
  };
}

function parseLastSseJsonFrame(rawSse: string): unknown {
  const events = rawSse.split(/\r?\n\r?\n/);
  let lastParsed: unknown = null;
  for (const evt of events) {
    const dataLines: string[] = [];
    for (const line of evt.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length > 0) {
      const joined = dataLines.join('\n').trim();
      if (joined) {
        lastParsed = JSON.parse(joined);
      }
    }
  }
  return lastParsed;
}
