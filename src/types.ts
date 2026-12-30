import type { Har } from 'har-kit';

export type McpProtocolRevision = '2025-11-25' | '2026-07-28';

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcNotification {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

/**
 * Duck-typed MCP JSON-RPC `Transport` contract compatible with `@modelcontextprotocol/sdk`
 * `InMemoryTransport` (`InMemoryTransport.createLinkedPair()`) without requiring a runtime SDK dependency.
 */
export interface McpJsonRpcTransportLike {
  start?: () => Promise<void>;
  send: (message: JsonRpcRequest | JsonRpcNotification) => Promise<void>;
  close?: () => Promise<void>;
  onmessage?: ((message: unknown) => void) | undefined;
  onerror?: ((error: Error) => void) | undefined;
  onclose?: (() => void) | undefined;
}

export type McpTransportTarget =
  | {
      kind: 'handler';
      name?: string;
      handle: (
        message: JsonRpcRequest | JsonRpcNotification,
        headers: Record<string, string>,
      ) => Promise<JsonRpcResponse | null> | JsonRpcResponse | null;
    }
  | {
      kind: 'in-memory';
      name?: string;
      transport: McpJsonRpcTransportLike | (() => Promise<McpJsonRpcTransportLike> | McpJsonRpcTransportLike);
      timeoutMs?: number;
    }
  | {
      kind: 'http';
      url: string;
      headers?: Record<string, string>;
      timeoutMs?: number;
      terminateSessionOnClose?: boolean;
    }
  | {
      kind: 'stdio';
      command: string;
      args?: string[];
      env?: Record<string, string>;
      cwd?: string;
      timeoutMs?: number;
    };

export interface SampleToolCall {
  name: string;
  arguments?: Record<string, unknown>;
  expectError?: boolean;
}

export interface ConformanceOptions {
  /**
   * Protocol revisions to verify. Defaults to `['2025-11-25']` so standard
   * `@modelcontextprotocol/sdk` servers pass out of the box; pass
   * `['2025-11-25', '2026-07-28']` or `['2026-07-28']` to exercise stateless `2026-07-28`.
   */
  revisions?: McpProtocolRevision[];
  sampleToolCalls?: SampleToolCall[];
  expectedFailures?: string[];
  maxCheckLatencyMs?: number;
  recordHar?: boolean;
}

export interface TranscriptStep {
  revision: McpProtocolRevision;
  direction: 'client->server' | 'server->client';
  payload: unknown;
}

export interface ConformanceCheckResult {
  id: string;
  revision: McpProtocolRevision;
  title: string;
  status: 'passed' | 'failed' | 'expected-failure' | 'skipped';
  durationMs: number;
  message?: string;
}

export interface ConformanceRevisionReport {
  revision: McpProtocolRevision;
  passed: boolean;
  checks: ConformanceCheckResult[];
}

export interface ConformanceSuiteReport {
  passed: boolean;
  targetDescription: string;
  revisions: ConformanceRevisionReport[];
  normalizedTranscript: TranscriptStep[];
  sanitizedHar?: Har;
}
