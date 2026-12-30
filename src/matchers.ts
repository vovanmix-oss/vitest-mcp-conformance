import { runMcpConformance } from './conformance.js';
import type { ConformanceOptions, McpTransportTarget } from './types.js';

export interface MatcherResult {
  pass: boolean;
  message: () => string;
}

export interface McpConformanceCustomMatchers<R = unknown> {
  toPassMcpConformance(options?: ConformanceOptions): Promise<R>;
}

/**
 * Custom async matcher map compatible with Vitest and Jest `expect.extend(mcpConformanceMatchers)`.
 * For automatic registration and TypeScript `expect(...)` type augmentation in Vitest,
 * import `'vitest-mcp-conformance/vitest'`.
 */
export const mcpConformanceMatchers = {
  async toPassMcpConformance(
    received: McpTransportTarget | string,
    options?: ConformanceOptions,
  ): Promise<MatcherResult> {
    const target: McpTransportTarget =
      typeof received === 'string' ? { kind: 'http', url: received } : received;
    const report = await runMcpConformance(target, options);
    const failedLines: string[] = [];
    for (const rev of report.revisions) {
      for (const c of rev.checks) {
        if (c.status === 'failed') {
          failedLines.push(`  - [${rev.revision}] ${c.id} (${c.title}): ${c.message ?? 'failed'}`);
        }
      }
    }

    return {
      pass: report.passed,
      message: () =>
        report.passed
          ? `Expected MCP target "${report.targetDescription}" NOT to pass MCP conformance, but all checks passed.`
          : `Expected MCP target "${report.targetDescription}" to pass MCP conformance, but found failures:\n${failedLines.join('\n')}`,
    };
  },
};
