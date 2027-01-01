import { describe, expect, it } from 'vitest';
import { formatConformanceMarkdownReport, renderConformanceBadgeSvg } from '../src/badge.js';
import type { ConformanceSuiteReport } from '../src/types.js';

describe('SVG conformance badge and PR markdown scorecard', () => {
  it('renders passing SVG badge and sticky PR markdown table', () => {
    const mockReport: ConformanceSuiteReport = {
      targetDescription: 'http://127.0.0.1:3000/mcp',
      passed: true,
      normalizedTranscript: [],
      revisions: [
        {
          revision: '2025-11-25',
          passed: true,
          checks: [
            {
              id: 'MCP-INIT',
              revision: '2025-11-25',
              title: 'Initialize handshake',
              status: 'passed',
              durationMs: 4,
            },
          ],
        },
      ],
    };
    const svg = renderConformanceBadgeSvg(mockReport);
    expect(svg).toContain('<svg');
    expect(svg).toContain('MCP 2025-11-25');
    expect(svg).toContain('conformance passing');

    const md = formatConformanceMarkdownReport(mockReport);
    expect(md).toContain('<!-- vovanmix-oss:vitest-mcp-conformance -->');
    expect(md).toContain('MCP-INIT');
  });
});
