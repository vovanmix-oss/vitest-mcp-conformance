import type { ConformanceSuiteReport } from './types.js';

export function renderConformanceBadgeSvg(report: ConformanceSuiteReport): string {
  const revLabel = report.revisions.map((r) => r.revision).join(' + ') || '2025-11-25';
  const left = `MCP ${revLabel}`;
  const right = report.passed ? 'conformance passing' : 'conformance failing';
  const color = report.passed ? '#0f766e' : '#b91c1c';
  const leftWidth = Math.max(96, left.length * 7 + 16);
  const rightWidth = Math.max(126, right.length * 6.8 + 16);
  const totalWidth = Math.round(leftWidth + rightWidth);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${left}: ${right}">
  <title>${left}: ${right}</title>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftWidth}" height="20" fill="#1e293b"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${color}"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${Math.round(leftWidth / 2)}" y="14">${left}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="14">${right}</text>
  </g>
</svg>\n`;
}

export function formatConformanceMarkdownReport(report: ConformanceSuiteReport): string {
  const lines = [
    '<!-- vovanmix-oss:vitest-mcp-conformance -->',
    `### MCP Wire Conformance (${report.passed ? 'PASSED' : 'FAILED'})`,
    '',
    `Target: \`${report.targetDescription}\``,
    '',
    '| Revision | Check ID | Check | Status | Latency |',
    '| :--- | :--- | :--- | :--- | ---: |',
  ];
  for (const rev of report.revisions) {
    for (const c of rev.checks) {
      lines.push(`| \`${rev.revision}\` | \`${c.id}\` | ${c.title} | **${c.status}** | ${c.durationMs}ms |`);
    }
  }
  return lines.join('\n') + '\n';
}
