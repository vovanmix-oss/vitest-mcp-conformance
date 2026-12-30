#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { serializeJUnit } from 'ci-report-kit';
import { conformanceReportToJUnit, conformanceReportToSarif, runMcpConformance } from './conformance.js';
import type { McpProtocolRevision, McpTransportTarget } from './types.js';

const HELP = `vitest-mcp-conformance — Dual-revision (2025-11-25 & 2026-07-28) MCP protocol conformance runner

Usage:
  vitest-mcp-conformance --url <http://127.0.0.1:8999/mcp> [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit] [--har trace.har] [-o report.out]
  vitest-mcp-conformance --stdio "<command and args>" [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit] [-o report.out]
`;

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const getFlag = (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    return idx !== -1 ? argv[idx + 1] : undefined;
  };

  try {
    const url = getFlag('--url');
    const stdioCmd = getFlag('--stdio');
    if (!url && !stdioCmd) {
      throw new Error('Specify either --url <http-endpoint> or --stdio "<command>"');
    }

    let target: McpTransportTarget;
    if (url) {
      const auth = getFlag('--auth-header');
      target = {
        kind: 'http',
        url,
        ...(auth ? { headers: { Authorization: auth } } : {}),
      };
    } else {
      const parts = stdioCmd!.trim().split(/\s+/);
      target = {
        kind: 'stdio',
        command: parts[0]!,
        args: parts.slice(1),
      };
    }

    const revRaw = getFlag('--revisions');
    const revisions = revRaw
      ? (revRaw.split(',').map((s) => s.trim()) as McpProtocolRevision[])
      : undefined;
    const harOut = getFlag('--har');
    const format = getFlag('--format') ?? 'text';
    const outPath = getFlag('-o') ?? getFlag('--output');

    const report = await runMcpConformance(target, {
      revisions,
      recordHar: Boolean(harOut) || target.kind === 'http',
    });

    if (harOut && report.sanitizedHar) {
      await mkdir(dirname(harOut), { recursive: true });
      await writeFile(harOut, JSON.stringify(report.sanitizedHar, null, 2) + '\n', 'utf8');
    }

    let rendered: string;
    if (format === 'json') {
      rendered = JSON.stringify(report, null, 2) + '\n';
    } else if (format === 'sarif') {
      rendered = JSON.stringify(conformanceReportToSarif(report), null, 2) + '\n';
    } else if (format === 'junit') {
      rendered = serializeJUnit(conformanceReportToJUnit(report));
    } else {
      const lines: string[] = [`MCP Conformance Target: ${report.targetDescription} (${report.passed ? 'PASSED' : 'FAILED'})`];
      for (const rev of report.revisions) {
        lines.push(`\nRevision ${rev.revision}: ${rev.passed ? 'PASS' : 'FAIL'}`);
        for (const c of rev.checks) {
          const icon = c.status === 'passed' ? 'PASS' : c.status === 'expected-failure' ? 'XFAIL' : 'FAIL';
          lines.push(`  [${icon}] ${c.id} ${c.title} (${c.durationMs}ms)${c.message ? ` — ${c.message}` : ''}`);
        }
      }
      rendered = lines.join('\n') + '\n';
    }

    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
    } else {
      process.stdout.write(rendered);
    }

    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`vitest-mcp-conformance error: ${msg}\n`);
    return 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
