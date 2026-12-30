#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { serializeJUnit } from 'ci-report-kit';
import { conformanceReportToJUnit, conformanceReportToSarif, runMcpConformance } from './conformance.js';
import type { McpProtocolRevision, McpTransportTarget } from './types.js';

const HELP = `vitest-mcp-conformance — Dual-revision (2025-11-25 & 2026-07-28) MCP protocol conformance runner

Usage:
  vitest-mcp-conformance --url <http://127.0.0.1:8999/mcp> [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit] [--har trace.har] [-o report.out]
  vitest-mcp-conformance --stdio "<command and args>" [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit] [-o report.out]
`;

const VALID_REVISIONS = new Set<string>(['2025-11-25', '2026-07-28']);
const VALID_FORMATS = new Set<string>(['text', 'json', 'sarif', 'junit']);

export function splitCommandLine(cmdLine: string): string[] {
  const args: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i]!;
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cmdLine.length) {
        current += cmdLine[++i]!;
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        args.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (quote) {
    throw new Error(`Unterminated quote in --stdio command: ${cmdLine}`);
  }
  if (current.length > 0) args.push(current);
  return args;
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const getFlag = (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    if (idx === -1) return undefined;
    const val = argv[idx + 1];
    if (val === undefined || val.startsWith('-')) {
      throw new Error(`Flag ${name} requires a value`);
    }
    return val;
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
      const parts = splitCommandLine(stdioCmd!.trim());
      if (parts.length === 0) {
        throw new Error('--stdio command must not be empty');
      }
      target = {
        kind: 'stdio',
        command: parts[0]!,
        args: parts.slice(1),
      };
    }

    const revRaw = getFlag('--revisions');
    let revisions: McpProtocolRevision[] | undefined;
    if (revRaw !== undefined) {
      const parsedRevs = revRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (parsedRevs.length === 0) {
        throw new Error('--revisions requires at least one revision');
      }
      for (const r of parsedRevs) {
        if (!VALID_REVISIONS.has(r)) {
          throw new Error(`Unsupported MCP revision "${r}"; expected 2025-11-25 or 2026-07-28`);
        }
      }
      revisions = parsedRevs as McpProtocolRevision[];
    }

    const harOut = getFlag('--har');
    const format = getFlag('--format') ?? 'text';
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected text, json, sarif, or junit`);
    }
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

function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
