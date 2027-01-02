#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { serializeJUnit } from 'ci-report-kit';
import { formatConformanceMarkdownReport, renderConformanceBadgeSvg } from './badge.js';
import { conformanceReportToJUnit, conformanceReportToSarif, runMcpConformance } from './conformance.js';
import { startMockOAuth21Server } from './oauth-mock.js';
import { runOAuthRevocationConformance } from './security-conformance.js';
import type { McpProtocolRevision, McpTransportTarget } from './types.js';

const HELP = `vitest-mcp-conformance — Model Context Protocol wire-conformance runner (2025-11-25 default, opt-in 2026-07-28)

Usage:
  vitest-mcp-conformance --url <http://127.0.0.1:8999/mcp> [--auth-header <Bearer ...>] [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit|markdown] [--badge badge.svg] [--har trace.har] [-o report.out]
  vitest-mcp-conformance --stdio "<command and args>" [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit|markdown] [--badge badge.svg] [-o report.out]
  vitest-mcp-conformance --oauth-revocation-self-test [--format text|json]
`;

const VALID_REVISIONS = new Set<string>(['2025-11-25', '2026-07-28']);
const VALID_FORMATS = new Set<string>(['text', 'json', 'sarif', 'junit', 'markdown']);
const VALUE_FLAGS = new Set([
  '--url',
  '--stdio',
  '--auth-header',
  '--revisions',
  '--har',
  '--badge',
  '--format',
  '-o',
  '--output',
]);
const BOOLEAN_FLAGS = new Set(['--oauth-revocation-self-test']);

export function splitCommandLine(cmdLine: string): string[] {
  const args: string[] = [];
  let current = '';
  let inToken = false;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i]!;
    if (quote) {
      inToken = true;
      if (ch === '\\' && quote === '"' && i + 1 < cmdLine.length) {
        current += cmdLine[++i]!;
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      inToken = true;
    } else if (/\s/.test(ch)) {
      if (inToken) {
        args.push(current);
        current = '';
        inToken = false;
      }
    } else {
      current += ch;
      inToken = true;
    }
  }
  if (quote) {
    throw new Error(`Unterminated quote in --stdio command: ${cmdLine}`);
  }
  if (inToken) args.push(current);
  return args;
}

function normalizeArgv(argv: readonly string[]): string[] {
  const out: string[] = [];
  for (const tok of argv) {
    if (tok.startsWith('-') && tok !== '--' && tok.includes('=')) {
      const eq = tok.indexOf('=');
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}

export async function runCli(rawArgv: string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  try {
    const flags = new Map<string, string>();
    const boolFlags = new Set<string>();
    for (let i = 0; i < argv.length; i++) {
      const tok = argv[i]!;
      if (BOOLEAN_FLAGS.has(tok)) {
        boolFlags.add(tok);
      } else if (VALUE_FLAGS.has(tok)) {
        if (i + 1 >= argv.length) {
          throw new Error(`Flag ${tok} requires a value`);
        }
        const val = argv[++i]!;
        if (val.length === 0 || val.startsWith('-')) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (tok.startsWith('-')) {
        throw new Error(`Unknown flag "${tok}"`);
      } else {
        throw new Error(`Unexpected positional argument "${tok}"`);
      }
    }

    if (boolFlags.has('--oauth-revocation-self-test')) {
      const format = flags.get('--format') ?? 'text';
      const oauth = await startMockOAuth21Server();
      try {
        const res = await runOAuthRevocationConformance(oauth);
        if (format === 'json') {
          process.stdout.write(JSON.stringify(res, null, 2) + '\n');
        } else {
          process.stdout.write(
            `OAuth 2.1 DCR + PKCE S256 + RFC 7009 Revocation Self-Test: ${res.passed ? 'PASSED' : 'FAILED'} (${res.stepsPassed}/${res.totalSteps})\n`,
          );
        }
        return res.passed ? 0 : 1;
      } finally {
        await oauth.close();
      }
    }

    const url = flags.get('--url');
    const stdioCmd = flags.get('--stdio');
    if (!url && !stdioCmd) {
      throw new Error('Specify either --url <http-endpoint> or --stdio "<command>"');
    }
    if (url && stdioCmd) {
      throw new Error('Specify either --url or --stdio, not both');
    }

    let target: McpTransportTarget;
    if (url) {
      const auth = flags.get('--auth-header');
      target = {
        kind: 'http',
        url,
        ...(auth ? { headers: { Authorization: auth } } : {}),
      };
    } else {
      const parts = splitCommandLine(stdioCmd!.trim());
      if (parts.length === 0 || parts[0]!.length === 0) {
        throw new Error('--stdio command must not be empty');
      }
      target = {
        kind: 'stdio',
        command: parts[0]!,
        args: parts.slice(1),
      };
    }

    const revRaw = flags.get('--revisions');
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

    const harOut = flags.get('--har');
    if (harOut && target.kind !== 'http') {
      process.stderr.write(
        'vitest-mcp-conformance warning: --har only records HTTP/SSE transport traffic; ignoring --har for --stdio target.\n',
      );
    }

    const format = flags.get('--format') ?? 'text';
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected text, json, sarif, junit, or markdown`);
    }
    const outPath = flags.get('-o') ?? flags.get('--output');

    const report = await runMcpConformance(target, {
      revisions,
      recordHar: target.kind === 'http',
    });

    if (report.fatalTransportError) {
      process.stderr.write(`vitest-mcp-conformance transport error: ${report.fatalTransportError}\n`);
    }

    const badgeOut = flags.get('--badge');
    if (badgeOut) {
      await mkdir(dirname(badgeOut), { recursive: true });
      await writeFile(badgeOut, renderConformanceBadgeSvg(report), 'utf8');
    }
    if (process.env['GITHUB_STEP_SUMMARY']) {
      await writeFile(process.env['GITHUB_STEP_SUMMARY'], formatConformanceMarkdownReport(report), {
        encoding: 'utf8',
        flag: 'a',
      });
    }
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
    } else if (format === 'markdown') {
      rendered = formatConformanceMarkdownReport(report);
    } else {
      const lines: string[] = [
        `MCP Conformance Target: ${report.targetDescription} (${report.passed ? 'PASSED' : 'FAILED'})`,
      ];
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

    if (report.fatalTransportError) {
      return 2;
    }
    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`vitest-mcp-conformance error: ${msg}\n`);
    return 2;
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
