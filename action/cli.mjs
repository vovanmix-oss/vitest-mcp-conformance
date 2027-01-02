#!/usr/bin/env node

// src/cli.ts
import { realpathSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}
function stripFileScheme(raw) {
  let s = raw.trim().replace(/^file:\/\/localhost(?=\/|$)/i, "file://");
  if (s.startsWith("file:///")) {
    s = s.slice("file:///".length);
    if (!/^[A-Za-z]:/.test(s)) {
      s = "/" + s;
    }
  } else if (s.startsWith("file://")) {
    s = s.slice("file://".length);
  }
  return s;
}
function normalizeArtifactUri(rawPath, workspaceRoot) {
  let cleaned = stripFileScheme(rawPath).replace(/\\/g, "/");
  if (workspaceRoot) {
    let root = stripFileScheme(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
    if (root.length > 0 && cleaned.startsWith(root + "/")) {
      cleaned = cleaned.slice(root.length + 1);
    } else if (cleaned === root) {
      cleaned = ".";
    }
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  cleaned = cleaned.replace(/^\/+/, "");
  const parts = cleaned.split("/");
  const resolved = [];
  for (const part of parts) {
    if (!part || part === ".")
      continue;
    if (part === "..") {
      if (resolved.length > 0) {
        resolved.pop();
      }
      continue;
    }
    resolved.push(encodeUriSegment(part));
  }
  return resolved.length > 0 ? resolved.join("/") : "unknown";
}
function encodeUriSegment(segment) {
  let raw = segment;
  try {
    raw = decodeURIComponent(segment);
  } catch {
  }
  return encodeURIComponent(raw).replace(/%3A/gi, ":").replace(/%40/gi, "@");
}

// node_modules/ci-report-kit/dist/xml.js
function stripInvalidXml10Chars(input) {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 56320 && next <= 57343) {
        out += input[i] + input[i + 1];
        i++;
      }
      continue;
    }
    if (code >= 56320 && code <= 57343) {
      continue;
    }
    if (code === 9 || code === 10 || code === 13 || code >= 32 && code <= 55295 || code >= 57344 && code <= 65533) {
      out += input[i];
    }
  }
  return out;
}
function escapeXmlText(input) {
  const clean = stripInvalidXml10Chars(input);
  return clean.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function escapeXmlAttr(input) {
  return escapeXmlText(input).replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\n/g, "&#10;").replace(/\r/g, "&#13;").replace(/\t/g, "&#9;");
}

// node_modules/ci-report-kit/dist/sarif.js
var SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
var SarifBuilder = class {
  opts;
  rulesMap = /* @__PURE__ */ new Map();
  artifactsMap = /* @__PURE__ */ new Map();
  results = [];
  invocations = [];
  constructor(options) {
    if (!options.toolName || options.toolName.trim().length === 0) {
      throw new Error("SarifBuilder requires a non-empty toolName");
    }
    this.opts = options;
  }
  addRule(descriptor) {
    const existing = this.rulesMap.get(descriptor.id);
    if (existing) {
      existing.descriptor = { ...existing.descriptor, ...descriptor };
      return this;
    }
    this.rulesMap.set(descriptor.id, {
      index: this.rulesMap.size,
      descriptor: { ...descriptor }
    });
    return this;
  }
  addArtifact(uri, metadata) {
    const normalized = normalizeArtifactUri(uri, this.opts.workspaceRoot);
    const existing = this.artifactsMap.get(normalized);
    if (existing) {
      if (metadata) {
        existing.artifact = { ...existing.artifact, ...metadata, location: existing.artifact.location };
      }
      return existing.index;
    }
    const index = this.artifactsMap.size;
    this.artifactsMap.set(normalized, {
      index,
      artifact: {
        location: { uri: normalized, uriBaseId: "%SRCROOT%", index },
        ...metadata
      }
    });
    return index;
  }
  addInvocation(invocation) {
    this.invocations.push(invocation);
    return this;
  }
  addFinding(input) {
    let ruleEntry = this.rulesMap.get(input.ruleId);
    if (!ruleEntry) {
      this.addRule({ id: input.ruleId });
      ruleEntry = this.rulesMap.get(input.ruleId);
    }
    const result = {
      ruleId: input.ruleId,
      ruleIndex: ruleEntry.index,
      level: input.level ?? ruleEntry.descriptor.defaultConfiguration?.level ?? "warning",
      message: {
        text: input.message,
        ...input.markdownMessage ? { markdown: input.markdownMessage } : {}
      }
    };
    if (input.kind) {
      result.kind = input.kind;
    }
    if (input.file) {
      const normalizedUri = normalizeArtifactUri(input.file, this.opts.workspaceRoot);
      const artifactIndex = this.addArtifact(normalizedUri);
      const startLine = input.startLine !== void 0 ? Math.max(1, Math.trunc(input.startLine)) : void 0;
      const startColumn = input.startColumn !== void 0 ? Math.max(1, Math.trunc(input.startColumn)) : void 0;
      const endLine = input.endLine !== void 0 && startLine !== void 0 ? Math.max(startLine, Math.trunc(input.endLine)) : void 0;
      const endColumn = input.endColumn !== void 0 ? Math.max(endLine !== void 0 && startLine !== void 0 && endLine === startLine && startColumn !== void 0 ? startColumn : 1, Math.trunc(input.endColumn)) : void 0;
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizedUri,
              uriBaseId: "%SRCROOT%",
              index: artifactIndex
            },
            ...startLine !== void 0 ? {
              region: {
                startLine,
                ...startColumn !== void 0 ? { startColumn } : {},
                ...endLine !== void 0 ? { endLine } : {},
                ...endColumn !== void 0 ? { endColumn } : {},
                ...input.snippet !== void 0 ? { snippet: { text: input.snippet } } : {}
              }
            } : {}
          }
        }
      ];
    }
    const lineSource = input.lineContentForFingerprint ?? input.snippet;
    const partialFingerprints = {
      ...input.partialFingerprints ?? {}
    };
    if (!partialFingerprints["primaryLocationLineHash"] && lineSource !== void 0) {
      partialFingerprints["primaryLocationLineHash"] = computeLineFingerprint({
        lineContent: lineSource,
        ruleId: input.ruleId
      });
    }
    if (Object.keys(partialFingerprints).length > 0) {
      result.partialFingerprints = partialFingerprints;
    }
    if (input.fixes && input.fixes.length > 0) {
      result.fixes = input.fixes;
    }
    if (input.suppressions && input.suppressions.length > 0) {
      result.suppressions = input.suppressions;
    }
    if (input.properties && Object.keys(input.properties).length > 0) {
      result.properties = input.properties;
    }
    this.results.push(result);
    return this;
  }
  buildRun() {
    const rules = Array.from(this.rulesMap.values()).sort((a, b) => a.index - b.index).map((r) => r.descriptor);
    const artifacts = Array.from(this.artifactsMap.values()).sort((a, b) => a.index - b.index).map((a) => a.artifact);
    const run = {
      tool: {
        driver: {
          name: this.opts.toolName,
          ...this.opts.toolVersion ? {
            version: this.opts.toolVersion,
            .../^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(this.opts.toolVersion) ? { semanticVersion: this.opts.toolVersion } : {}
          } : {},
          ...this.opts.informationUri ? { informationUri: this.opts.informationUri } : {},
          ...this.opts.organization ? { organization: this.opts.organization } : {},
          ...rules.length > 0 ? { rules } : {}
        }
      },
      results: this.results.map((r) => structuredClone(r)),
      columnKind: "utf16CodeUnits"
    };
    if (artifacts.length > 0) {
      run.artifacts = artifacts;
      run.originalUriBaseIds = {
        "%SRCROOT%": {
          description: { text: "Repository root directory" }
        }
      };
    }
    if (this.invocations.length > 0) {
      run.invocations = this.invocations.map((inv) => structuredClone(inv));
    }
    if (this.opts.automationId) {
      run.automationDetails = { id: this.opts.automationId };
    }
    return run;
  }
  build() {
    return {
      $schema: SARIF_SCHEMA_URL,
      version: "2.1.0",
      runs: [this.buildRun()]
    };
  }
};
function resolveEffectiveResultLevel(res, run, rulesById) {
  if (res.level !== void 0)
    return res.level;
  const indexedRule = res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex] : void 0;
  const rule = indexedRule ?? (res.ruleId ? rulesById ? rulesById.get(res.ruleId) : run.tool.driver.rules?.find((r) => r.id === res.ruleId) : void 0);
  return rule?.defaultConfiguration?.level ?? "warning";
}

// node_modules/ci-report-kit/dist/junit.js
var JUnitBuilder = class {
  name;
  suites = [];
  constructor(name) {
    this.name = name;
  }
  addSuite(input) {
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let computedTime = 0;
    for (const tc of input.testcases) {
      if (tc.failures && tc.failures.length > 0)
        failures++;
      if (tc.errors && tc.errors.length > 0)
        errors++;
      if (tc.skipped)
        skipped++;
      if (typeof tc.time === "number" && Number.isFinite(tc.time)) {
        computedTime += tc.time;
      }
    }
    this.suites.push({
      name: input.name,
      tests: input.testcases.length,
      failures,
      errors,
      skipped,
      time: input.time ?? Number(computedTime.toFixed(6)),
      ...input.timestamp ? { timestamp: input.timestamp } : {},
      ...input.hostname ? { hostname: input.hostname } : {},
      ...input.file ? { file: input.file } : {},
      ...input.properties ? { properties: input.properties } : {},
      testcases: input.testcases.map((tc) => structuredClone(tc)),
      ...input.systemOut !== void 0 ? { systemOut: input.systemOut } : {},
      ...input.systemErr !== void 0 ? { systemErr: input.systemErr } : {}
    });
    return this;
  }
  build() {
    let tests = 0;
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let time = 0;
    for (const s of this.suites) {
      tests += s.tests;
      failures += s.failures;
      errors += s.errors;
      skipped += s.skipped;
      time += s.time ?? 0;
    }
    return {
      ...this.name ? { name: this.name } : {},
      tests,
      failures,
      errors,
      skipped,
      time: Number(time.toFixed(6)),
      suites: this.suites.map((s) => structuredClone(s))
    };
  }
  toXml() {
    return serializeJUnit(this.build());
  }
};
function serializeJUnit(report) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>'];
  const rootAttrs = [];
  if (report.name)
    rootAttrs.push(`name="${escapeXmlAttr(report.name)}"`);
  rootAttrs.push(`tests="${report.tests}"`);
  rootAttrs.push(`failures="${report.failures}"`);
  rootAttrs.push(`errors="${report.errors}"`);
  rootAttrs.push(`skipped="${report.skipped}"`);
  if (report.time !== void 0)
    rootAttrs.push(`time="${formatSeconds(report.time)}"`);
  lines.push(`<testsuites ${rootAttrs.join(" ")}>`);
  for (const suite of report.suites) {
    const suiteAttrs = [
      `name="${escapeXmlAttr(suite.name)}"`,
      `tests="${suite.tests}"`,
      `failures="${suite.failures}"`,
      `errors="${suite.errors}"`,
      `skipped="${suite.skipped}"`
    ];
    if (suite.time !== void 0)
      suiteAttrs.push(`time="${formatSeconds(suite.time)}"`);
    if (suite.timestamp)
      suiteAttrs.push(`timestamp="${escapeXmlAttr(suite.timestamp)}"`);
    if (suite.hostname)
      suiteAttrs.push(`hostname="${escapeXmlAttr(suite.hostname)}"`);
    if (suite.file)
      suiteAttrs.push(`file="${escapeXmlAttr(suite.file)}"`);
    lines.push(`  <testsuite ${suiteAttrs.join(" ")}>`);
    if (suite.properties && suite.properties.length > 0) {
      lines.push("    <properties>");
      for (const prop of suite.properties) {
        lines.push(`      <property name="${escapeXmlAttr(prop.name)}" value="${escapeXmlAttr(prop.value)}"/>`);
      }
      lines.push("    </properties>");
    }
    for (const tc of suite.testcases) {
      const tcAttrs = [`name="${escapeXmlAttr(tc.name)}"`];
      if (tc.classname)
        tcAttrs.push(`classname="${escapeXmlAttr(tc.classname)}"`);
      if (tc.time !== void 0)
        tcAttrs.push(`time="${formatSeconds(tc.time)}"`);
      if (tc.file)
        tcAttrs.push(`file="${escapeXmlAttr(tc.file)}"`);
      if (tc.line !== void 0)
        tcAttrs.push(`line="${tc.line}"`);
      if (tc.assertions !== void 0)
        tcAttrs.push(`assertions="${tc.assertions}"`);
      const hasChildren = Boolean(tc.skipped) || tc.failures !== void 0 && tc.failures.length > 0 || tc.errors !== void 0 && tc.errors.length > 0 || tc.systemOut !== void 0 || tc.systemErr !== void 0;
      if (!hasChildren) {
        lines.push(`    <testcase ${tcAttrs.join(" ")}/>`);
        continue;
      }
      lines.push(`    <testcase ${tcAttrs.join(" ")}>`);
      if (tc.skipped) {
        if (typeof tc.skipped === "object" && tc.skipped.message) {
          lines.push(`      <skipped message="${escapeXmlAttr(tc.skipped.message)}"/>`);
        } else {
          lines.push("      <skipped/>");
        }
      }
      for (const fail of tc.failures ?? []) {
        lines.push(renderFailureTag("failure", fail));
      }
      for (const err of tc.errors ?? []) {
        lines.push(renderFailureTag("error", err));
      }
      if (tc.systemOut !== void 0) {
        lines.push(`      <system-out>${escapeXmlText(tc.systemOut)}</system-out>`);
      }
      if (tc.systemErr !== void 0) {
        lines.push(`      <system-err>${escapeXmlText(tc.systemErr)}</system-err>`);
      }
      lines.push("    </testcase>");
    }
    if (suite.systemOut !== void 0) {
      lines.push(`    <system-out>${escapeXmlText(suite.systemOut)}</system-out>`);
    }
    if (suite.systemErr !== void 0) {
      lines.push(`    <system-err>${escapeXmlText(suite.systemErr)}</system-err>`);
    }
    lines.push("  </testsuite>");
  }
  lines.push("</testsuites>");
  return lines.join("\n") + "\n";
}
function renderFailureTag(tag, item) {
  const attrs = [`message="${escapeXmlAttr(item.message)}"`];
  if (item.type)
    attrs.push(`type="${escapeXmlAttr(item.type)}"`);
  if (item.details !== void 0 && item.details.length > 0) {
    return `      <${tag} ${attrs.join(" ")}>${escapeXmlText(item.details)}</${tag}>`;
  }
  return `      <${tag} ${attrs.join(" ")}/>`;
}
function formatSeconds(sec) {
  if (!Number.isFinite(sec) || sec < 0)
    return "0";
  return Number(sec.toFixed(6)).toString();
}

// node_modules/ci-report-kit/dist/convert.js
var LEVEL_RANK = {
  error: 3,
  warning: 2,
  note: 1,
  none: 0
};
var VALID_FAIL_ON_LEVELS = /* @__PURE__ */ new Set(["error", "warning", "note"]);
function sarifToJUnit(log, options) {
  const failOn = options?.failOnLevel ?? "warning";
  if (!VALID_FAIL_ON_LEVELS.has(failOn)) {
    throw new RangeError(`Invalid failOnLevel "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  const thresholdRank = LEVEL_RANK[failOn];
  const includePassing = options?.includePassingRules ?? true;
  const builder = new JUnitBuilder("SARIF Static Analysis");
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    const rulesById = new Map((run.tool.driver.rules ?? []).map((r) => [r.id, r]));
    const cases = [];
    const triggeredRules = /* @__PURE__ */ new Set();
    for (const res of run.results) {
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "unknown-rule";
      triggeredRules.add(effectiveRuleId);
      const loc = res.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation?.uri;
      const line = loc?.region?.startLine;
      const col = loc?.region?.startColumn;
      const locLabel = uri ? `${uri}${line ? `:${line}` : ""}${col ? `:${col}` : ""}` : "global";
      const level = resolveEffectiveResultLevel(res, run, rulesById);
      const isSuppressed = Boolean(res.suppressions && res.suppressions.length > 0);
      if (isSuppressed) {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          skipped: { message: "Suppressed finding" }
        });
        continue;
      }
      const shouldFail = LEVEL_RANK[level] >= thresholdRank && res.kind !== "pass" && res.kind !== "notApplicable";
      if (shouldFail) {
        const detailsLines = [
          `Rule: ${effectiveRuleId}`,
          `Severity: ${level}`,
          `Location: ${locLabel}`,
          `Message: ${res.message?.text ?? res.message?.id ?? ""}`
        ];
        if (loc?.region?.snippet?.text) {
          detailsLines.push(`Snippet: ${loc.region.snippet.text}`);
        }
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          failures: [
            {
              message: res.message?.text ?? res.message?.id ?? "",
              type: `${level}:${effectiveRuleId}`,
              details: detailsLines.join("\n")
            }
          ]
        });
      } else {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {}
        });
      }
    }
    if (includePassing) {
      for (const rule of run.tool.driver.rules ?? []) {
        if (!triggeredRules.has(rule.id)) {
          cases.push({
            name: `[${rule.id}] 0 findings`,
            classname: `${toolName}.${rule.id}`
          });
        }
      }
    }
    builder.addSuite({
      name: toolName,
      testcases: cases
    });
  }
  return builder.build();
}

// src/badge.ts
function escapeXml(raw) {
  return raw.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function escapeMdCell(raw) {
  return raw.replace(/\r?\n+/g, " ").replace(/\|/g, "\\|").replace(/`/g, "\\`");
}
function renderConformanceBadgeSvg(report) {
  const revLabel = report.revisions.map((r) => r.revision).join(" + ") || "2025-11-25";
  const leftRaw = `MCP ${revLabel}`;
  const rightRaw = report.passed ? "conformance passing" : "conformance failing";
  const color = report.passed ? "#0f766e" : "#b91c1c";
  const leftWidth = Math.max(96, leftRaw.length * 7 + 16);
  const rightWidth = Math.max(126, rightRaw.length * 6.8 + 16);
  const totalWidth = Math.round(leftWidth + rightWidth);
  const left = escapeXml(leftRaw);
  const right = escapeXml(rightRaw);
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
</svg>
`;
}
function formatConformanceMarkdownReport(report) {
  const safeTarget = report.targetDescription.replace(/\r?\n+/g, " ").replace(/`/g, "'");
  const lines = [
    "<!-- vovanmix-oss:vitest-mcp-conformance -->",
    `### MCP Wire Conformance (${report.passed ? "PASSED" : "FAILED"})`,
    "",
    `Target: \`${safeTarget}\``,
    "",
    "| Revision | Check ID | Check | Status | Latency |",
    "| :--- | :--- | :--- | :--- | ---: |"
  ];
  for (const rev of report.revisions) {
    for (const c of rev.checks) {
      lines.push(
        `| \`${escapeMdCell(rev.revision)}\` | \`${escapeMdCell(c.id)}\` | ${escapeMdCell(c.title)} | **${c.status}** | ${c.durationMs}ms |`
      );
    }
  }
  return lines.join("\n") + "\n";
}

// node_modules/har-kit/dist/validate.js
var ISO_8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/;
var SUPPORTED_HAR_VERSIONS = /* @__PURE__ */ new Set(["1.1", "1.2"]);
function validateHar(input) {
  const errors = [];
  if (!isObj(input)) {
    return {
      valid: false,
      errors: [{ instancePath: "", keyword: "type", message: "HAR root must be an object" }]
    };
  }
  const log = input["log"];
  if (!isObj(log)) {
    errors.push({ instancePath: "/log", keyword: "required", message: 'Missing required "log" object' });
    return { valid: false, errors };
  }
  const ver = reqString(log, "version", "/log", errors, true);
  if (ver !== void 0 && !SUPPORTED_HAR_VERSIONS.has(ver)) {
    errors.push({
      instancePath: "/log/version",
      keyword: "enum",
      message: `Unsupported HAR version "${ver}"; expected "1.2" or "1.1"`
    });
  }
  validateCreator(log["creator"], "/log/creator", errors, true);
  if (log["browser"] !== void 0) {
    validateCreator(log["browser"], "/log/browser", errors, false);
  }
  const hasPages = log["pages"] !== void 0;
  const pageIds = /* @__PURE__ */ new Set();
  if (hasPages) {
    if (!Array.isArray(log["pages"])) {
      errors.push({ instancePath: "/log/pages", keyword: "type", message: "pages must be an array" });
    } else {
      log["pages"].forEach((page, idx) => {
        const pPath = `/log/pages/${idx}`;
        if (!isObj(page)) {
          errors.push({ instancePath: pPath, keyword: "type", message: "page must be an object" });
          return;
        }
        validateIsoDate(page["startedDateTime"], `${pPath}/startedDateTime`, errors);
        const id = reqString(page, "id", pPath, errors, true);
        if (id)
          pageIds.add(id);
        reqString(page, "title", pPath, errors, false);
        if (!isObj(page["pageTimings"])) {
          errors.push({
            instancePath: `${pPath}/pageTimings`,
            keyword: "required",
            message: "pageTimings must be an object"
          });
        } else {
          optNullableMinNumber(page["pageTimings"], "onContentLoad", -1, `${pPath}/pageTimings`, errors);
          optNullableMinNumber(page["pageTimings"], "onLoad", -1, `${pPath}/pageTimings`, errors);
        }
      });
    }
  }
  if (!Array.isArray(log["entries"])) {
    errors.push({ instancePath: "/log/entries", keyword: "required", message: "entries must be an array" });
  } else {
    log["entries"].forEach((entry, idx) => {
      const entryPath = `/log/entries/${idx}`;
      validateEntryInternal(entry, entryPath, errors);
      if (isObj(entry) && entry["pageref"] !== void 0) {
        if (typeof entry["pageref"] !== "string" || entry["pageref"].trim().length === 0) {
          errors.push({
            instancePath: `${entryPath}/pageref`,
            keyword: "type",
            message: "pageref must be a non-empty string when present"
          });
        } else if (hasPages && Array.isArray(log["pages"]) && !pageIds.has(entry["pageref"])) {
          errors.push({
            instancePath: `${entryPath}/pageref`,
            keyword: "reference",
            message: `pageref "${entry["pageref"]}" does not match any id in log.pages`
          });
        }
      }
    });
  }
  return { valid: errors.length === 0, errors };
}
function validateCreator(val, path, errors, required) {
  if (!isObj(val)) {
    if (required || val !== void 0) {
      errors.push({ instancePath: path, keyword: "type", message: "Expected creator/browser object" });
    }
    return;
  }
  reqString(val, "name", path, errors, true);
  reqString(val, "version", path, errors, true);
}
function validateEntryInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "entry must be an object" });
    return;
  }
  validateIsoDate(val["startedDateTime"], `${path}/startedDateTime`, errors);
  reqMinNumber(val, "time", -1, path, errors);
  validateRequestInternal(val["request"], `${path}/request`, errors);
  validateResponseInternal(val["response"], `${path}/response`, errors);
  if (!isObj(val["cache"])) {
    errors.push({ instancePath: `${path}/cache`, keyword: "required", message: "cache must be an object" });
  } else {
    validateCacheState(val["cache"]["beforeRequest"], `${path}/cache/beforeRequest`, errors);
    validateCacheState(val["cache"]["afterRequest"], `${path}/cache/afterRequest`, errors);
  }
  if (!isObj(val["timings"])) {
    errors.push({ instancePath: `${path}/timings`, keyword: "required", message: "timings must be an object" });
  } else {
    const t = val["timings"];
    optNullableMinNumber(t, "blocked", -1, `${path}/timings`, errors);
    optNullableMinNumber(t, "dns", -1, `${path}/timings`, errors);
    optNullableMinNumber(t, "connect", -1, `${path}/timings`, errors);
    reqMinNumber(t, "send", -1, `${path}/timings`, errors);
    reqMinNumber(t, "wait", -1, `${path}/timings`, errors);
    reqMinNumber(t, "receive", -1, `${path}/timings`, errors);
    optNullableMinNumber(t, "ssl", -1, `${path}/timings`, errors);
  }
}
function validateRequestInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "request must be an object" });
    return;
  }
  reqString(val, "method", path, errors, true);
  reqString(val, "url", path, errors, true);
  reqString(val, "httpVersion", path, errors, false);
  validateCookies(val["cookies"], `${path}/cookies`, errors);
  validateNameValues(val["headers"], `${path}/headers`, errors);
  validateNameValues(val["queryString"], `${path}/queryString`, errors);
  if (val["postData"] !== void 0) {
    const pdPath = `${path}/postData`;
    if (!isObj(val["postData"])) {
      errors.push({ instancePath: pdPath, keyword: "type", message: "postData must be an object" });
    } else {
      reqString(val["postData"], "mimeType", pdPath, errors, false);
      if (val["postData"]["text"] !== void 0 && typeof val["postData"]["text"] !== "string") {
        errors.push({ instancePath: `${pdPath}/text`, keyword: "type", message: "postData.text must be a string" });
      }
      if (val["postData"]["params"] !== void 0) {
        if (!Array.isArray(val["postData"]["params"])) {
          errors.push({ instancePath: `${pdPath}/params`, keyword: "type", message: "postData.params must be an array" });
        } else {
          val["postData"]["params"].forEach((p, idx) => {
            if (!isObj(p)) {
              errors.push({ instancePath: `${pdPath}/params/${idx}`, keyword: "type", message: "param must be an object" });
              return;
            }
            reqString(p, "name", `${pdPath}/params/${idx}`, errors, false);
          });
        }
      }
    }
  }
  reqMinNumber(val, "headersSize", -1, path, errors);
  reqMinNumber(val, "bodySize", -1, path, errors);
}
function validateResponseInternal(val, path, errors) {
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "response must be an object" });
    return;
  }
  if (typeof val["status"] !== "number" || !Number.isInteger(val["status"])) {
    errors.push({ instancePath: `${path}/status`, keyword: "type", message: "status must be an integer" });
  }
  reqString(val, "statusText", path, errors, false);
  reqString(val, "httpVersion", path, errors, false);
  validateCookies(val["cookies"], `${path}/cookies`, errors);
  validateNameValues(val["headers"], `${path}/headers`, errors);
  reqString(val, "redirectURL", path, errors, false);
  reqMinNumber(val, "headersSize", -1, path, errors);
  reqMinNumber(val, "bodySize", -1, path, errors);
  const cPath = `${path}/content`;
  if (!isObj(val["content"])) {
    errors.push({ instancePath: cPath, keyword: "required", message: "content must be an object" });
  } else {
    reqMinNumber(val["content"], "size", -1, cPath, errors);
    reqString(val["content"], "mimeType", cPath, errors, false);
    if (val["content"]["text"] !== void 0 && typeof val["content"]["text"] !== "string") {
      errors.push({ instancePath: `${cPath}/text`, keyword: "type", message: "content.text must be a string" });
    }
  }
}
function validateCookies(val, path, errors) {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "cookies must be an array" });
    return;
  }
  val.forEach((c, idx) => {
    const cPath = `${path}/${idx}`;
    if (!isObj(c)) {
      errors.push({ instancePath: cPath, keyword: "type", message: "cookie must be an object" });
      return;
    }
    reqString(c, "name", cPath, errors, true);
    reqString(c, "value", cPath, errors, false);
  });
}
function validateNameValues(val, path, errors) {
  if (!Array.isArray(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "Expected array of { name, value } pairs" });
    return;
  }
  val.forEach((nv, idx) => {
    const nvPath = `${path}/${idx}`;
    if (!isObj(nv)) {
      errors.push({ instancePath: nvPath, keyword: "type", message: "Entry must be an object" });
      return;
    }
    reqString(nv, "name", nvPath, errors, false);
    reqString(nv, "value", nvPath, errors, false);
  });
}
function validateCacheState(val, path, errors) {
  if (val === void 0 || val === null)
    return;
  if (!isObj(val)) {
    errors.push({ instancePath: path, keyword: "type", message: "cache entry must be an object or null" });
    return;
  }
  validateIsoDate(val["lastAccess"], `${path}/lastAccess`, errors);
  reqString(val, "eTag", path, errors, false);
  reqMinNumber(val, "hitCount", 0, path, errors);
}
function validateIsoDate(val, path, errors) {
  if (typeof val !== "string" || !ISO_8601_RE.test(val) || Number.isNaN(Date.parse(val))) {
    errors.push({
      instancePath: path,
      keyword: "format",
      message: "Expected valid ISO-8601 date-time string"
    });
  }
}
function reqString(obj, key, basePath, errors, nonEmpty) {
  const val = obj[key];
  if (typeof val !== "string") {
    errors.push({ instancePath: `${basePath}/${key}`, keyword: "type", message: `"${key}" must be a string` });
    return void 0;
  }
  if (nonEmpty && val.trim().length === 0) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minLength",
      message: `"${key}" must not be empty`
    });
    return void 0;
  }
  return val;
}
function reqMinNumber(obj, key, min, basePath, errors) {
  const val = obj[key];
  if (typeof val !== "number" || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minimum",
      message: `"${key}" must be a number >= ${min}`
    });
  }
}
function optNullableMinNumber(obj, key, min, basePath, errors) {
  const val = obj[key];
  if (val === void 0 || val === null)
    return;
  if (typeof val !== "number" || !Number.isFinite(val) || val < min) {
    errors.push({
      instancePath: `${basePath}/${key}`,
      keyword: "minimum",
      message: `"${key}" must be a number >= ${min}`
    });
  }
}
function isObj(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// node_modules/har-kit/dist/redact.js
var DEFAULT_SENSITIVE_HEADERS = /* @__PURE__ */ new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-amz-security-token",
  "x-csrf-token",
  "x-xsrf-token",
  "api-key",
  "apikey",
  "x-goog-api-key",
  "x-anthropic-api-key",
  "anthropic-api-key",
  "openai-api-key",
  "x-openai-api-key",
  "private-token",
  "x-gitlab-token",
  "x-session-id",
  "x-session-token",
  "x-refresh-token",
  "x-hub-signature-256"
]);
var DEFAULT_SENSITIVE_PARAMS_RAW = [
  "access_token",
  "refresh_token",
  "id_token",
  "api_key",
  "apikey",
  "x_api_key",
  "client_secret",
  "password",
  "passwd",
  "secret",
  "secret_key",
  "aws_secret_access_key",
  "secret_access_key",
  "token",
  "auth_token",
  "session_token",
  "session_id",
  "private_key",
  "private_token",
  "code",
  "code_verifier",
  "sig",
  "signature",
  "x_amz_signature",
  "x_amz_credential",
  "x_amz_security_token",
  "x_goog_signature"
];
var SAFE_HOME_FIXTURES = /* @__PURE__ */ new Set([
  "runner",
  "root",
  "ubuntu",
  "debian",
  "node",
  "app",
  "user",
  "alice",
  "bob",
  "example"
]);
var REDACTED_SENTINEL_RE = /^(?:(?:Bearer|Basic|Digest|Token|ApiKey)\s+)?\[REDACTED(?::[A-Za-z0-9_-]+:[0-9a-f]{8,16})?\]$/i;
function isAlreadyRedacted(val) {
  return REDACTED_SENTINEL_RE.test(val.trim());
}
function normalizeParamKey(key) {
  return key.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[-\s.]+/g, "_").toLowerCase();
}
var DEFAULT_SENSITIVE_PARAMS = new Set(DEFAULT_SENSITIVE_PARAMS_RAW.map(normalizeParamKey));
var INLINE_DETECTORS = [
  {
    name: "pem-private-key",
    category: "private-key",
    regex: /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----/g
  },
  {
    name: "jwt",
    category: "jwt",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  {
    name: "anthropic-key",
    category: "api-key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g
  },
  {
    name: "openai-key",
    category: "api-key",
    regex: /\bsk-(?:(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|[A-Za-z0-9]{32,64})\b/g
  },
  {
    name: "github-token",
    category: "api-key",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g
  },
  {
    name: "gitlab-token",
    category: "api-key",
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    name: "aws-access-key",
    category: "api-key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    name: "stripe-key",
    category: "api-key",
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g
  },
  {
    name: "slack-token",
    category: "api-key",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g
  },
  {
    name: "bearer-inline",
    category: "auth-header",
    regex: /\bBearer(?:\s+|\+|%20)([A-Za-z0-9._~+/-]{16,}=*)/gi
  },
  {
    name: "basic-inline",
    category: "auth-header",
    regex: /\bBasic(?:\s+|\+|%20)([A-Za-z0-9+/_-]{12,}={0,2})/gi
  }
];
var HOME_PATH_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/"'\s`,;:\])}]|$)/g;
var OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
var PRIVATE_IPV4_BODY = `(?:127\\.${OCTET}\\.${OCTET}\\.${OCTET}|10\\.${OCTET}\\.${OCTET}\\.${OCTET}|192\\.168\\.${OCTET}\\.${OCTET}|172\\.(?:1[6-9]|2\\d|3[01])\\.${OCTET}\\.${OCTET}|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.${OCTET}\\.${OCTET})`;
var PRIVATE_IPV4_RE = new RegExp(`\\b${PRIVATE_IPV4_BODY}\\b`, "g");
var PRIVATE_IPV4_EXACT_RE = new RegExp(`^${PRIVATE_IPV4_BODY}$`);
var PRIVATE_IPV6_ULA_RE = /\[\s*::1\s*\]|\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?\b|(?:^|(?<=[^0-9a-f:]))::1(?=$|[^0-9a-f:])/gi;
var PRIVATE_IPV6_ULA_EXACT_RE = /^(?:::1|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?|::ffff:(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)[0-9.]+)$/i;
function isPrivateOrLoopbackIpv6(rawInner) {
  const lower = rawInner.toLowerCase();
  if (PRIVATE_IPV6_ULA_EXACT_RE.test(lower))
    return true;
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(lower);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1], 16);
    const lo = parseInt(hexMapped[2], 16);
    const ipv4 = `${hi >> 8 & 255}.${hi & 255}.${lo >> 8 & 255}.${lo & 255}`;
    return ipv4.startsWith("127.") || PRIVATE_IPV4_EXACT_RE.test(ipv4);
  }
  return false;
}
function isLikelyBasicAuthToken(token) {
  const decoded = tryDecodeBase64Utf8(token);
  if (!decoded || !decoded.text.includes(":"))
    return false;
  for (let i = 0; i < decoded.text.length; i++) {
    const code = decoded.text.charCodeAt(i);
    if (code < 32 || code === 127 || code === 65533)
      return false;
  }
  return true;
}
var PRIVATE_HOST_RE = /\b([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)\b/gi;
var PRIVATE_HOST_EXACT_RE = /^([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(ts\.net|local|internal|lan)$/i;
var EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g;
var EMBEDDED_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
var PERCENT_SPAN_RE = /(?:^|(?<=[\s"'<>]))[^\s"'<>]*%[0-9A-Fa-f]{2}[^\s"'<>]*/g;
var FNV_OFFSET_64 = 0xcbf29ce484222325n;
var FNV_PRIME_642 = 0x100000001b3n;
var MASK_642 = 0xffffffffffffffffn;
function keyedFnv64Hex(salt, domain, raw) {
  const bytes = new TextEncoder().encode(`${salt}\0${domain}\0${raw}`);
  let hash = FNV_OFFSET_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_642 & MASK_642;
  }
  return hash.toString(16).padStart(16, "0").slice(0, 12);
}
function redactHar(har, options) {
  return redactHarWithReport(har, options).har;
}
function redactHarWithReport(har, options) {
  const mode = options?.mode ?? "pseudonym";
  if (mode !== "pseudonym" && mode !== "static") {
    throw new RangeError(`Invalid redaction mode "${String(mode)}"; expected "pseudonym" or "static"`);
  }
  const cloned = structuredClone(har);
  const findings = [];
  const salt = options?.salt ?? "";
  const scrubOpsec = options?.scrubOpsec ?? true;
  const scrubEmails = options?.scrubEmails ?? false;
  const sensitiveHeaders = new Set(DEFAULT_SENSITIVE_HEADERS);
  for (const h of options?.extraHeaders ?? [])
    sensitiveHeaders.add(h.toLowerCase());
  const sensitiveParams = new Set(DEFAULT_SENSITIVE_PARAMS);
  for (const p of options?.extraParams ?? []) {
    sensitiveParams.add(normalizeParamKey(p));
    sensitiveParams.add(p.toLowerCase());
  }
  const maskValue = (raw, tag) => {
    if (!raw)
      return raw;
    if (mode === "static")
      return "[REDACTED]";
    return `[REDACTED:${tag}:${keyedFnv64Hex(salt, tag, raw)}]`;
  };
  const maskPrivateIpv4 = (ip) => {
    if (mode === "static")
      return "0.0.0.0";
    const digest = keyedFnv64Hex(salt, "ipv4", ip);
    const oct3 = Number.parseInt(digest.slice(0, 2), 16) % 256;
    const oct4 = Number.parseInt(digest.slice(2, 4), 16) % 254 + 1;
    return `10.255.${oct3}.${oct4}`;
  };
  const maskPrivateIpv6 = (ip) => {
    if (mode === "static")
      return "fd00::";
    const digest = keyedFnv64Hex(salt, "ipv6", ip);
    return `fdff::${digest.slice(0, 4)}:${digest.slice(4, 8)}`;
  };
  const maskPrivateHost = (fullHost, suffix) => {
    return mode === "static" ? `redacted-host.${suffix}` : `redacted-host-${keyedFnv64Hex(salt, "host", fullHost).slice(0, 6)}.${suffix}`;
  };
  const record = (category, entryIndex, location, url, detector, raw) => {
    const preview = `[REDACTED:${category}:${raw.length}chars]`;
    findings.push({ category, entryIndex, location, url, detector, preview });
  };
  const scrubUrlHostOpsec = (parsed, entryIndex, location, entryUrl) => {
    if (!scrubOpsec)
      return false;
    const host = parsed.hostname;
    if (PRIVATE_IPV4_EXACT_RE.test(host)) {
      if (host !== "0.0.0.0" && !host.startsWith("10.255.")) {
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv4", host);
        parsed.hostname = maskPrivateIpv4(host);
        return true;
      }
      return false;
    }
    if (host.startsWith("[") && host.endsWith("]")) {
      const inner = host.slice(1, -1);
      if (isPrivateOrLoopbackIpv6(inner)) {
        if (inner.toLowerCase() !== "fd00::" && !inner.toLowerCase().startsWith("fdff::")) {
          record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv6-ula", inner);
          parsed.hostname = `[${maskPrivateIpv6(inner)}]`;
          return true;
        }
      }
      return false;
    }
    const hm = PRIVATE_HOST_EXACT_RE.exec(host);
    if (hm) {
      const hostLabel = hm[1];
      const suffix = hm[2].toLowerCase();
      if (!hostLabel.toLowerCase().startsWith("redacted-host")) {
        record("opsec-private-ip", entryIndex, location, entryUrl, `private-hostname:${suffix}`, host);
        parsed.hostname = maskPrivateHost(host.toLowerCase(), suffix);
        return true;
      }
    }
    return false;
  };
  const MAX_RECURSION_DEPTH = 4;
  const tryParseAndScrubSingleJson = (jsonStr, entryIndex, location, entryUrl, depth) => {
    const t = jsonStr.trim();
    if (!(t.startsWith("{") && t.endsWith("}") || t.startsWith("[") && t.endsWith("]"))) {
      return null;
    }
    try {
      const parsed = JSON.parse(jsonStr);
      const mutated = scrubJsonNode(parsed, sensitiveParams, maskValue, (strVal, subPath) => scrubText(strVal, entryIndex, `${location}${subPath}`, entryUrl, depth + 1), (key, rawVal) => {
        record("body-secret-field", entryIndex, `${location}.${key}`, entryUrl, `json-key:${key}`, rawVal);
      });
      return JSON.stringify(mutated);
    } catch {
      return null;
    }
  };
  const scrubText = (text, entryIndex, location, entryUrl, depth = 0) => {
    if (!text || isAlreadyRedacted(text) || depth > MAX_RECURSION_DEPTH)
      return text;
    let current = text;
    const wholeJson = tryParseAndScrubSingleJson(current, entryIndex, location, entryUrl, depth);
    if (wholeJson !== null) {
      current = wholeJson;
    } else if (current.includes("\n")) {
      const lines = current.split("\n");
      let anyJsonLine = false;
      const scrubbedLines = lines.map((ln, lnIdx) => {
        const hasCr = ln.endsWith("\r");
        const body = hasCr ? ln.slice(0, -1) : ln;
        const scrubbedJsonLine = tryParseAndScrubSingleJson(body, entryIndex, `${location}[line:${lnIdx}]`, entryUrl, depth);
        if (scrubbedJsonLine !== null) {
          anyJsonLine = true;
          return hasCr ? `${scrubbedJsonLine}\r` : scrubbedJsonLine;
        }
        return ln;
      });
      if (anyJsonLine) {
        current = scrubbedLines.join("\n");
      }
    }
    if (wholeJson === null && depth < MAX_RECURSION_DEPTH) {
      const nestedB64 = tryDecodeBase64TextPayload(current);
      if (nestedB64 !== null) {
        const scrubbedDecoded = scrubText(nestedB64.text, entryIndex, `${location}(base64)`, entryUrl, depth + 1);
        if (scrubbedDecoded !== nestedB64.text) {
          return encodeBase64Utf8(scrubbedDecoded, nestedB64.urlSafe, nestedB64.padded);
        }
      }
    }
    EMBEDDED_URL_RE.lastIndex = 0;
    current = current.replace(EMBEDDED_URL_RE, (embeddedUrl) => scrubRequestUrl(embeddedUrl, sensitiveParams, maskValue, (v, loc) => scrubText(v, entryIndex, `${location}.${loc}`, entryUrl, depth + 1), (parsed) => scrubUrlHostOpsec(parsed, entryIndex, `${location}.host`, entryUrl), (param, rawVal) => {
      record("query-secret", entryIndex, `${location}?${param}`, entryUrl, `embedded-url:${param}`, rawVal);
    }));
    if (depth < MAX_RECURSION_DEPTH && /%[0-9A-Fa-f]{2}/.test(current)) {
      PERCENT_SPAN_RE.lastIndex = 0;
      current = current.replace(PERCENT_SPAN_RE, (span) => {
        if (/^https?:\/\//i.test(span) || span.includes("REDACTED"))
          return span;
        try {
          const decoded = decodeURIComponent(span);
          if (decoded !== span) {
            const scrubbedDecoded = scrubText(decoded, entryIndex, `${location}(decoded)`, entryUrl, depth + 1);
            if (scrubbedDecoded !== decoded) {
              return encodeURIComponent(scrubbedDecoded);
            }
          }
        } catch {
        }
        return span;
      });
    }
    for (const det of INLINE_DETECTORS) {
      if (det.name === "pem-private-key" && !current.includes("-----END "))
        continue;
      det.regex.lastIndex = 0;
      current = current.replace(det.regex, (match, group1) => {
        if ((det.name === "bearer-inline" || det.name === "basic-inline") && group1) {
          if (isAlreadyRedacted(group1))
            return match;
          if (det.name === "basic-inline" && !isLikelyBasicAuthToken(group1))
            return match;
          const scheme = det.name === "basic-inline" ? "Basic" : "Bearer";
          const tag = det.name === "basic-inline" ? "basic" : "bearer";
          record(det.category, entryIndex, location, entryUrl, det.name, group1);
          return `${scheme} ${maskValue(group1, tag)}`;
        }
        if (isAlreadyRedacted(match))
          return match;
        record(det.category, entryIndex, location, entryUrl, det.name, match);
        return maskValue(match, det.name);
      });
    }
    if (scrubOpsec) {
      HOME_PATH_RE.lastIndex = 0;
      current = current.replace(HOME_PATH_RE, (full, username) => {
        if (SAFE_HOME_FIXTURES.has(username.toLowerCase()) || username.toLowerCase().startsWith("redacted")) {
          return full;
        }
        record("opsec-local-path", entryIndex, location, entryUrl, "home-dir-username", full);
        return full.slice(0, full.length - username.length) + "redacted-user";
      });
      PRIVATE_IPV4_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV4_RE, (ip) => {
        if (ip === "0.0.0.0" || ip.startsWith("10.255."))
          return ip;
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv4", ip);
        return maskPrivateIpv4(ip);
      });
      PRIVATE_IPV6_ULA_RE.lastIndex = 0;
      current = current.replace(PRIVATE_IPV6_ULA_RE, (ip) => {
        const bracketed = ip.startsWith("[") && ip.endsWith("]");
        const rawIp = bracketed ? ip.slice(1, -1).trim() : ip;
        if (rawIp.toLowerCase() === "fd00::" || rawIp.toLowerCase().startsWith("fdff::"))
          return ip;
        record("opsec-private-ip", entryIndex, location, entryUrl, "private-ipv6", rawIp);
        const masked = maskPrivateIpv6(rawIp);
        return bracketed ? `[${masked}]` : masked;
      });
      PRIVATE_HOST_RE.lastIndex = 0;
      current = current.replace(PRIVATE_HOST_RE, (full, hostLabel, suffix) => {
        if (hostLabel.toLowerCase().startsWith("redacted-host"))
          return full;
        record("opsec-private-ip", entryIndex, location, entryUrl, `private-hostname:${suffix}`, full);
        return maskPrivateHost(full.toLowerCase(), suffix.toLowerCase());
      });
    }
    if (scrubEmails) {
      EMAIL_RE.lastIndex = 0;
      current = current.replace(EMAIL_RE, (email) => {
        if (email.endsWith("@example.com") || email.endsWith("@localhost"))
          return email;
        record("pii-email", entryIndex, location, entryUrl, "email", email);
        return maskValue(email, "email");
      });
    }
    return current;
  };
  cloned.log.entries.forEach((entry, entryIdx) => {
    const entryFindingsStart = findings.length;
    let originalUrl = entry.request.url;
    if (scrubOpsec && entry.serverIPAddress) {
      if (PRIVATE_IPV4_EXACT_RE.test(entry.serverIPAddress)) {
        if (entry.serverIPAddress !== "0.0.0.0" && !entry.serverIPAddress.startsWith("10.255.")) {
          record("opsec-private-ip", entryIdx, "serverIPAddress", originalUrl, "private-ipv4", entry.serverIPAddress);
          entry.serverIPAddress = maskPrivateIpv4(entry.serverIPAddress);
        }
      } else if (isPrivateOrLoopbackIpv6(entry.serverIPAddress)) {
        if (!entry.serverIPAddress.toLowerCase().startsWith("fdff::") && entry.serverIPAddress.toLowerCase() !== "fd00::") {
          record("opsec-private-ip", entryIdx, "serverIPAddress", originalUrl, "private-ipv6-ula", entry.serverIPAddress);
          entry.serverIPAddress = maskPrivateIpv6(entry.serverIPAddress);
        }
      }
    }
    entry.request.url = scrubRequestUrl(entry.request.url, sensitiveParams, maskValue, (v, loc) => scrubText(v, entryIdx, `request.url.${loc}`, originalUrl), (parsed) => scrubUrlHostOpsec(parsed, entryIdx, "request.url.host", originalUrl), (param, rawVal) => {
      record("query-secret", entryIdx, `request.url?${param}`, originalUrl, `url-param:${param}`, rawVal);
    });
    originalUrl = entry.request.url;
    for (let fi = entryFindingsStart; fi < findings.length; fi++) {
      findings[fi].url = originalUrl;
    }
    for (const qs of entry.request.queryString) {
      const normKey = normalizeParamKey(qs.name);
      if ((sensitiveParams.has(normKey) || sensitiveParams.has(qs.name.toLowerCase())) && qs.value && !isAlreadyRedacted(qs.value)) {
        record("query-secret", entryIdx, `request.queryString[${qs.name}]`, originalUrl, `query:${qs.name}`, qs.value);
        qs.value = maskValue(qs.value, "query");
      } else if (qs.value) {
        qs.value = scrubText(qs.value, entryIdx, `request.queryString[${qs.name}]`, originalUrl);
      }
    }
    scrubCookieArray(entry.request.cookies, entryIdx, "request.cookies", originalUrl, maskValue, record);
    scrubCookieArray(entry.response.cookies, entryIdx, "response.cookies", originalUrl, maskValue, record);
    scrubHeaderArray(entry.request.headers, sensitiveHeaders, entryIdx, "request.headers", originalUrl, maskValue, scrubText, record, (rawPath, hdrName) => scrubRequestUrl(rawPath, sensitiveParams, maskValue, (v, loc) => scrubText(v, entryIdx, `request.headers[${hdrName}].${loc}`, originalUrl), (parsed) => scrubUrlHostOpsec(parsed, entryIdx, `request.headers[${hdrName}].host`, originalUrl), (param, rawVal) => {
      record("query-secret", entryIdx, `request.headers[${hdrName}]?${param}`, originalUrl, `h2-path:${param}`, rawVal);
    }));
    scrubHeaderArray(entry.response.headers, sensitiveHeaders, entryIdx, "response.headers", originalUrl, maskValue, scrubText, record);
    if (entry.response.redirectURL) {
      entry.response.redirectURL = scrubRequestUrl(entry.response.redirectURL, sensitiveParams, maskValue, (v, loc) => scrubText(v, entryIdx, `response.redirectURL.${loc}`, originalUrl), (parsed) => scrubUrlHostOpsec(parsed, entryIdx, "response.redirectURL.host", originalUrl), (param, rawVal) => {
        record("query-secret", entryIdx, `response.redirectURL?${param}`, originalUrl, `redirect:${param}`, rawVal);
      });
    }
    if (entry.request.postData) {
      const pd = entry.request.postData;
      for (const param of pd.params ?? []) {
        if (param.value) {
          const normKey = normalizeParamKey(param.name);
          if ((sensitiveParams.has(normKey) || sensitiveParams.has(param.name.toLowerCase())) && !isAlreadyRedacted(param.value)) {
            record("body-secret-field", entryIdx, `request.postData.params[${param.name}]`, originalUrl, `form-param:${param.name}`, param.value);
            param.value = maskValue(param.value, "param");
          } else {
            param.value = scrubText(param.value, entryIdx, `request.postData.params[${param.name}]`, originalUrl);
          }
        }
      }
      if (pd.text) {
        const beforePdText = pd.text;
        const mime = pd.mimeType.toLowerCase();
        if (mime.includes("application/x-www-form-urlencoded")) {
          pd.text = scrubFormUrlEncoded(pd.text, sensitiveParams, maskValue, (v, k) => scrubText(v, entryIdx, `request.postData.text[${k}]`, originalUrl), (param, rawVal) => {
            record("body-secret-field", entryIdx, `request.postData.text[${param}]`, originalUrl, `urlencoded:${param}`, rawVal);
          });
        } else if (mime.includes("multipart/form-data")) {
          pd.text = scrubMultipartFormData(pd.text, pd.mimeType, sensitiveParams, maskValue, (v, field) => scrubText(v, entryIdx, `request.postData.multipart[${field}]`, originalUrl), (field, rawVal) => {
            record("body-secret-field", entryIdx, `request.postData.multipart[${field}]`, originalUrl, `multipart:${field}`, rawVal);
          });
        } else {
          const b64Decoded = tryDecodeBase64TextPayload(pd.text);
          if (b64Decoded) {
            const scrubbed = scrubText(b64Decoded.text, entryIdx, "request.postData.text(base64)", originalUrl);
            if (scrubbed !== b64Decoded.text) {
              pd.text = encodeBase64Utf8(scrubbed, b64Decoded.urlSafe, b64Decoded.padded);
            }
          } else {
            pd.text = scrubText(pd.text, entryIdx, "request.postData.text", originalUrl);
          }
        }
        if (pd.text !== beforePdText) {
          entry.request.bodySize = new TextEncoder().encode(pd.text).byteLength;
        }
      }
    }
    const content = entry.response.content;
    if (content.text) {
      if (content.encoding?.toLowerCase() === "base64") {
        const b64 = tryDecodeBase64Utf8(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, "response.content.text(base64)", originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      } else {
        const b64 = tryDecodeBase64TextPayload(content.text);
        if (b64 !== null) {
          const scrubbed = scrubText(b64.text, entryIdx, "response.content.text(base64)", originalUrl);
          if (scrubbed !== b64.text) {
            content.text = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        } else {
          const scrubbed = scrubText(content.text, entryIdx, "response.content.text", originalUrl);
          if (scrubbed !== content.text) {
            content.text = scrubbed;
            content.size = new TextEncoder().encode(scrubbed).byteLength;
          }
        }
      }
    }
    if (Array.isArray(entry._webSocketMessages)) {
      entry._webSocketMessages.forEach((wsMsg, wsIdx) => {
        if (wsMsg && typeof wsMsg.data === "string" && wsMsg.data.length > 0) {
          const b64 = wsMsg.opcode === 2 ? tryDecodeBase64Utf8(wsMsg.data) : tryDecodeBase64TextPayload(wsMsg.data);
          if (b64) {
            const scrubbed = scrubText(b64.text, entryIdx, `_webSocketMessages[${wsIdx}].data(base64)`, originalUrl);
            if (scrubbed !== b64.text) {
              wsMsg.data = encodeBase64Utf8(scrubbed, b64.urlSafe, b64.padded);
            }
          } else {
            wsMsg.data = scrubText(wsMsg.data, entryIdx, `_webSocketMessages[${wsIdx}].data`, originalUrl);
          }
        }
      });
    }
  });
  return { har: cloned, findings };
}
function scrubCookieArray(cookies, entryIdx, locPrefix, url, maskValue, record) {
  for (const c of cookies) {
    if (c.value && !isAlreadyRedacted(c.value)) {
      record("cookie", entryIdx, `${locPrefix}[${c.name}]`, url, `cookie:${c.name}`, c.value);
      c.value = maskValue(c.value, "cookie");
    }
  }
}
function scrubHeaderArray(headers, sensitiveHeaders, entryIdx, locPrefix, url, maskValue, scrubText, record, scrubPathPseudoHeader) {
  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (!h.value)
      continue;
    if (lower === ":path" && scrubPathPseudoHeader) {
      h.value = scrubPathPseudoHeader(h.value, h.name);
      continue;
    }
    if (lower === "cookie") {
      h.value = h.value.split(";").map((pair) => {
        const eq = pair.indexOf("=");
        if (eq === -1)
          return pair;
        const k = pair.slice(0, eq).trim();
        const v = pair.slice(eq + 1).trim();
        if (!v || isAlreadyRedacted(v))
          return pair;
        record("cookie", entryIdx, `${locPrefix}[Cookie:${k}]`, url, `cookie-header:${k}`, v);
        return `${k}=${maskValue(v, "cookie")}`;
      }).join("; ");
      continue;
    }
    if (lower === "set-cookie") {
      const lines = h.value.split(/\r?\n/);
      h.value = lines.map((cookieLine) => {
        const segments = cookieLine.split(";");
        const first = segments[0] ?? "";
        const eq = first.indexOf("=");
        if (eq === -1)
          return cookieLine;
        const k = first.slice(0, eq).trim();
        const v = first.slice(eq + 1).trim();
        if (!v || isAlreadyRedacted(v))
          return cookieLine;
        record("cookie", entryIdx, `${locPrefix}[Set-Cookie:${k}]`, url, `set-cookie:${k}`, v);
        return [`${k}=${maskValue(v, "cookie")}`, ...segments.slice(1)].join(";");
      }).join("\n");
      continue;
    }
    if (sensitiveHeaders.has(lower)) {
      if (isAlreadyRedacted(h.value))
        continue;
      const schemeMatch = /^(Bearer|Basic|Digest|Token|ApiKey)\s+(.+)$/i.exec(h.value.trim());
      if (schemeMatch) {
        const scheme = schemeMatch[1];
        const secret = schemeMatch[2];
        if (isAlreadyRedacted(secret))
          continue;
        record("auth-header", entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, secret);
        h.value = `${scheme} ${maskValue(secret, lower)}`;
      } else {
        record("auth-header", entryIdx, `${locPrefix}[${h.name}]`, url, `header:${lower}`, h.value);
        h.value = maskValue(h.value, lower);
      }
      continue;
    }
    h.value = scrubText(h.value, entryIdx, `${locPrefix}[${h.name}]`, url);
  }
}
function scrubRequestUrl(rawUrl, sensitiveParams, maskValue, scrubNonSensitiveVal, scrubHostOpsec, onParamRedacted) {
  const RELATIVE_PLACEHOLDER_ORIGIN = "http://har-kit.invalid";
  const isRelative = !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) && rawUrl.startsWith("/");
  try {
    const parsed = isRelative ? new URL(rawUrl, RELATIVE_PLACEHOLDER_ORIGIN) : new URL(rawUrl);
    let changed = scrubHostOpsec(parsed);
    if (parsed.username && parsed.username !== "REDACTED") {
      onParamRedacted("url-username", decodeURIComponent(parsed.username));
      parsed.username = "REDACTED";
      changed = true;
    }
    if (parsed.password && parsed.password !== "REDACTED") {
      onParamRedacted("url-password", decodeURIComponent(parsed.password));
      parsed.password = "REDACTED";
      changed = true;
    }
    if (parsed.pathname && parsed.pathname !== "/") {
      const decodedPath = (() => {
        try {
          return decodeURIComponent(parsed.pathname);
        } catch {
          return parsed.pathname;
        }
      })();
      const scrubbedPath = scrubNonSensitiveVal(decodedPath, "pathname");
      if (scrubbedPath !== decodedPath) {
        parsed.pathname = scrubbedPath;
        changed = true;
      }
    }
    const entries = Array.from(parsed.searchParams.entries());
    if (entries.length > 0) {
      let queryChanged = false;
      const updated = [];
      for (const [key, val] of entries) {
        const normKey = normalizeParamKey(key);
        if (sensitiveParams.has(normKey) || sensitiveParams.has(key.toLowerCase())) {
          if (val && !isAlreadyRedacted(val)) {
            onParamRedacted(key, val);
            updated.push([key, maskValue(val, "query")]);
            queryChanged = true;
          } else {
            updated.push([key, val]);
          }
        } else if (val) {
          const scrubbedVal = scrubNonSensitiveVal(val, key);
          if (scrubbedVal !== val)
            queryChanged = true;
          updated.push([key, scrubbedVal]);
        } else {
          updated.push([key, val]);
        }
      }
      if (queryChanged) {
        for (const k of Array.from(new Set(entries.map(([key]) => key)))) {
          parsed.searchParams.delete(k);
        }
        for (const [k, v] of updated) {
          parsed.searchParams.append(k, v);
        }
        changed = true;
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const rawHash = parsed.hash.slice(1);
      let scrubbedHash = rawHash;
      if (rawHash.includes("=")) {
        scrubbedHash = scrubFormUrlEncoded(rawHash, sensitiveParams, maskValue, (v, k) => scrubNonSensitiveVal(v, `hash.${k}`), (param, rawVal) => onParamRedacted(`#${param}`, rawVal), "fragment");
      } else {
        scrubbedHash = scrubNonSensitiveVal(rawHash, "hash");
      }
      if (scrubbedHash !== rawHash) {
        parsed.hash = `#${scrubbedHash}`;
        changed = true;
      }
    }
    if (!changed)
      return rawUrl;
    const rendered = parsed.toString();
    return isRelative && rendered.startsWith(RELATIVE_PLACEHOLDER_ORIGIN) ? rendered.slice(RELATIVE_PLACEHOLDER_ORIGIN.length) : rendered;
  } catch {
    return rawUrl;
  }
}
function scrubFormUrlEncoded(body, sensitiveParams, maskValue, scrubNonSensitiveVal, onParamRedacted, maskTag = "form") {
  const params = new URLSearchParams(body);
  const entries = Array.from(params.entries());
  let changed = false;
  const updated = [];
  for (const [key, val] of entries) {
    const normKey = normalizeParamKey(key);
    if (sensitiveParams.has(normKey) || sensitiveParams.has(key.toLowerCase())) {
      if (val && !isAlreadyRedacted(val)) {
        onParamRedacted(key, val);
        updated.push([key, maskValue(val, maskTag)]);
        changed = true;
      } else {
        updated.push([key, val]);
      }
    } else if (val) {
      const scrubbed = scrubNonSensitiveVal(val, key);
      if (scrubbed !== val)
        changed = true;
      updated.push([key, scrubbed]);
    } else {
      updated.push([key, val]);
    }
  }
  if (!changed)
    return body;
  const out = new URLSearchParams();
  for (const [k, v] of updated)
    out.append(k, v);
  return out.toString();
}
function scrubMultipartFormData(body, mimeType, sensitiveParams, maskValue, scrubNonSensitiveVal, onFieldRedacted) {
  const bMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(mimeType);
  const boundary = bMatch?.[1] ?? bMatch?.[2];
  if (!boundary) {
    return scrubNonSensitiveVal(body, "raw");
  }
  const delim = `--${boundary}`;
  const parts = body.split(delim);
  if (parts.length < 3)
    return scrubNonSensitiveVal(body, "raw");
  const rebuilt = parts.map((part, idx) => {
    if (idx === 0 || part.startsWith("--"))
      return part;
    const sepMatch = /\r?\n\r?\n/.exec(part);
    if (!sepMatch)
      return part;
    const headerBlock = part.slice(0, sepMatch.index);
    const sep = sepMatch[0];
    let rest = part.slice(sepMatch.index + sep.length);
    const trailingNl = /\r?\n$/.exec(rest)?.[0] ?? "";
    if (trailingNl)
      rest = rest.slice(0, -trailingNl.length);
    const nameMatch = /\bname=(?:"([^"]+)"|'([^']+)'|([^;\r\n\s]+))/i.exec(headerBlock);
    const fieldName = nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? `part_${idx}`;
    const normKey = normalizeParamKey(fieldName);
    let newVal = rest;
    if ((sensitiveParams.has(normKey) || sensitiveParams.has(fieldName.toLowerCase())) && rest && !isAlreadyRedacted(rest)) {
      onFieldRedacted(fieldName, rest);
      newVal = maskValue(rest, "multipart");
    } else if (rest) {
      newVal = scrubNonSensitiveVal(rest, fieldName);
    }
    return `${headerBlock}${sep}${newVal}${trailingNl}`;
  });
  return rebuilt.join(delim);
}
function scrubJsonNode(node, sensitiveKeys, maskValue, scrubStringVal, onRedacted) {
  if (typeof node === "string") {
    return scrubStringVal(node, "");
  }
  if (Array.isArray(node)) {
    return node.map((item) => scrubJsonNode(item, sensitiveKeys, maskValue, scrubStringVal, onRedacted));
  }
  if (typeof node === "object" && node !== null) {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const normalizedKey = normalizeParamKey(k);
      let newVal;
      if ((sensitiveKeys.has(normalizedKey) || sensitiveKeys.has(k.toLowerCase())) && typeof v === "string" && v.length > 0 && !isAlreadyRedacted(v)) {
        onRedacted(k, v);
        newVal = maskValue(v, "json");
      } else if (typeof v === "string" && v.length > 0) {
        newVal = scrubStringVal(v, `.${k}`);
      } else {
        newVal = scrubJsonNode(v, sensitiveKeys, maskValue, scrubStringVal, onRedacted);
      }
      Object.defineProperty(out, k, {
        value: newVal,
        enumerable: true,
        configurable: true,
        writable: true
      });
    }
    return out;
  }
  return node;
}
function tryDecodeBase64Utf8(b64) {
  try {
    const clean = b64.replace(/\s+/g, "");
    if (clean.length < 4)
      return null;
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean))
      return null;
    const urlSafe = clean.includes("-") || clean.includes("_");
    const padded = clean.endsWith("=");
    const std = clean.replace(/-/g, "+").replace(/_/g, "/");
    const unpadded = std.replace(/=+$/, "");
    if (unpadded.length % 4 === 1)
      return null;
    const padLen = (4 - unpadded.length % 4) % 4;
    const ready = unpadded + "=".repeat(padLen);
    const bin = atob(ready);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { text: decoded, urlSafe, padded: padded || padLen === 0 };
  } catch {
    return null;
  }
}
function tryDecodeBase64TextPayload(candidate) {
  const trimmed = candidate.trim();
  if (trimmed.length < 16 || /\s/.test(trimmed))
    return null;
  if (trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.includes("&") || trimmed.startsWith("http")) {
    return null;
  }
  const decoded = tryDecodeBase64Utf8(trimmed);
  if (!decoded)
    return null;
  for (let i = 0; i < decoded.text.length; i++) {
    const c = decoded.text.charCodeAt(i);
    if (c < 32 && c !== 9 && c !== 10 && c !== 13 || c === 127) {
      return null;
    }
  }
  return decoded;
}
function encodeBase64Utf8(text, urlSafe = false, padded = true) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  let out = btoa(bin);
  if (urlSafe) {
    out = out.replace(/\+/g, "-").replace(/\//g, "_");
  }
  if (!padded) {
    out = out.replace(/=+$/, "");
  }
  return out;
}

// src/version.ts
var PACKAGE_VERSION = "0.1.2";

// src/snapshot.ts
var UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
var ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b/g;
function normalizeTranscript(steps) {
  const uuidMap = /* @__PURE__ */ new Map();
  const tsMap = /* @__PURE__ */ new Map();
  const scrub = (val) => {
    if (typeof val === "string") {
      let s = val.replace(UUID_RE, (u) => {
        const key = u.toLowerCase();
        if (!uuidMap.has(key)) uuidMap.set(key, `<UUID_${uuidMap.size + 1}>`);
        return uuidMap.get(key);
      });
      s = s.replace(ISO_TS_RE, (ts) => {
        if (!tsMap.has(ts)) tsMap.set(ts, `<TIMESTAMP_${tsMap.size + 1}>`);
        return tsMap.get(ts);
      });
      return s;
    }
    if (Array.isArray(val)) return val.map(scrub);
    if (typeof val === "object" && val !== null) {
      const out = {};
      const sortedEntries = Object.entries(val).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
      for (const [k, v] of sortedEntries) {
        out[k] = scrub(v);
      }
      return out;
    }
    return val;
  };
  return steps.map((step) => ({
    revision: step.revision,
    direction: step.direction,
    payload: scrub(step.payload)
  }));
}
function mergeHarList(hars) {
  const merged = {
    log: {
      version: "1.2",
      creator: { name: "vitest-mcp-conformance", version: PACKAGE_VERSION },
      entries: hars.flatMap((h) => h.log.entries)
    }
  };
  const valid = validateHar(merged);
  if (!valid.valid) {
    throw new Error(`Merged HAR failed validation: ${valid.errors[0]?.message}`);
  }
  return merged;
}

// src/transports.ts
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
var TransportConnectionError = class extends Error {
  isTransportError = true;
  constructor(message, options) {
    super(message, options);
    this.name = "TransportConnectionError";
  }
};
function encodeMcpHttpHeaderValue(value) {
  const hasLeadingOrTrailingSpace = value !== value.trim() || /^[\t ]|[\t ]$/.test(value);
  const matchesSentinel = value.startsWith("=?base64?") && value.endsWith("?=");
  let isSafePlainAscii = !hasLeadingOrTrailingSpace && !matchesSentinel;
  if (isSafePlainAscii) {
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      const validChar = code === 9 || code >= 32 && code <= 126;
      if (!validChar) {
        isSafePlainAscii = false;
        break;
      }
    }
  }
  if (isSafePlainAscii) {
    return value;
  }
  const b64 = Buffer.from(value, "utf8").toString("base64");
  return `=?base64?${b64}?=`;
}
function buildModernRequestHeaders(method, params, extraHeaders) {
  const out = {
    "mcp-method": method
  };
  if (method === "tools/call" || method === "prompts/get") {
    const name = params?.["name"];
    if (typeof name === "string" && name.length > 0) {
      out["mcp-name"] = encodeMcpHttpHeaderValue(name);
    }
  } else if (method === "resources/read") {
    const uri = params?.["uri"];
    if (typeof uri === "string" && uri.length > 0) {
      out["mcp-name"] = encodeMcpHttpHeaderValue(uri);
    }
  }
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      out[k] = v;
    }
  }
  return out;
}
function isServerInitiatedMessage(obj) {
  return typeof obj["method"] === "string" && !Object.hasOwn(obj, "result") && !Object.hasOwn(obj, "error");
}
function parseSseEventBlock(evt) {
  let eventType = "message";
  const dataLines = [];
  for (const line of evt.split(/\r?\n/)) {
    if (line.startsWith(":")) continue;
    if (line.startsWith("event:")) {
      eventType = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (dataLines.length > 0 && (eventType === "message" || eventType === "")) {
    const joined = dataLines.join("\n").trim();
    if (!joined || joined === "[DONE]") return null;
    try {
      const candidate = JSON.parse(joined);
      if (candidate !== null && typeof candidate === "object" && !Array.isArray(candidate)) {
        return candidate;
      }
    } catch {
    }
  }
  return null;
}
async function createTransportSession(target, revision, transcript, recordHar) {
  let reqSeq = 1;
  let sessionId;
  const buildRequestParams = (params) => {
    if (revision === "2026-07-28") {
      const existingMeta = params && typeof params["_meta"] === "object" && params["_meta"] !== null && !Array.isArray(params["_meta"]) ? params["_meta"] : {};
      return {
        ...params ?? {},
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": {
            name: "vitest-mcp-conformance",
            version: PACKAGE_VERSION
          },
          "io.modelcontextprotocol/clientCapabilities": {},
          ...existingMeta
        }
      };
    }
    return params;
  };
  if (target.kind === "handler") {
    const buildHeaders = (isRequest, method, params, extraHeaders) => ({
      "mcp-protocol-version": revision,
      ...revision === "2025-11-25" && sessionId ? { "mcp-session-id": sessionId } : {},
      ...revision === "2026-07-28" && isRequest ? buildModernRequestHeaders(method, params, extraHeaders) : {}
    });
    const sendRequestDetailed2 = async (method, params, extraHeaders) => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req = {
        jsonrpc: "2.0",
        id,
        method,
        ...builtParams !== void 0 ? { params: builtParams } : {}
      };
      transcript.push({ revision, direction: "client->server", payload: req });
      const resp = await target.handle(req, buildHeaders(true, method, builtParams, extraHeaders));
      if (resp) {
        transcript.push({ revision, direction: "server->client", payload: resp });
      }
      return { requestId: id, response: resp };
    };
    return {
      sendRequestDetailed: sendRequestDetailed2,
      async sendRequest(method, params) {
        const { response } = await sendRequestDetailed2(method, params);
        if (!response) {
          throw new Error(`Handler returned null for request method "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        const builtParams = revision === "2026-07-28" ? buildRequestParams(params) : params;
        const note = {
          jsonrpc: "2.0",
          method,
          ...builtParams !== void 0 ? { params: builtParams } : {}
        };
        transcript.push({ revision, direction: "client->server", payload: note });
        const resp = await target.handle(note, buildHeaders(false, method, builtParams));
        if (resp !== null) {
          transcript.push({ revision, direction: "server->client", payload: resp });
        }
        return { body: resp };
      },
      setSessionId(id) {
        if (revision === "2025-11-25") sessionId = id;
      },
      getSessionId() {
        return revision === "2025-11-25" ? sessionId : void 0;
      },
      getHar() {
        return void 0;
      },
      async close() {
      }
    };
  }
  if (target.kind === "in-memory") {
    const timeoutMs2 = target.timeoutMs ?? 5e3;
    const transport = typeof target.transport === "function" ? await target.transport() : target.transport;
    const pending2 = /* @__PURE__ */ new Map();
    let notificationReply = null;
    transport.onmessage = (rawMsg) => {
      if (rawMsg === null || typeof rawMsg !== "object" || Array.isArray(rawMsg)) return;
      const msg = rawMsg;
      if (isServerInitiatedMessage(msg)) {
        return;
      }
      if (!Object.hasOwn(msg, "id")) {
        return;
      }
      if (pending2.size === 0) {
        notificationReply = msg;
        return;
      }
      const rpcResp = msg;
      if (rpcResp.id !== void 0 && rpcResp.id !== null && pending2.has(rpcResp.id)) {
        const entry = pending2.get(rpcResp.id);
        clearTimeout(entry.timer);
        pending2.delete(rpcResp.id);
        entry.resolve(rpcResp);
      } else if (pending2.size === 1) {
        const [firstId, entry] = pending2.entries().next().value;
        clearTimeout(entry.timer);
        pending2.delete(firstId);
        entry.resolve(rpcResp);
      }
    };
    const prevOnClose = transport.onclose;
    transport.onerror = (err) => {
      for (const [, entry] of pending2.entries()) {
        clearTimeout(entry.timer);
        entry.reject(err);
      }
      pending2.clear();
    };
    transport.onclose = () => {
      for (const [, entry] of pending2.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error("In-memory MCP transport closed while awaiting response"));
      }
      pending2.clear();
      prevOnClose?.();
    };
    if (typeof transport.start === "function") {
      try {
        await transport.start();
      } catch (err) {
        if (!/already started/i.test(String(err))) {
          throw err;
        }
      }
    }
    const sendRequestDetailed2 = async (method, params) => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req = {
        jsonrpc: "2.0",
        id,
        method,
        ...builtParams !== void 0 ? { params: builtParams } : {}
      };
      transcript.push({ revision, direction: "client->server", payload: req });
      const resp = await new Promise((resolve2, reject) => {
        const timer = setTimeout(() => {
          pending2.delete(id);
          reject(new Error(`In-memory MCP request "${method}" timed out after ${timeoutMs2}ms`));
        }, timeoutMs2);
        pending2.set(id, { resolve: resolve2, reject, timer });
        Promise.resolve(transport.send(req)).catch((sendErr) => {
          if (pending2.has(id)) {
            clearTimeout(timer);
            pending2.delete(id);
            reject(sendErr instanceof Error ? sendErr : new Error(String(sendErr)));
          }
        });
      });
      transcript.push({ revision, direction: "server->client", payload: resp });
      return { requestId: id, response: resp };
    };
    return {
      sendRequestDetailed: sendRequestDetailed2,
      async sendRequest(method, params) {
        const { response } = await sendRequestDetailed2(method, params);
        if (!response) {
          throw new Error(`In-memory transport returned null response for "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        notificationReply = null;
        const builtParams = revision === "2026-07-28" ? buildRequestParams(params) : params;
        const note = {
          jsonrpc: "2.0",
          method,
          ...builtParams !== void 0 ? { params: builtParams } : {}
        };
        transcript.push({ revision, direction: "client->server", payload: note });
        await transport.send(note);
        await Promise.resolve();
        if (notificationReply !== null) {
          transcript.push({ revision, direction: "server->client", payload: notificationReply });
        }
        return { body: notificationReply };
      },
      setSessionId(id) {
        if (revision === "2025-11-25") sessionId = id;
      },
      getSessionId() {
        return revision === "2025-11-25" ? sessionId : void 0;
      },
      getHar() {
        return void 0;
      },
      async close() {
        for (const [, entry] of pending2.entries()) {
          clearTimeout(entry.timer);
        }
        pending2.clear();
        transport.onmessage = void 0;
        transport.onerror = void 0;
        transport.onclose = prevOnClose;
        if (typeof transport.close === "function") {
          await transport.close();
        }
      }
    };
  }
  if (target.kind === "http") {
    const harEntries = [];
    const timeoutMs2 = target.timeoutMs ?? 5e3;
    const doHttpPost = async (payload, isRequest, extraHeaders) => {
      const bodyText = JSON.stringify(payload);
      const reqHeaders = {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": revision,
        ...revision === "2025-11-25" && sessionId ? { "mcp-session-id": sessionId } : {},
        ...revision === "2026-07-28" && isRequest ? buildModernRequestHeaders(payload.method, payload.params, extraHeaders) : {},
        ...target.headers ?? {}
      };
      const startedIso = (/* @__PURE__ */ new Date()).toISOString();
      const t0 = performance.now();
      let resp;
      try {
        resp = await fetch(target.url, {
          method: "POST",
          headers: reqHeaders,
          body: bodyText,
          signal: AbortSignal.timeout(timeoutMs2)
        });
      } catch (err) {
        const causeMsg = err instanceof Error && err.cause instanceof Error ? `${err.message} (${err.cause.message})` : err instanceof Error ? err.message : String(err);
        throw new TransportConnectionError(`Failed to connect to HTTP MCP endpoint "${target.url}": ${causeMsg}`, {
          cause: err
        });
      }
      const ct = (resp.headers.get("content-type") ?? "").toLowerCase();
      const expectedRequestId = isRequest && "id" in payload ? payload.id : void 0;
      let rawText = "";
      let parsedBody = null;
      if (ct.includes("text/event-stream") && resp.body) {
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let sseBuffer = "";
        let matchedResponse = null;
        let fallbackResponse = null;
        const processBufferedEvents = (flushTail) => {
          const normalized = sseBuffer.replace(/\r\n/g, "\n");
          const blocks = normalized.split("\n\n");
          sseBuffer = flushTail ? "" : blocks.pop() ?? "";
          for (const block of blocks) {
            if (!block.trim()) continue;
            const obj = parseSseEventBlock(block);
            if (!obj || isServerInitiatedMessage(obj)) continue;
            if (Object.hasOwn(obj, "id")) {
              if (expectedRequestId === void 0 || obj["id"] === null || obj["id"] === expectedRequestId) {
                matchedResponse = obj;
                return true;
              }
              fallbackResponse = obj;
            } else if (Object.hasOwn(obj, "result") || Object.hasOwn(obj, "error")) {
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
                await reader.cancel().catch(() => {
                });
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
          if (ct.includes("text/event-stream")) {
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
      if (revision === "2025-11-25") {
        const returnedSession = resp.headers.get("mcp-session-id");
        if (returnedSession) {
          sessionId = returnedSession;
        }
      }
      if (recordHar) {
        harEntries.push({
          startedDateTime: startedIso,
          time: elapsed,
          request: {
            method: "POST",
            url: target.url,
            httpVersion: "HTTP/1.1",
            cookies: [],
            headers: Object.entries(reqHeaders).map(([name, value]) => ({ name, value })),
            queryString: [],
            postData: { mimeType: "application/json", text: bodyText },
            headersSize: -1,
            bodySize: new TextEncoder().encode(bodyText).byteLength
          },
          response: {
            status: resp.status,
            statusText: resp.statusText || "OK",
            httpVersion: "HTTP/1.1",
            cookies: [],
            headers: Array.from(resp.headers.entries()).map(([name, value]) => ({ name, value })),
            content: {
              size: new TextEncoder().encode(rawText).byteLength,
              mimeType: resp.headers.get("content-type") ?? "application/json",
              text: rawText
            },
            redirectURL: "",
            headersSize: -1,
            bodySize: new TextEncoder().encode(rawText).byteLength
          },
          cache: {},
          timings: { send: 0.1, wait: Math.max(0, Number((elapsed - 0.2).toFixed(2))), receive: 0.1 }
        });
      }
      return { status: resp.status, headers: resp.headers, parsedBody };
    };
    const sendRequestDetailed2 = async (method, params, extraHeaders) => {
      const id = reqSeq++;
      const builtParams = buildRequestParams(params);
      const req = {
        jsonrpc: "2.0",
        id,
        method,
        ...builtParams !== void 0 ? { params: builtParams } : {}
      };
      transcript.push({ revision, direction: "client->server", payload: req });
      const { parsedBody, status, headers } = await doHttpPost(req, true, extraHeaders);
      const headerMap = {};
      headers.forEach((v, k) => {
        headerMap[k.toLowerCase()] = v;
      });
      const respObj = parsedBody !== null && typeof parsedBody === "object" && !Array.isArray(parsedBody) ? parsedBody : null;
      if (respObj) {
        transcript.push({ revision, direction: "server->client", payload: respObj });
      }
      return {
        requestId: id,
        response: respObj,
        httpStatus: status,
        httpHeaders: headerMap
      };
    };
    return {
      sendRequestDetailed: sendRequestDetailed2,
      async sendRequest(method, params) {
        const { response, httpStatus } = await sendRequestDetailed2(method, params);
        if (!response) {
          throw new Error(`HTTP ${String(httpStatus)}: expected JSON-RPC response object for "${method}"`);
        }
        return response;
      },
      async sendNotification(method, params) {
        const builtParams = revision === "2026-07-28" ? buildRequestParams(params) : params;
        const note = {
          jsonrpc: "2.0",
          method,
          ...builtParams !== void 0 ? { params: builtParams } : {}
        };
        transcript.push({ revision, direction: "client->server", payload: note });
        const { status, parsedBody } = await doHttpPost(note, false);
        if (parsedBody !== null) {
          transcript.push({ revision, direction: "server->client", payload: parsedBody });
        }
        return { httpStatus: status, body: parsedBody };
      },
      setSessionId(id) {
        if (revision === "2025-11-25") sessionId = id;
      },
      getSessionId() {
        return revision === "2025-11-25" ? sessionId : void 0;
      },
      getHar() {
        if (!recordHar) return void 0;
        const rawHar = {
          log: {
            version: "1.2",
            creator: { name: "vitest-mcp-conformance", version: PACKAGE_VERSION },
            entries: harEntries
          }
        };
        const sanitized = redactHar(rawHar);
        const check = validateHar(sanitized);
        if (!check.valid) {
          throw new Error(`Generated HAR failed validation: ${check.errors[0]?.message}`);
        }
        return sanitized;
      },
      async close() {
        if (revision === "2025-11-25" && sessionId && target.terminateSessionOnClose !== false) {
          try {
            await fetch(target.url, {
              method: "DELETE",
              headers: {
                "mcp-protocol-version": revision,
                "mcp-session-id": sessionId,
                ...target.headers ?? {}
              },
              signal: AbortSignal.timeout(Math.min(timeoutMs2, 2e3))
            });
          } catch {
          }
        }
      }
    };
  }
  const timeoutMs = target.timeoutMs ?? 5e3;
  const useProcessGroup = process.platform !== "win32";
  const child = spawn(target.command, target.args ?? [], {
    cwd: target.cwd,
    env: { ...process.env, ...target.env ?? {} },
    stdio: ["pipe", "pipe", "pipe"],
    detached: useProcessGroup
  });
  const killChildTree = (sig) => {
    if (useProcessGroup && child.pid !== void 0) {
      try {
        process.kill(-child.pid, sig);
        return;
      } catch {
      }
    }
    try {
      child.kill(sig);
    } catch {
    }
  };
  let stderrTail = "";
  const MAX_STDERR_TAIL = 4096;
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderrTail += chunk;
    if (stderrTail.length > MAX_STDERR_TAIL) {
      stderrTail = stderrTail.slice(-MAX_STDERR_TAIL);
    }
  });
  let spawnError;
  let exited = false;
  let exitCode = null;
  let exitSignal = null;
  const formatEarlyExitError = (context) => {
    const stderrHint = stderrTail.trim() ? ` (stderr: ${stderrTail.trim().slice(-300)})` : "";
    const reason = exitSignal ? `signal ${exitSignal}` : `code ${String(exitCode ?? child.exitCode)}`;
    return new Error(`Stdio MCP process exited early (${reason}) ${context}${stderrHint}`);
  };
  const pending = /* @__PURE__ */ new Map();
  child.on("error", (err) => {
    spawnError = err;
    for (const [, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(
        new TransportConnectionError(`Failed to spawn Stdio MCP server "${target.command}": ${err.message}`, {
          cause: err
        })
      );
    }
    pending.clear();
  });
  const rl = createInterface({ input: child.stdout });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) return;
    try {
      const msg = JSON.parse(trimmed);
      if (isServerInitiatedMessage(msg) || !Object.hasOwn(msg, "id")) {
        return;
      }
      const rpcResp = msg;
      if (rpcResp.id !== void 0 && rpcResp.id !== null && pending.has(rpcResp.id)) {
        const entry = pending.get(rpcResp.id);
        clearTimeout(entry.timer);
        pending.delete(rpcResp.id);
        entry.resolve(rpcResp);
      } else if (pending.size === 1) {
        const [firstId, entry] = pending.entries().next().value;
        clearTimeout(entry.timer);
        pending.delete(firstId);
        entry.resolve(rpcResp);
      }
    } catch {
    }
  });
  child.on("exit", (code, signal) => {
    exited = true;
    exitCode = code;
    exitSignal = signal;
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(formatEarlyExitError(`while awaiting id=${String(id)}`));
    }
    pending.clear();
  });
  const assertStdioAlive = (method) => {
    if (spawnError) {
      throw new TransportConnectionError(
        `Failed to spawn Stdio MCP server "${target.command}": ${spawnError.message}`,
        { cause: spawnError }
      );
    }
    if (exited || child.exitCode !== null || child.signalCode !== null || child.stdin.destroyed || !child.stdin.writable) {
      throw formatEarlyExitError(`before "${method}" could be sent`);
    }
  };
  const sendRequestDetailed = async (method, params) => {
    assertStdioAlive(method);
    const id = reqSeq++;
    const builtParams = buildRequestParams(params);
    const req = {
      jsonrpc: "2.0",
      id,
      method,
      ...builtParams !== void 0 ? { params: builtParams } : {}
    };
    transcript.push({ revision, direction: "client->server", payload: req });
    const resp = await new Promise((resolve2, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        const stderrHint = stderrTail.trim() ? ` (stderr: ${stderrTail.trim().slice(-300)})` : "";
        reject(new Error(`Stdio MCP request "${method}" timed out after ${timeoutMs}ms${stderrHint}`));
      }, timeoutMs);
      pending.set(id, { resolve: resolve2, reject, timer });
      child.stdin.write(JSON.stringify(req) + "\n", (writeErr) => {
        if (writeErr && pending.has(id)) {
          clearTimeout(timer);
          pending.delete(id);
          if (spawnError) {
            reject(
              new TransportConnectionError(
                `Failed to spawn Stdio MCP server "${target.command}": ${spawnError.message}`,
                { cause: spawnError }
              )
            );
          } else {
            reject(formatEarlyExitError(`while writing "${method}"`));
          }
        }
      });
    });
    transcript.push({ revision, direction: "server->client", payload: resp });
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
      const builtParams = revision === "2026-07-28" ? buildRequestParams(params) : params;
      const note = {
        jsonrpc: "2.0",
        method,
        ...builtParams !== void 0 ? { params: builtParams } : {}
      };
      transcript.push({ revision, direction: "client->server", payload: note });
      await new Promise((resolve2, reject) => {
        child.stdin.write(JSON.stringify(note) + "\n", (writeErr) => {
          if (writeErr) reject(formatEarlyExitError(`while writing notification "${method}"`));
          else resolve2();
        });
      });
      return { body: null };
    },
    setSessionId(id) {
      if (revision === "2025-11-25") sessionId = id;
    },
    getSessionId() {
      return revision === "2025-11-25" ? sessionId : void 0;
    },
    getHar() {
      return void 0;
    },
    async close() {
      rl.close();
      if (!exited && child.exitCode === null) {
        const waitExit = new Promise((resolve2) => {
          child.once("exit", () => resolve2());
        });
        try {
          child.stdin.end();
        } catch {
        }
        killChildTree("SIGTERM");
        const killTimer = setTimeout(() => {
          if (!exited && child.exitCode === null) {
            killChildTree("SIGKILL");
          }
        }, 500);
        killTimer.unref();
        await waitExit;
        clearTimeout(killTimer);
        killChildTree("SIGKILL");
      } else {
        killChildTree("SIGKILL");
      }
    }
  };
}
function parseLastSseJsonFrame(rawSse, expectedRequestId) {
  const events = rawSse.split(/\r?\n\r?\n/);
  let matchedById = null;
  let lastResponseWithId = null;
  let lastAnyObject = null;
  for (const evt of events) {
    const obj = parseSseEventBlock(evt);
    if (!obj) continue;
    lastAnyObject = obj;
    if (isServerInitiatedMessage(obj)) continue;
    if (Object.hasOwn(obj, "id")) {
      lastResponseWithId = obj;
      if (expectedRequestId !== void 0 && obj["id"] === expectedRequestId) {
        matchedById = obj;
      }
    }
  }
  return matchedById ?? lastResponseWithId ?? lastAnyObject;
}

// src/conformance.ts
var HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
var SUPPORTED_STATEFUL_VERSIONS = /* @__PURE__ */ new Set(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);
var MAX_PAGINATION_PAGES = 50;
function extractAndValidateMcpHeaderMappings(toolName, inputSchema) {
  const mappings = [];
  const seenHeaderLower = /* @__PURE__ */ new Set();
  const checkDisallowedSubtree = (node, loc) => {
    if (!isObj2(node)) {
      if (Array.isArray(node)) {
        node.forEach((item, idx) => checkDisallowedSubtree(item, `${loc}[${idx}]`));
      }
      return;
    }
    if (node["x-mcp-header"] !== void 0) {
      throw new Error(
        `Tool "${toolName}" defines x-mcp-header at "${loc}" outside a direct static properties chain`
      );
    }
    for (const [k, v] of Object.entries(node)) {
      checkDisallowedSubtree(v, `${loc}.${k}`);
    }
  };
  const walkPropertiesChain = (schemaNode, propPath) => {
    for (const forbidden of [
      "items",
      "prefixItems",
      "oneOf",
      "anyOf",
      "allOf",
      "not",
      "if",
      "then",
      "else",
      "$defs",
      "definitions"
    ]) {
      if (schemaNode[forbidden] !== void 0) {
        checkDisallowedSubtree(schemaNode[forbidden], `${propPath.join(".") || "<root>"}.${forbidden}`);
      }
    }
    const props = schemaNode["properties"];
    if (!isObj2(props)) return;
    for (const [propKey, rawProp] of Object.entries(props)) {
      if (!isObj2(rawProp)) continue;
      const nextPath = [...propPath, propKey];
      if (rawProp["$ref"] !== void 0 && rawProp["x-mcp-header"] !== void 0) {
        throw new Error(`Tool "${toolName}" cannot combine $ref and x-mcp-header on "${nextPath.join(".")}"`);
      }
      if (rawProp["x-mcp-header"] !== void 0) {
        const hdr = rawProp["x-mcp-header"];
        if (typeof hdr !== "string" || hdr.length === 0 || !HTTP_TOKEN_RE.test(hdr)) {
          throw new Error(
            `Tool "${toolName}" has invalid x-mcp-header "${String(hdr)}" on "${nextPath.join(".")}"; expected non-empty RFC 9110 token`
          );
        }
        const lower = hdr.toLowerCase();
        if (seenHeaderLower.has(lower)) {
          throw new Error(`Tool "${toolName}" has duplicate case-insensitive x-mcp-header "${hdr}"`);
        }
        seenHeaderLower.add(lower);
        const pType = rawProp["type"];
        if (pType !== "string" && pType !== "integer" && pType !== "boolean") {
          throw new Error(
            `Tool "${toolName}" x-mcp-header "${hdr}" on "${nextPath.join(".")}" must use primitive type string, integer, or boolean (found ${JSON.stringify(pType)})`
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
function buildToolParamHeaders(mappings, args) {
  const headers = {};
  if (!args || mappings.length === 0) return headers;
  for (const m of mappings) {
    let curr = args;
    for (const seg of m.path) {
      if (!isObj2(curr)) {
        curr = void 0;
        break;
      }
      curr = curr[seg];
    }
    if (curr === void 0 || curr === null) continue;
    if (m.type === "string" && typeof curr === "string") {
      headers[m.headerName] = encodeMcpHttpHeaderValue(curr);
    } else if (m.type === "integer" && typeof curr === "number" && Number.isSafeInteger(curr)) {
      headers[m.headerName] = String(curr);
    } else if (m.type === "boolean" && typeof curr === "boolean") {
      headers[m.headerName] = curr ? "true" : "false";
    }
  }
  return headers;
}
function assertModernResultEnvelope(res, label, requireCacheable) {
  const rt = res["resultType"];
  if (rt !== "complete" && rt !== "input_required") {
    throw new Error(
      `${label} on MCP 2026-07-28 must include resultType: "complete" | "input_required" (received ${JSON.stringify(rt)})`
    );
  }
  if (requireCacheable && rt === "complete") {
    if (typeof res["ttlMs"] !== "number" || !Number.isSafeInteger(res["ttlMs"]) || res["ttlMs"] < 0) {
      throw new Error(`${label} on MCP 2026-07-28 CacheableResult must include integer ttlMs >= 0`);
    }
    if (res["cacheScope"] !== "public" && res["cacheScope"] !== "private") {
      throw new Error(
        `${label} on MCP 2026-07-28 CacheableResult must include cacheScope: "public" | "private" (received ${JSON.stringify(res["cacheScope"])})`
      );
    }
  }
}
async function runMcpConformance(target, options = {}) {
  const revisions = options.revisions ?? ["2025-11-25"];
  const expectedFailures = new Set(options.expectedFailures ?? []);
  const maxLatency = options.maxCheckLatencyMs ?? 5e3;
  const recordHar = options.recordHar ?? target.kind === "http";
  const rawTranscript = [];
  const revisionReports = [];
  const collectedHars = [];
  let fatalTransportError;
  for (const revision of revisions) {
    const checks = [];
    const session = await createTransportSession(target, revision, rawTranscript, recordHar);
    let serverCapabilities = {};
    const toolHeaderMappings = /* @__PURE__ */ new Map();
    const runCheck = async (id, title, fn) => {
      const fullKey = `${revision}:${id}`;
      const t0 = performance.now();
      try {
        await fn();
        const durationMs = Number((performance.now() - t0).toFixed(2));
        if (durationMs > maxLatency) {
          throw new Error(`Check latency ${durationMs}ms exceeded maxCheckLatencyMs (${maxLatency}ms)`);
        }
        checks.push({ id, revision, title, status: "passed", durationMs });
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
          status: isExpected ? "expected-failure" : "failed",
          durationMs,
          message: msg
        });
      }
    };
    try {
      await runCheck("MCP-001", `Lifecycle & discovery (${revision})`, async () => {
        if (revision === "2025-11-25") {
          const { requestId, response: initResp } = await session.sendRequestDetailed("initialize", {
            protocolVersion: "2025-11-25",
            capabilities: {},
            clientInfo: { name: "vitest-mcp-conformance", version: PACKAGE_VERSION }
          });
          assertValidJsonRpcEnvelope(initResp, requestId);
          if (initResp.error) {
            throw new Error(`initialize returned JSON-RPC error ${initResp.error.code}: ${initResp.error.message}`);
          }
          const res = asObj(initResp.result, "initialize.result");
          if (typeof res["protocolVersion"] !== "string" || !SUPPORTED_STATEFUL_VERSIONS.has(res["protocolVersion"])) {
            throw new Error(
              `initialize.result.protocolVersion must be a valid MCP protocol version (received ${JSON.stringify(res["protocolVersion"])})`
            );
          }
          if (!isObj2(res["capabilities"])) {
            throw new Error("initialize.result.capabilities must be an object");
          }
          if (!isObj2(res["serverInfo"]) || typeof res["serverInfo"]["name"] !== "string") {
            throw new Error("initialize.result.serverInfo.name must be a string");
          }
          serverCapabilities = res["capabilities"];
        } else {
          const { requestId, response: discResp, httpHeaders } = await session.sendRequestDetailed(
            "server/discover",
            {}
          );
          assertValidJsonRpcEnvelope(discResp, requestId);
          if (discResp.error) {
            throw new Error(
              `Stateless 2026-07-28 server/discover failed (${discResp.error.code}: ${discResp.error.message})`
            );
          }
          if (httpHeaders?.["mcp-session-id"]) {
            throw new Error(
              "MCP 2026-07-28 removed protocol-level sessions (SEP-2567), but server emitted Mcp-Session-Id header"
            );
          }
          const res = asObj(discResp.result, "server/discover.result");
          assertModernResultEnvelope(res, "server/discover.result", true);
          if (!Array.isArray(res["supportedVersions"]) || !res["supportedVersions"].includes("2026-07-28")) {
            throw new Error('server/discover.result.supportedVersions must be an array containing "2026-07-28"');
          }
          if (!isObj2(res["capabilities"])) {
            throw new Error("server/discover.result.capabilities must be an object");
          }
          serverCapabilities = res["capabilities"];
        }
      });
      await runCheck("MCP-002", "JSON-RPC notification response invariant", async () => {
        if (revision === "2025-11-25") {
          const res = await session.sendNotification("notifications/initialized", {});
          if (res.httpStatus !== void 0 && res.httpStatus !== 202 && res.httpStatus !== 204) {
            throw new Error(`Expected HTTP 202/204 for JSON-RPC notification, got HTTP ${res.httpStatus}`);
          }
          if (res.body !== null && res.body !== void 0) {
            throw new Error("Server returned a JSON-RPC response payload to a notification lacking an id");
          }
        } else {
          const res = await session.sendNotification("notifications/cancelled", {
            requestId: "noop-0",
            reason: "conformance-probe"
          });
          if (res.httpStatus !== void 0) {
            const accepted = res.httpStatus === 202 || res.httpStatus === 204;
            const rejected4xx = res.httpStatus >= 400 && res.httpStatus < 500;
            if (!accepted && !rejected4xx) {
              throw new Error(
                `Expected HTTP 202 Accepted or 4xx rejection for 2026-07-28 HTTP notification POST, got HTTP ${res.httpStatus}`
              );
            }
            if (accepted && res.body !== null && res.body !== void 0) {
              throw new Error("HTTP 202 Accepted notification response must have an empty body");
            }
          }
          if (isObj2(res.body)) {
            if ("result" in res.body && res.body["result"] !== void 0) {
              throw new Error("Server must never return a JSON-RPC result payload to a notification");
            }
            if (res.body["id"] !== void 0 && res.body["id"] !== null) {
              throw new Error("Notification error response must not carry a request id");
            }
          }
        }
      });
      await runCheck(
        "MCP-003",
        revision === "2025-11-25" ? "ping liveness & JSON-RPC 2.0 id correlation" : "Stateless request correlation & envelope repeatability",
        async () => {
          if (revision === "2025-11-25") {
            const { requestId, response: resp } = await session.sendRequestDetailed("ping");
            assertValidJsonRpcEnvelope(resp, requestId);
            if (resp.error) {
              throw new Error(`ping failed with ${resp.error.code}: ${resp.error.message}`);
            }
            if (!isObj2(resp.result)) {
              throw new Error("ping result must be a JSON object {}");
            }
          } else {
            const { requestId, response: resp } = await session.sendRequestDetailed("server/discover", {});
            assertValidJsonRpcEnvelope(resp, requestId);
            if (resp.error) {
              throw new Error(`Second stateless server/discover failed with ${resp.error.code}: ${resp.error.message}`);
            }
            const res = asObj(resp.result, "server/discover.result");
            assertModernResultEnvelope(res, "server/discover.result", true);
          }
        }
      );
      await runCheck(
        "MCP-004",
        revision === "2026-07-28" && target.kind === "http" ? "Unknown method returns HTTP 404 + JSON-RPC -32601" : "Unknown method returns JSON-RPC -32601",
        async () => {
          const { requestId, response: resp, httpStatus } = await session.sendRequestDetailed(
            "mcp_conformance/nonexistent_method"
          );
          if (revision === "2026-07-28" && target.kind === "http" && httpStatus !== 404) {
            throw new Error(
              `MCP 2026-07-28 Streamable HTTP requires HTTP 404 Not Found for unimplemented methods (received HTTP ${String(httpStatus)})`
            );
          }
          assertValidJsonRpcEnvelope(resp, requestId);
          if (!resp.error) {
            throw new Error("Server returned a success result for an unknown method");
          }
          if (resp.error.code !== -32601) {
            throw new Error(`Expected JSON-RPC error code -32601, received ${resp.error.code}`);
          }
        }
      );
      let discoveredToolsCount = 0;
      await runCheck("MCP-005", "tools/list schema & envelope conformance", async () => {
        let cursor;
        const seenCursors = /* @__PURE__ */ new Set();
        let page = 0;
        while (true) {
          page += 1;
          if (page > MAX_PAGINATION_PAGES) {
            throw new Error(`tools/list pagination exceeded ${MAX_PAGINATION_PAGES} pages without terminating`);
          }
          const params = cursor !== void 0 ? { cursor } : {};
          const { requestId, response: resp, httpStatus } = await session.sendRequestDetailed("tools/list", params);
          if (page === 1 && revision === "2026-07-28" && !serverCapabilities["tools"] && resp?.error?.code === -32601 && (target.kind !== "http" || httpStatus === 404)) {
            return;
          }
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (page === 1 && resp.error.code === -32601 && !serverCapabilities["tools"]) {
              return;
            }
            throw new Error(`tools/list failed: ${resp.error.code} ${resp.error.message}`);
          }
          const res = asObj(resp.result, "tools/list.result");
          if (revision === "2026-07-28") {
            assertModernResultEnvelope(res, "tools/list.result", true);
          }
          if (!Array.isArray(res["tools"])) {
            throw new Error("tools/list.result.tools must be an array");
          }
          for (const [idx, t] of res["tools"].entries()) {
            const globalIdx = discoveredToolsCount + idx;
            const toolObj = asObj(t, `tools[${globalIdx}]`);
            if (typeof toolObj["name"] !== "string" || toolObj["name"].trim().length === 0) {
              throw new Error(`tools[${globalIdx}].name must be a non-empty string`);
            }
            const schema = asObj(toolObj["inputSchema"], `tools[${globalIdx}].inputSchema`);
            if (schema["type"] !== "object") {
              throw new Error(`tools[${globalIdx}] ("${toolObj["name"]}") inputSchema.type must be "object"`);
            }
            if (revision === "2026-07-28") {
              const mappings = extractAndValidateMcpHeaderMappings(toolObj["name"], schema);
              if (mappings.length > 0) {
                toolHeaderMappings.set(toolObj["name"], mappings);
              }
            }
          }
          discoveredToolsCount += res["tools"].length;
          const nextCursor = res["nextCursor"];
          if (nextCursor === void 0 || nextCursor === null) {
            break;
          }
          if (typeof nextCursor !== "string" || nextCursor.length === 0) {
            throw new Error("tools/list.result.nextCursor must be a non-empty string when present");
          }
          if (seenCursors.has(nextCursor)) {
            throw new Error(`tools/list pagination cycle detected on nextCursor "${nextCursor}"`);
          }
          seenCursors.add(nextCursor);
          cursor = nextCursor;
        }
      });
      if (discoveredToolsCount > 0 || serverCapabilities["tools"] !== void 0) {
        await runCheck("MCP-006", "tools/call unknown-tool error safety", async () => {
          const { requestId, response: resp } = await session.sendRequestDetailed("tools/call", {
            name: "__mcp_conformance_unknown_tool__",
            arguments: {}
          });
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (resp.error.code !== -32602 && resp.error.code !== -32601) {
              throw new Error(`Unexpected JSON-RPC error code ${resp.error.code} for unknown tool`);
            }
            return;
          }
          const res = asObj(resp.result, "tools/call.result");
          if (revision === "2026-07-28") {
            assertModernResultEnvelope(res, "tools/call.result", false);
          }
          if (res["isError"] !== true || !Array.isArray(res["content"])) {
            throw new Error(
              "Unknown tools/call must either return JSON-RPC error (-32602/-32601) or result { isError: true, content: [...] }"
            );
          }
        });
      }
      for (const sample of options.sampleToolCalls ?? []) {
        await runCheck(`MCP-007:${sample.name}`, `Sample tools/call "${sample.name}" content blocks`, async () => {
          const paramHeaders = revision === "2026-07-28" ? buildToolParamHeaders(toolHeaderMappings.get(sample.name) ?? [], sample.arguments) : void 0;
          const { requestId, response: resp } = await session.sendRequestDetailed(
            "tools/call",
            {
              name: sample.name,
              arguments: sample.arguments ?? {}
            },
            paramHeaders
          );
          assertValidJsonRpcEnvelope(resp, requestId);
          if (resp.error) {
            if (sample.expectError) return;
            throw new Error(`tools/call "${sample.name}" returned error ${resp.error.code}: ${resp.error.message}`);
          }
          const res = asObj(resp.result, "tools/call.result");
          if (revision === "2026-07-28") {
            assertModernResultEnvelope(res, "tools/call.result", false);
          }
          if (res["resultType"] === "input_required") {
            if (!Array.isArray(res["inputRequests"])) {
              throw new Error(`tools/call "${sample.name}" with resultType "input_required" must include inputRequests[]`);
            }
            return;
          }
          if (!Array.isArray(res["content"]) || res["content"].length === 0) {
            throw new Error(`tools/call "${sample.name}" must return a non-empty content[] array`);
          }
          if (sample.expectError && res["isError"] !== true) {
            throw new Error(`Expected tools/call "${sample.name}" to set isError: true`);
          }
          for (const [idx, block] of res["content"].entries()) {
            const b = asObj(block, `content[${idx}]`);
            if (b["type"] === "text" && typeof b["text"] !== "string") {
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
    const revPassed = checks.every((c) => c.status !== "failed");
    revisionReports.push({
      revision,
      passed: revPassed,
      checks
    });
  }
  const targetDescription = target.kind === "http" ? target.url : target.kind === "stdio" ? `${target.command} ${(target.args ?? []).join(" ")}`.trim() : target.kind === "in-memory" ? target.name ?? "in-memory-mcp-transport" : target.name ?? "in-memory-mcp-handler";
  const mergedHar = collectedHars.length > 0 ? mergeHarList(collectedHars) : void 0;
  return {
    passed: revisionReports.every((r) => r.passed),
    targetDescription,
    revisions: revisionReports,
    normalizedTranscript: normalizeTranscript(rawTranscript),
    ...mergedHar ? { sanitizedHar: mergedHar } : {},
    ...fatalTransportError ? { fatalTransportError } : {}
  };
}
function conformanceReportToSarif(report) {
  const builder = new SarifBuilder({
    toolName: "vitest-mcp-conformance",
    toolVersion: PACKAGE_VERSION,
    informationUri: "https://github.com/vovanmix-oss/vitest-mcp-conformance"
  });
  for (const rev of report.revisions) {
    for (const check of rev.checks) {
      builder.addRule({
        id: check.id,
        shortDescription: { text: check.title },
        defaultConfiguration: { level: "error" }
      });
      if (check.status === "failed") {
        builder.addFinding({
          ruleId: check.id,
          level: "error",
          message: `[MCP ${rev.revision}] ${check.title}: ${check.message ?? "Check failed"}`,
          lineContentForFingerprint: `${rev.revision}:${check.id}:${report.targetDescription}`
        });
      } else if (check.status === "expected-failure") {
        builder.addFinding({
          ruleId: check.id,
          level: "note",
          message: `[Expected failure on MCP ${rev.revision}] ${check.title}: ${check.message ?? ""}`,
          lineContentForFingerprint: `${rev.revision}:${check.id}:expected`
        });
      }
    }
  }
  return builder.build();
}
function conformanceReportToJUnit(report) {
  return sarifToJUnit(conformanceReportToSarif(report), { failOnLevel: "error" });
}
function assertValidJsonRpcEnvelope(resp, expectedId) {
  if (!isObj2(resp)) {
    throw new Error("Response is not a JSON-RPC 2.0 object");
  }
  if (resp.jsonrpc !== "2.0") {
    throw new Error(`Expected jsonrpc: "2.0", received ${JSON.stringify(resp.jsonrpc)}`);
  }
  if (resp.id !== expectedId) {
    throw new Error(
      `JSON-RPC 2.0 response id mismatch: expected ${JSON.stringify(expectedId)}, received ${JSON.stringify(resp.id)}`
    );
  }
  const hasResult = "result" in resp && resp.result !== void 0;
  const hasError = "error" in resp && resp.error !== void 0;
  if (hasResult === hasError) {
    throw new Error('JSON-RPC 2.0 response must contain either "result" or "error", never both or neither');
  }
}
function asObj(val, label) {
  if (!isObj2(val)) {
    throw new Error(`Expected ${label} to be an object`);
  }
  return val;
}
function isObj2(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// src/oauth-mock.ts
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
var LOOPBACK_REDIRECT_HOSTS = /* @__PURE__ */ new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
var FORBIDDEN_REDIRECT_SCHEMES = /* @__PURE__ */ new Set([
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
  "blob:",
  "about:",
  "mailto:",
  "tel:",
  "ws:",
  "wss:",
  "ftp:"
]);
function parseFormOrJsonParams(raw) {
  if (raw.trim().startsWith("{")) {
    let parsedJson;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      return null;
    }
    if (typeof parsedJson !== "object" || parsedJson === null || Array.isArray(parsedJson)) {
      return null;
    }
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(parsedJson)) {
      if (typeof v === "string") params.set(k, v);
    }
    return params;
  }
  return new URLSearchParams(raw);
}
async function startMockOAuth21Server(options = {}) {
  const tokenTtlMs = options.tokenTtlMs ?? 36e5;
  const codeTtlMs = options.codeTtlMs ?? 3e5;
  const clients = /* @__PURE__ */ new Map();
  const authCodes = /* @__PURE__ */ new Map();
  const validTokens = /* @__PURE__ */ new Map();
  const refreshTokens = /* @__PURE__ */ new Map();
  const rotatedRefreshGrants = /* @__PURE__ */ new Map();
  let issuerUrl = "";
  const revokeGrantFamily = (grantId) => {
    for (const [atKey, atRec] of validTokens) {
      if (atRec.grantId === grantId) {
        validTokens.delete(atKey);
      }
    }
    for (const [rtKey, rtRec] of refreshTokens) {
      if (rtRec.grantId === grantId) {
        refreshTokens.delete(rtKey);
      }
    }
  };
  const revokeTokenInternal = (token) => {
    const rt = refreshTokens.get(token);
    if (rt) {
      revokeGrantFamily(rt.grantId);
      return true;
    }
    const rotated = rotatedRefreshGrants.get(token);
    if (rotated) {
      revokeGrantFamily(rotated.grantId);
      rotatedRefreshGrants.delete(token);
      return true;
    }
    const at = validTokens.get(token);
    if (at) {
      validTokens.delete(token);
      return true;
    }
    return false;
  };
  const issueCode = (input) => {
    const code = "code_" + randomBytes(12).toString("hex");
    authCodes.set(code, {
      clientId: input.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      scope: input.scope ?? "mcp:tools",
      expiresAt: Date.now() + codeTtlMs,
      ...input.resource ? { resource: input.resource } : {}
    });
    return code;
  };
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", issuerUrl || "http://127.0.0.1");
      if (req.method === "GET" && url.pathname === "/.well-known/oauth-authorization-server") {
        return sendJson(res, 200, {
          issuer: issuerUrl,
          authorization_endpoint: `${issuerUrl}/authorize`,
          token_endpoint: `${issuerUrl}/token`,
          registration_endpoint: `${issuerUrl}/register`,
          revocation_endpoint: `${issuerUrl}/revoke`,
          response_types_supported: ["code"],
          grant_types_supported: ["authorization_code", "refresh_token"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["none"],
          revocation_endpoint_auth_methods_supported: ["none"],
          authorization_response_iss_parameter_supported: true,
          client_id_metadata_document_supported: true
        });
      }
      if (req.method === "GET" && (url.pathname === "/.well-known/oauth-protected-resource" || url.pathname.startsWith("/.well-known/oauth-protected-resource/"))) {
        const suffix = url.pathname.slice("/.well-known/oauth-protected-resource".length);
        return sendJson(res, 200, {
          resource: suffix && suffix !== "/" ? `${issuerUrl}${suffix}` : issuerUrl,
          authorization_servers: [issuerUrl],
          bearer_methods_supported: ["header"]
        });
      }
      if (req.method === "POST" && url.pathname === "/register") {
        let body;
        try {
          body = JSON.parse(await readBody(req));
        } catch {
          return sendJson(res, 400, {
            error: "invalid_client_metadata",
            error_description: "Request body must be valid JSON"
          });
        }
        if (typeof body !== "object" || body === null || Array.isArray(body)) {
          return sendJson(res, 400, { error: "invalid_client_metadata" });
        }
        const rec = body;
        const rawUris = rec["redirect_uris"];
        if (!Array.isArray(rawUris) || rawUris.length === 0 || !rawUris.every((u) => typeof u === "string" && isValidRedirectUri(u))) {
          return sendJson(res, 400, { error: "invalid_redirect_uri" });
        }
        const redirectUris = rawUris;
        const appType = typeof rec["application_type"] === "string" ? rec["application_type"] : "native";
        const clientId = "mcp_client_" + randomBytes(8).toString("hex");
        clients.set(clientId, { clientId, redirectUris, applicationType: appType });
        return sendJson(res, 201, {
          client_id: clientId,
          redirect_uris: redirectUris,
          application_type: appType,
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"]
        });
      }
      if (req.method === "GET" && url.pathname === "/authorize") {
        const clientId = url.searchParams.get("client_id") ?? "";
        const redirectUri = url.searchParams.get("redirect_uri") ?? "";
        const challenge = url.searchParams.get("code_challenge") ?? "";
        const method = url.searchParams.get("code_challenge_method") ?? "";
        const state = url.searchParams.get("state") ?? "";
        const scope = url.searchParams.get("scope") ?? "mcp:tools";
        const resource = url.searchParams.get("resource") ?? void 0;
        const client = clients.get(clientId);
        if (!client || !client.redirectUris.includes(redirectUri) || method !== "S256" || !challenge) {
          return sendJson(res, 400, {
            error: "invalid_request",
            error_description: "OAuth 2.1 requires registered client, exact redirect_uri, and PKCE S256"
          });
        }
        if (resource !== void 0 && !isValidResourceIndicator(resource)) {
          return sendJson(res, 400, {
            error: "invalid_target",
            error_description: "RFC 8707 resource indicator must be an absolute URI without a fragment"
          });
        }
        const code = issueCode({ clientId, redirectUri, codeChallenge: challenge, scope, resource });
        const redirectTarget = new URL(redirectUri);
        redirectTarget.searchParams.set("code", code);
        redirectTarget.searchParams.set("iss", issuerUrl);
        if (state) redirectTarget.searchParams.set("state", state);
        res.writeHead(302, { location: redirectTarget.toString() });
        res.end();
        return;
      }
      if (req.method === "POST" && url.pathname === "/token") {
        const raw = await readBody(req);
        const params = parseFormOrJsonParams(raw);
        if (!params) {
          return sendJson(res, 400, {
            error: "invalid_request",
            error_description: "Malformed JSON in token request"
          });
        }
        const grantType = params.get("grant_type");
        if (grantType === "refresh_token") {
          const rtKey = params.get("refresh_token") ?? "";
          const clientId2 = params.get("client_id") ?? "";
          const replayed = rotatedRefreshGrants.get(rtKey);
          if (replayed && (!clientId2 || replayed.clientId === clientId2)) {
            revokeGrantFamily(replayed.grantId);
            rotatedRefreshGrants.delete(rtKey);
            return sendJson(res, 400, {
              error: "invalid_grant",
              error_description: "Rotated refresh token replay detected; grant family revoked"
            });
          }
          const rtRecord = refreshTokens.get(rtKey);
          if (!rtRecord || Date.now() >= rtRecord.expiresAt || clientId2 && rtRecord.clientId !== clientId2) {
            if (rtRecord && Date.now() >= rtRecord.expiresAt) refreshTokens.delete(rtKey);
            return sendJson(res, 400, { error: "invalid_grant", error_description: "Refresh token invalid or revoked" });
          }
          refreshTokens.delete(rtKey);
          rotatedRefreshGrants.set(rtKey, { grantId: rtRecord.grantId, clientId: rtRecord.clientId });
          const nextAccessToken = "mcp_at_" + randomBytes(16).toString("hex");
          const nextRefreshToken = "mcp_rt_" + randomBytes(16).toString("hex");
          validTokens.set(nextAccessToken, {
            grantId: rtRecord.grantId,
            clientId: rtRecord.clientId,
            scope: rtRecord.scope,
            expiresAt: Date.now() + tokenTtlMs,
            ...rtRecord.resource ? { resource: rtRecord.resource } : {}
          });
          refreshTokens.set(nextRefreshToken, {
            ...rtRecord,
            expiresAt: Date.now() + tokenTtlMs * 24
          });
          return sendJson(res, 200, {
            access_token: nextAccessToken,
            refresh_token: nextRefreshToken,
            token_type: "Bearer",
            expires_in: Math.max(1, Math.round(tokenTtlMs / 1e3)),
            scope: rtRecord.scope
          });
        }
        if (grantType !== "authorization_code") {
          return sendJson(res, 400, { error: "unsupported_grant_type" });
        }
        const code = params.get("code") ?? "";
        const verifier = params.get("code_verifier") ?? "";
        const clientId = params.get("client_id") ?? "";
        const redirectUri = params.get("redirect_uri") ?? "";
        const requestedResource = params.get("resource") ?? void 0;
        const record = authCodes.get(code);
        authCodes.delete(code);
        if (!record || Date.now() >= record.expiresAt || record.clientId !== clientId || record.redirectUri !== redirectUri || !verifier) {
          return sendJson(res, 400, { error: "invalid_grant" });
        }
        if (requestedResource !== void 0 && !isValidResourceIndicator(requestedResource)) {
          return sendJson(res, 400, {
            error: "invalid_target",
            error_description: "RFC 8707 resource indicator must be an absolute URI without a fragment"
          });
        }
        if (record.resource !== void 0 && record.resource !== requestedResource) {
          return sendJson(res, 400, {
            error: "invalid_target",
            error_description: "RFC 8707 resource indicator mismatch"
          });
        }
        const computedChallenge = computePkceS256Challenge(verifier);
        if (computedChallenge !== record.codeChallenge) {
          return sendJson(res, 400, { error: "invalid_grant", error_description: "PKCE S256 verification failed" });
        }
        const grantId = "grant_" + randomBytes(12).toString("hex");
        const accessToken = "mcp_at_" + randomBytes(16).toString("hex");
        const refreshToken = "mcp_rt_" + randomBytes(16).toString("hex");
        const boundResource = requestedResource ?? record.resource;
        validTokens.set(accessToken, {
          grantId,
          clientId,
          scope: record.scope,
          expiresAt: Date.now() + tokenTtlMs,
          ...boundResource ? { resource: boundResource } : {}
        });
        refreshTokens.set(refreshToken, {
          grantId,
          clientId,
          scope: record.scope,
          expiresAt: Date.now() + tokenTtlMs * 24,
          ...boundResource ? { resource: boundResource } : {}
        });
        return sendJson(res, 200, {
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: "Bearer",
          expires_in: Math.max(1, Math.round(tokenTtlMs / 1e3)),
          scope: record.scope
        });
      }
      if (req.method === "POST" && url.pathname === "/revoke") {
        const raw = await readBody(req);
        const params = parseFormOrJsonParams(raw);
        if (!params) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed revocation body" });
        }
        const token = (params.get("token") ?? "").trim();
        if (!token) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Missing required token parameter" });
        }
        revokeTokenInternal(token);
        return sendJson(res, 200, {});
      }
      sendJson(res, 404, { error: "not_found" });
    } catch {
      if (!res.headersSent) {
        sendJson(res, 400, { error: "invalid_request", error_description: "Unhandled request error" });
      } else {
        res.end();
      }
    }
  });
  await new Promise((resolve2) => {
    server.listen(0, "127.0.0.1", () => resolve2());
  });
  const addr = server.address();
  issuerUrl = `http://127.0.0.1:${addr.port}`;
  const protectedResourceMetadataUrl = `${issuerUrl}/.well-known/oauth-protected-resource`;
  return {
    issuerUrl,
    protectedResourceMetadataUrl,
    wwwAuthenticateHeader: `Bearer resource_metadata="${protectedResourceMetadataUrl}"`,
    registerEndpoint: `${issuerUrl}/register`,
    authorizeEndpoint: `${issuerUrl}/authorize`,
    tokenEndpoint: `${issuerUrl}/token`,
    revocationEndpoint: `${issuerUrl}/revoke`,
    verifyBearerHeader(authHeader, expectedResource) {
      if (!authHeader) return false;
      const m = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!m) return false;
      const tokenKey = m[1];
      const tok = validTokens.get(tokenKey);
      if (!tok) return false;
      if (Date.now() >= tok.expiresAt) {
        validTokens.delete(tokenKey);
        return false;
      }
      if (expectedResource !== void 0 && tok.resource !== expectedResource) {
        return false;
      }
      return true;
    },
    revokeToken: revokeTokenInternal,
    issueCodeWithPkce: issueCode,
    async close() {
      await new Promise((resolve2, reject) => {
        server.close((err) => err ? reject(err) : resolve2());
      });
    }
  };
}
function isValidRedirectUri(uri) {
  try {
    const parsed = new URL(uri);
    if (parsed.hash !== "") return false;
    const proto = parsed.protocol.toLowerCase();
    if (FORBIDDEN_REDIRECT_SCHEMES.has(proto)) return false;
    if (proto === "https:") {
      return parsed.hostname.length > 0;
    }
    if (proto === "http:") {
      return LOOPBACK_REDIRECT_HOSTS.has(parsed.hostname.toLowerCase());
    }
    if (!/^[a-z][a-z0-9+.-]*:$/.test(proto)) {
      return false;
    }
    return parsed.hostname.length > 0 || parsed.pathname.startsWith("/");
  } catch {
    return false;
  }
}
function isValidResourceIndicator(resourceUri) {
  try {
    const parsed = new URL(resourceUri);
    if (parsed.hash !== "") return false;
    const proto = parsed.protocol.toLowerCase();
    if (FORBIDDEN_REDIRECT_SCHEMES.has(proto)) return false;
    if (proto === "http:" || proto === "https:") {
      return parsed.hostname.length > 0;
    }
    return /^[a-z][a-z0-9+.-]*:$/.test(proto) && (parsed.hostname.length > 0 || parsed.pathname.startsWith("/"));
  } catch {
    return false;
  }
}
function computePkceS256Challenge(codeVerifier) {
  return createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
}
function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store"
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve2, reject) => {
    const chunks = [];
    let total = 0;
    const MAX_BODY = 1024 * 1024;
    req.on("data", (c) => {
      total += c.length;
      if (total > MAX_BODY) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve2(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

// src/security-conformance.ts
import { randomBytes as randomBytes2 } from "node:crypto";
async function runOAuthRevocationConformance(oauth, protectedResourceProbe) {
  const failures = [];
  let stepsPassed = 0;
  const totalSteps = 6;
  const metaResp = await fetch(`${oauth.issuerUrl}/.well-known/oauth-authorization-server`);
  const meta = await metaResp.json();
  if (metaResp.status === 200 && typeof meta["revocation_endpoint"] === "string" && Array.isArray(meta["code_challenge_methods_supported"]) && meta["code_challenge_methods_supported"].includes("S256")) {
    stepsPassed += 1;
  } else {
    failures.push("AS metadata missing revocation_endpoint or S256 PKCE declaration.");
  }
  const redirectUri = "http://127.0.0.1:54321/callback";
  const regResp = await fetch(oauth.registerEndpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri], application_type: "native" })
  });
  const reg = await regResp.json();
  if (regResp.status === 201 && reg.client_id) {
    stepsPassed += 1;
  } else {
    failures.push(`DCR /register failed with HTTP ${regResp.status}.`);
    return { passed: false, stepsPassed, totalSteps, failures };
  }
  const verifier = randomBytes2(32).toString("base64url");
  const challenge = computePkceS256Challenge(verifier);
  const authUrl = new URL(oauth.authorizeEndpoint);
  authUrl.searchParams.set("client_id", reg.client_id);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  const authResp = await fetch(authUrl, { redirect: "manual" });
  const loc = authResp.headers.get("location") ?? "";
  const code = loc ? new URL(loc).searchParams.get("code") ?? "" : "";
  const tokResp = await fetch(oauth.tokenEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: reg.client_id,
      redirect_uri: redirectUri
    })
  });
  const tok = await tokResp.json();
  if (tokResp.status === 200 && tok.access_token && tok.refresh_token) {
    stepsPassed += 1;
  } else {
    failures.push("PKCE S256 token exchange did not return access_token and refresh_token.");
    return { passed: false, stepsPassed, totalSteps, failures };
  }
  const bearer = `Bearer ${tok.access_token}`;
  const preOk = oauth.verifyBearerHeader(bearer) && (protectedResourceProbe ? await protectedResourceProbe(bearer) === 200 : true);
  if (preOk) {
    stepsPassed += 1;
  } else {
    failures.push("Valid access_token failed pre-revocation bearer verification.");
  }
  const revResp = await fetch(oauth.revocationEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: tok.refresh_token,
      token_type_hint: "refresh_token",
      client_id: reg.client_id
    })
  });
  const refreshRetry = await fetch(oauth.tokenEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: tok.refresh_token,
      client_id: reg.client_id
    })
  });
  const postProbeOk = protectedResourceProbe ? await protectedResourceProbe(bearer) === 401 : true;
  if (revResp.status === 200 && !oauth.verifyBearerHeader(bearer) && refreshRetry.status === 400 && postProbeOk) {
    stepsPassed += 1;
  } else {
    failures.push("RFC 7009 refresh_token revocation failed to invalidate active access_token or block refresh.");
  }
  const unknownRev = await fetch(oauth.revocationEndpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: "mcp_unknown_nonexistent_token" })
  });
  const emptyRev = await fetch(oauth.revocationEndpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({})
  });
  if (unknownRev.status === 200 && emptyRev.status === 400) {
    stepsPassed += 1;
  } else {
    failures.push(`RFC 7009 edge status mismatch (unknown=${unknownRev.status}, empty=${emptyRev.status}).`);
  }
  return {
    passed: failures.length === 0,
    stepsPassed,
    totalSteps,
    failures
  };
}

// src/cli.ts
var HELP = `vitest-mcp-conformance \u2014 Model Context Protocol wire-conformance runner (2025-11-25 default, opt-in 2026-07-28)

Usage:
  vitest-mcp-conformance --url <http://127.0.0.1:8999/mcp> [--auth-header <Bearer ...>] [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit|markdown] [--badge badge.svg] [--har trace.har] [-o report.out]
  vitest-mcp-conformance --stdio "<command and args>" [--revisions 2025-11-25,2026-07-28] [--format text|json|sarif|junit|markdown] [--badge badge.svg] [-o report.out]
  vitest-mcp-conformance --oauth-revocation-self-test [--format text|json]
`;
var VALID_REVISIONS = /* @__PURE__ */ new Set(["2025-11-25", "2026-07-28"]);
var VALID_FORMATS = /* @__PURE__ */ new Set(["text", "json", "sarif", "junit", "markdown"]);
var VALUE_FLAGS = /* @__PURE__ */ new Set([
  "--url",
  "--stdio",
  "--auth-header",
  "--revisions",
  "--har",
  "--badge",
  "--format",
  "-o",
  "--output"
]);
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(["--oauth-revocation-self-test"]);
function splitCommandLine(cmdLine) {
  const args = [];
  let current = "";
  let inToken = false;
  let quote = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i];
    if (quote) {
      inToken = true;
      if (ch === "\\" && quote === '"' && i + 1 < cmdLine.length) {
        current += cmdLine[++i];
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
        current = "";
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
function normalizeArgv(argv) {
  const out = [];
  for (const tok of argv) {
    if (tok.startsWith("-") && tok !== "--" && tok.includes("=")) {
      const eq = tok.indexOf("=");
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}
async function runCli(rawArgv) {
  const argv = normalizeArgv(rawArgv);
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  try {
    const flags = /* @__PURE__ */ new Map();
    const boolFlags = /* @__PURE__ */ new Set();
    for (let i = 0; i < argv.length; i++) {
      const tok = argv[i];
      if (BOOLEAN_FLAGS.has(tok)) {
        boolFlags.add(tok);
      } else if (VALUE_FLAGS.has(tok)) {
        if (i + 1 >= argv.length) {
          throw new Error(`Flag ${tok} requires a value`);
        }
        const val = argv[++i];
        if (val.length === 0 || val.startsWith("-")) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (tok.startsWith("-")) {
        throw new Error(`Unknown flag "${tok}"`);
      } else {
        throw new Error(`Unexpected positional argument "${tok}"`);
      }
    }
    if (boolFlags.has("--oauth-revocation-self-test")) {
      const format2 = flags.get("--format") ?? "text";
      const oauth = await startMockOAuth21Server();
      try {
        const res = await runOAuthRevocationConformance(oauth);
        if (format2 === "json") {
          process.stdout.write(JSON.stringify(res, null, 2) + "\n");
        } else {
          process.stdout.write(
            `OAuth 2.1 DCR + PKCE S256 + RFC 7009 Revocation Self-Test: ${res.passed ? "PASSED" : "FAILED"} (${res.stepsPassed}/${res.totalSteps})
`
          );
        }
        return res.passed ? 0 : 1;
      } finally {
        await oauth.close();
      }
    }
    const url = flags.get("--url");
    const stdioCmd = flags.get("--stdio");
    if (!url && !stdioCmd) {
      throw new Error('Specify either --url <http-endpoint> or --stdio "<command>"');
    }
    if (url && stdioCmd) {
      throw new Error("Specify either --url or --stdio, not both");
    }
    let target;
    if (url) {
      const auth = flags.get("--auth-header");
      target = {
        kind: "http",
        url,
        ...auth ? { headers: { Authorization: auth } } : {}
      };
    } else {
      const parts = splitCommandLine(stdioCmd.trim());
      if (parts.length === 0 || parts[0].length === 0) {
        throw new Error("--stdio command must not be empty");
      }
      target = {
        kind: "stdio",
        command: parts[0],
        args: parts.slice(1)
      };
    }
    const revRaw = flags.get("--revisions");
    let revisions;
    if (revRaw !== void 0) {
      const parsedRevs = revRaw.split(",").map((s) => s.trim()).filter(Boolean);
      if (parsedRevs.length === 0) {
        throw new Error("--revisions requires at least one revision");
      }
      for (const r of parsedRevs) {
        if (!VALID_REVISIONS.has(r)) {
          throw new Error(`Unsupported MCP revision "${r}"; expected 2025-11-25 or 2026-07-28`);
        }
      }
      revisions = parsedRevs;
    }
    const harOut = flags.get("--har");
    if (harOut && target.kind !== "http") {
      process.stderr.write(
        "vitest-mcp-conformance warning: --har only records HTTP/SSE transport traffic; ignoring --har for --stdio target.\n"
      );
    }
    const format = flags.get("--format") ?? "text";
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected text, json, sarif, junit, or markdown`);
    }
    const outPath = flags.get("-o") ?? flags.get("--output");
    const report = await runMcpConformance(target, {
      revisions,
      recordHar: target.kind === "http"
    });
    if (report.fatalTransportError) {
      process.stderr.write(`vitest-mcp-conformance transport error: ${report.fatalTransportError}
`);
    }
    const badgeOut = flags.get("--badge");
    if (badgeOut) {
      await mkdir(dirname(badgeOut), { recursive: true });
      await writeFile(badgeOut, renderConformanceBadgeSvg(report), "utf8");
    }
    if (process.env["GITHUB_STEP_SUMMARY"]) {
      await writeFile(process.env["GITHUB_STEP_SUMMARY"], formatConformanceMarkdownReport(report), {
        encoding: "utf8",
        flag: "a"
      });
    }
    if (harOut && report.sanitizedHar) {
      await mkdir(dirname(harOut), { recursive: true });
      await writeFile(harOut, JSON.stringify(report.sanitizedHar, null, 2) + "\n", "utf8");
    }
    let rendered;
    if (format === "json") {
      rendered = JSON.stringify(report, null, 2) + "\n";
    } else if (format === "sarif") {
      rendered = JSON.stringify(conformanceReportToSarif(report), null, 2) + "\n";
    } else if (format === "junit") {
      rendered = serializeJUnit(conformanceReportToJUnit(report));
    } else if (format === "markdown") {
      rendered = formatConformanceMarkdownReport(report);
    } else {
      const lines = [
        `MCP Conformance Target: ${report.targetDescription} (${report.passed ? "PASSED" : "FAILED"})`
      ];
      for (const rev of report.revisions) {
        lines.push(`
Revision ${rev.revision}: ${rev.passed ? "PASS" : "FAIL"}`);
        for (const c of rev.checks) {
          const icon = c.status === "passed" ? "PASS" : c.status === "expected-failure" ? "XFAIL" : "FAIL";
          lines.push(`  [${icon}] ${c.id} ${c.title} (${c.durationMs}ms)${c.message ? ` \u2014 ${c.message}` : ""}`);
        }
      }
      rendered = lines.join("\n") + "\n";
    }
    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, "utf8");
    } else {
      process.stdout.write(rendered);
    }
    if (report.fatalTransportError) {
      return 2;
    }
    return report.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`vitest-mcp-conformance error: ${msg}
`);
    return 2;
  }
}
function isDirectCliExecution(metaUrl, argv1) {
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
export {
  runCli,
  splitCommandLine
};
