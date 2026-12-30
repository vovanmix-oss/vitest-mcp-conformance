import { validateHar, type Har } from 'har-kit';
import type { TranscriptStep } from './types.js';

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b/g;

/**
 * Normalizes ephemeral UUIDs and ISO timestamps inside recorded JSON-RPC wire transcripts
 * into stable sequence placeholders (`<UUID_1>`, `<TIMESTAMP_1>`) for flake-free Vitest snapshots.
 */
export function normalizeTranscript(steps: readonly TranscriptStep[]): TranscriptStep[] {
  const uuidMap = new Map<string, string>();
  const tsMap = new Map<string, string>();

  const scrub = (val: unknown): unknown => {
    if (typeof val === 'string') {
      let s = val.replace(UUID_RE, (u) => {
        const key = u.toLowerCase();
        if (!uuidMap.has(key)) uuidMap.set(key, `<UUID_${uuidMap.size + 1}>`);
        return uuidMap.get(key)!;
      });
      s = s.replace(ISO_TS_RE, (ts) => {
        if (!tsMap.has(ts)) tsMap.set(ts, `<TIMESTAMP_${tsMap.size + 1}>`);
        return tsMap.get(ts)!;
      });
      return s;
    }
    if (Array.isArray(val)) return val.map(scrub);
    if (typeof val === 'object' && val !== null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        out[k] = scrub(v);
      }
      return out;
    }
    return val;
  };

  return steps.map((step) => ({
    revision: step.revision,
    direction: step.direction,
    payload: scrub(step.payload),
  }));
}

export function mergeHarList(hars: readonly Har[]): Har {
  const merged: Har = {
    log: {
      version: '1.2',
      creator: { name: 'vitest-mcp-conformance', version: '0.1.0' },
      entries: hars.flatMap((h) => h.log.entries),
    },
  };
  const valid = validateHar(merged);
  if (!valid.valid) {
    throw new Error(`Merged HAR failed validation: ${valid.errors[0]?.message}`);
  }
  return merged;
}
