import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type {
  AppendLedgerInput,
  LedgerAnomaly,
  LedgerEntry,
  LedgerEntryBody,
  LedgerVerificationResult,
  RollingSpendQuery,
  SpendSummary,
} from './types.js';
import { GENESIS_HASH } from './types.js';

function normalizeForCanonicalJson(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) {
    return value.map((item) => normalizeForCanonicalJson(item));
  }
  if (typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(value as Record<string, unknown>).sort();
    for (const key of keys) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        sorted[key] = normalizeForCanonicalJson(v);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(normalizeForCanonicalJson(value));
}

export function extractLedgerBody(entry: LedgerEntry): LedgerEntryBody {
  const { prevHash: _prev, entryHash: _hash, ...body } = entry;
  return body;
}

export function computeEntryHash(prevHash: string, body: LedgerEntryBody): string {
  return createHash('sha256')
    .update(`${prevHash}\n${canonicalizeJson(body)}`, 'utf8')
    .digest('hex');
}

export function verifyLedgerEntries(entries: readonly LedgerEntry[]): LedgerVerificationResult {
  const anomalies: LedgerAnomaly[] = [];
  let expectedPrevHash = GENESIS_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const line = i + 1;

    if (entry.seq !== i) {
      anomalies.push({
        line,
        seq: entry.seq,
        code: 'SEQUENCE_GAP',
        message: `Expected sequence ${i}, found ${entry.seq}`,
      });
    }

    if (i === 0 && entry.prevHash !== GENESIS_HASH) {
      anomalies.push({
        line,
        seq: entry.seq,
        code: 'INVALID_GENESIS',
        message: `Genesis entry prevHash must be ${GENESIS_HASH}, found ${entry.prevHash}`,
      });
    } else if (i > 0 && entry.prevHash !== expectedPrevHash) {
      anomalies.push({
        line,
        seq: entry.seq,
        code: 'BROKEN_CHAIN',
        message: `prevHash mismatch at seq ${entry.seq}: expected ${expectedPrevHash}, found ${entry.prevHash}`,
      });
    }

    const recomputed = computeEntryHash(entry.prevHash, extractLedgerBody(entry));
    if (recomputed !== entry.entryHash) {
      anomalies.push({
        line,
        seq: entry.seq,
        code: 'TAMPERED_HASH',
        message: `Entry hash mismatch at seq ${entry.seq}: expected ${recomputed}, found ${entry.entryHash}`,
      });
    }

    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: anomalies.length === 0,
    entryCount: entries.length,
    headHash: entries.length > 0 ? entries[entries.length - 1]!.entryHash : GENESIS_HASH,
    anomalies,
  };
}

export function verifyLedgerJsonl(jsonlContent: string): LedgerVerificationResult {
  const lines = jsonlContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const entries: LedgerEntry[] = [];
  const parseAnomalies: LedgerAnomaly[] = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    try {
      const parsed = JSON.parse(raw) as LedgerEntry;
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        typeof parsed.seq !== 'number' ||
        typeof parsed.prevHash !== 'string' ||
        typeof parsed.entryHash !== 'string'
      ) {
        parseAnomalies.push({
          line: i + 1,
          code: 'MALFORMED_JSON',
          message: `Line ${i + 1} is missing required ledger envelope fields (seq, prevHash, entryHash)`,
        });
        continue;
      }
      entries.push(parsed);
    } catch (err) {
      parseAnomalies.push({
        line: i + 1,
        code: 'MALFORMED_JSON',
        message: `Failed to parse JSON on line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  if (parseAnomalies.length > 0) {
    const chainResult = verifyLedgerEntries(entries);
    return {
      valid: false,
      entryCount: lines.length,
      headHash: chainResult.headHash,
      anomalies: [...parseAnomalies, ...chainResult.anomalies],
    };
  }

  return verifyLedgerEntries(entries);
}

export function verifyLedgerFile(filePath: string): LedgerVerificationResult {
  if (!existsSync(filePath)) {
    return {
      valid: true,
      entryCount: 0,
      headHash: GENESIS_HASH,
      anomalies: [],
    };
  }
  const content = readFileSync(filePath, 'utf8');
  return verifyLedgerJsonl(content);
}

export function loadLedgerEntries(filePath: string): LedgerEntry[] {
  if (!existsSync(filePath)) {
    return [];
  }
  const content = readFileSync(filePath, 'utf8');
  return content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .map((line) => JSON.parse(line) as LedgerEntry);
}

export interface SpendLedgerOptions {
  filePath?: string;
  loadExisting?: boolean;
}

export class SpendLedger {
  private readonly entries: LedgerEntry[] = [];
  private readonly filePath?: string;

  constructor(options: SpendLedgerOptions = {}) {
    this.filePath = options.filePath;
    if (this.filePath && options.loadExisting !== false && existsSync(this.filePath)) {
      const loaded = loadLedgerEntries(this.filePath);
      this.entries.push(...loaded);
    }
  }

  append(input: AppendLedgerInput): LedgerEntry {
    const timestampMs = input.timestampMs ?? Date.now();
    const seq = this.entries.length;
    const prevHash = this.getHeadHash();
    const { timestampMs: _ts, ...rest } = input;

    const body: LedgerEntryBody = {
      ...rest,
      seq,
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
    };

    const entryHash = computeEntryHash(prevHash, body);
    const entry: LedgerEntry = {
      ...body,
      prevHash,
      entryHash,
    };

    this.entries.push(entry);

    if (this.filePath) {
      const dir = dirname(this.filePath);
      if (dir && !existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
      appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, 'utf8');
    }

    return entry;
  }

  getEntries(): readonly LedgerEntry[] {
    return this.entries;
  }

  getHeadHash(): string {
    return this.entries.length > 0
      ? this.entries[this.entries.length - 1]!.entryHash
      : GENESIS_HASH;
  }

  getRollingSpend(nowMs: number, query: RollingSpendQuery): SpendSummary {
    const cutoff = nowMs - query.windowMs;
    let totalUsd = 0;
    let count = 0;
    for (const entry of this.entries) {
      if (entry.verdict !== 'ALLOW' || !entry.committed) continue;
      if (entry.timestampMs < cutoff || entry.timestampMs > nowMs) continue;
      if (query.agentId && entry.agentId !== query.agentId) continue;
      if (query.chainId !== undefined && entry.chainId !== query.chainId) continue;
      if (query.merchant && entry.merchant !== query.merchant) continue;
      if (query.asset && entry.asset?.toLowerCase() !== query.asset.toLowerCase()) continue;
      totalUsd += entry.amountUsd;
      count += 1;
    }
    // Round to 6 decimal places to avoid IEEE-754 drift in USD sums.
    return {
      totalUsd: Math.round(totalUsd * 1_000_000) / 1_000_000,
      count,
    };
  }

  getSessionSpend(filter?: { agentId?: string }): SpendSummary {
    let totalUsd = 0;
    let count = 0;
    for (const entry of this.entries) {
      if (entry.verdict !== 'ALLOW' || !entry.committed) continue;
      if (filter?.agentId && entry.agentId !== filter.agentId) continue;
      totalUsd += entry.amountUsd;
      count += 1;
    }
    return {
      totalUsd: Math.round(totalUsd * 1_000_000) / 1_000_000,
      count,
    };
  }

  verify(): LedgerVerificationResult {
    return verifyLedgerEntries(this.entries);
  }
}
