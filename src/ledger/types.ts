import type { ActionKind, Address, Hex, Verdict } from '../types.js';

export const GENESIS_HASH = '0'.repeat(64);

export interface LedgerEntryBody {
  seq: number;
  timestamp: string;
  timestampMs: number;
  actionType: ActionKind;
  verdict: Verdict;
  committed: boolean;
  amountUsd: number;
  amountAtomic?: string;
  asset?: string;
  chainId?: number;
  target?: Address;
  recipient?: Address;
  selector?: Hex;
  merchant?: string;
  agentId?: string;
  toolName?: string;
  policyHash: string;
  reasonCodes: string[];
  actionSnapshot?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface LedgerEntry extends LedgerEntryBody {
  prevHash: string;
  entryHash: string;
}

export type AppendLedgerInput = Omit<LedgerEntryBody, 'seq' | 'timestamp' | 'timestampMs'> & {
  timestampMs?: number;
};

export type LedgerAnomalyCode =
  | 'MALFORMED_JSON'
  | 'INVALID_GENESIS'
  | 'SEQUENCE_GAP'
  | 'BROKEN_CHAIN'
  | 'TAMPERED_HASH';

export interface LedgerAnomaly {
  line: number;
  seq?: number;
  code: LedgerAnomalyCode;
  message: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  entryCount: number;
  headHash: string;
  anomalies: LedgerAnomaly[];
}

export interface RollingSpendQuery {
  windowMs: number;
  agentId?: string;
  chainId?: number;
  merchant?: string;
  asset?: string;
}

export interface SpendSummary {
  totalUsd: number;
  count: number;
}
