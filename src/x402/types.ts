import type { LedgerEntry } from '../ledger/types.js';
import type { EvaluationDecision } from '../policy/types.js';
import type { Address, Hex } from '../types.js';
import { TxwardError } from '../types.js';

export interface X402PaymentRequirement {
  scheme: 'exact';
  network: string;
  chainId: number;
  maxAmountRequired: string;
  resource: string;
  description?: string;
  mimeType?: string;
  payTo: Address;
  maxTimeoutSeconds: number;
  asset: Address;
  assetSymbol?: string;
  decimals?: number;
  extra?: {
    name?: string;
    version?: string;
  };
}

export interface X402Challenge {
  x402Version: number;
  accepts: X402PaymentRequirement[];
  error?: string;
}

export interface X402PaymentPayload {
  x402Version: number;
  scheme: 'exact';
  network: string;
  chainId: number;
  payload: {
    signature: Hex;
    authorization: {
      from: Address;
      to: Address;
      value: string;
      validAfter: string;
      validBefore: string;
      nonce: Hex;
    };
    domain: {
      name: string;
      version: string;
      chainId: number;
      verifyingContract: Address;
    };
  };
}

export interface X402SettlementReceipt {
  success: boolean;
  transactionHash?: Hex;
  network: string;
  chainId: number;
  payer: Address;
  payTo: Address;
  amount: string;
  asset: Address;
  nonce: Hex;
  settledAt: string;
  error?: string;
}

export class TxwardBlockedError extends TxwardError {
  readonly verdict: 'DENY' | 'ESCALATE';
  readonly decision: EvaluationDecision;
  readonly ledgerEntry?: LedgerEntry;
  readonly challenge?: X402Challenge;

  constructor(params: {
    verdict: 'DENY' | 'ESCALATE';
    decision: EvaluationDecision;
    ledgerEntry?: LedgerEntry;
    challenge?: X402Challenge;
    message?: string;
  }) {
    const reasons = params.decision.reasonCodes.join(', ') || params.verdict;
    super(
      params.verdict === 'DENY' ? 'TXWARD_POLICY_DENIED' : 'TXWARD_ESCALATION_REQUIRED',
      params.message ?? `txward blocked action (${params.verdict}): ${reasons}`,
    );
    this.name = 'TxwardBlockedError';
    this.verdict = params.verdict;
    this.decision = params.decision;
    this.ledgerEntry = params.ledgerEntry;
    this.challenge = params.challenge;
  }
}
