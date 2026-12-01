import type { Abi } from 'viem';
import type { Erc8004AgentCard, Erc8004TrustGateConfig } from '../erc8004/types.js';
import type { DecodedCalldata } from '../evm/decoder.js';
import type { ActionKind, Address, Hex, RuleTrace, Verdict } from '../types.js';

export interface ChainPolicy {
  allow?: number[];
  deny?: number[];
}

export interface LimitsPolicy {
  perTxUsd?: number;
  hourlyUsd?: number;
  dailyUsd?: number;
  sessionUsd?: number;
  escalateAboveUsd?: number;
}

export interface EvmPolicy {
  allowedContracts?: Address[];
  deniedContracts?: Address[];
  allowedSelectors?: Hex[];
  deniedSelectors?: Hex[];
  allowedRecipients?: Address[];
  deniedRecipients?: Address[];
  allowedSpenders?: Address[];
  deniedSpenders?: Address[];
  allowUnknownSelectors?: boolean;
  blockInfiniteApproval?: boolean;
  maxApprovalAmount?: string;
  maxSlippageBps?: number;
  maxNativeValueWei?: string;
}

export interface X402Policy {
  allowedMerchants?: string[];
  deniedMerchants?: string[];
  allowedAssets?: string[];
  maxPaymentUsd?: number;
  maxValiditySeconds?: number;
  requireHttps?: boolean;
  allowLocalhostHttp?: boolean;
}

export interface EscalationPolicy {
  escalateUnknownMerchants?: boolean;
  escalateUnknownRecipients?: boolean;
  escalateAboveSlippageBps?: number;
}

export interface PolicyConfig {
  version: '1';
  name: string;
  description?: string;
  defaultAction: 'deny' | 'escalate';
  chains?: ChainPolicy;
  limits?: LimitsPolicy;
  evm?: EvmPolicy;
  x402?: X402Policy;
  erc8004?: Erc8004TrustGateConfig;
  escalation?: EscalationPolicy;
}

export interface CompiledPolicy {
  config: PolicyConfig;
  policyHash: string;
}

export interface PolicyAction {
  kind: ActionKind;
  agentId?: string;
  chainId?: number;
  amountUsd: number;
  amountAtomic?: string | bigint;
  asset?: string;
  // EVM fields
  to?: Address;
  data?: Hex;
  valueWei?: string | bigint;
  expectedFunction?: string;
  expectedSelector?: Hex;
  expectedRecipient?: Address;
  expectedAmountOut?: string | bigint;
  customAbis?: Array<{ name: string; abi: Abi }>;
  // x402 fields
  merchant?: string;
  resourceUrl?: string;
  payTo?: Address;
  validitySeconds?: number;
  // MCP fields
  toolName?: string;
  toolArgs?: Record<string, unknown>;
  // ERC-8004 identity
  agentCard?: Erc8004AgentCard;
  timestampMs?: number;
}

export interface EvaluationDecision {
  verdict: Verdict;
  reasonCodes: string[];
  traces: RuleTrace[];
  policyName: string;
  policyHash: string;
  decodedCalldata?: DecodedCalldata;
  evaluatedAt: string;
  evaluationUs: number;
  spendSnapshot: {
    hourlyUsd: number;
    dailyUsd: number;
    sessionUsd: number;
    projectedHourlyUsd: number;
    projectedDailyUsd: number;
    projectedSessionUsd: number;
  };
}
