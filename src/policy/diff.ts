import type { Erc8004AgentCard } from '../erc8004/types.js';
import type { LedgerEntry } from '../ledger/types.js';
import { SpendLedger } from '../ledger/store.js';
import type { Verdict } from '../types.js';
import { PolicyFirewall } from './evaluator.js';
import type { CompiledPolicy, PolicyAction } from './types.js';

export interface PolicyDiffChange {
  index: number;
  actionKind: string;
  label: string;
  amountUsd: number;
  baseVerdict: Verdict;
  candidateVerdict: Verdict;
  baseReasonCodes: string[];
  candidateReasonCodes: string[];
}

export interface PolicyDiffReport {
  basePolicy: { name: string; policyHash: string };
  candidatePolicy: { name: string; policyHash: string };
  summary: {
    total: number;
    unchanged: number;
    newlyDenied: number;
    newlyAllowed: number;
    newlyEscalated: number;
    otherChanges: number;
    baseCounts: Record<Verdict, number>;
    candidateCounts: Record<Verdict, number>;
  };
  changes: PolicyDiffChange[];
}

export function isLedgerEntry(item: PolicyAction | LedgerEntry): item is LedgerEntry {
  return (
    typeof item === 'object' &&
    item !== null &&
    'entryHash' in item &&
    'prevHash' in item &&
    'seq' in item
  );
}

export function ledgerEntryToPolicyAction(entry: LedgerEntry): PolicyAction {
  if (entry.actionSnapshot && typeof entry.actionSnapshot === 'object') {
    const snap = entry.actionSnapshot as unknown as PolicyAction;
    return {
      ...snap,
      timestampMs: snap.timestampMs ?? entry.timestampMs,
    };
  }
  return {
    kind: entry.actionType,
    amountUsd: entry.amountUsd,
    ...(entry.amountAtomic ? { amountAtomic: entry.amountAtomic } : {}),
    ...(entry.asset ? { asset: entry.asset } : {}),
    ...(entry.chainId !== undefined ? { chainId: entry.chainId } : {}),
    ...(entry.target ? { to: entry.target } : {}),
    ...(entry.recipient ? { payTo: entry.recipient } : {}),
    ...(entry.merchant ? { merchant: entry.merchant } : {}),
    ...(entry.agentId ? { agentId: entry.agentId } : {}),
    ...(entry.toolName ? { toolName: entry.toolName } : {}),
    timestampMs: entry.timestampMs,
  };
}

function summarizeActionLabel(action: PolicyAction): string {
  if (action.kind === 'x402_payment') {
    return `x402:${action.merchant ?? action.resourceUrl ?? 'unknown'}`;
  }
  if (action.kind === 'mcp_tool') {
    return `mcp:${action.toolName ?? 'tool'}`;
  }
  return `evm:${action.to ?? 'native'}${action.data && action.data.length >= 10 ? `:${action.data.slice(0, 10)}` : ''}`;
}

export interface DiffPoliciesOptions {
  defaultAgentCard?: Erc8004AgentCard;
  scopeSpendByAgent?: boolean;
}

export async function diffPolicies(
  basePolicy: CompiledPolicy,
  candidatePolicy: CompiledPolicy,
  corpus: ReadonlyArray<PolicyAction | LedgerEntry>,
  options: DiffPoliciesOptions = {},
): Promise<PolicyDiffReport> {
  const baseFirewall = new PolicyFirewall({
    policy: basePolicy,
    ledger: new SpendLedger(),
    ...(options.defaultAgentCard ? { defaultAgentCard: options.defaultAgentCard } : {}),
    ...(options.scopeSpendByAgent !== undefined
      ? { scopeSpendByAgent: options.scopeSpendByAgent }
      : {}),
  });

  const candidateFirewall = new PolicyFirewall({
    policy: candidatePolicy,
    ledger: new SpendLedger(),
    ...(options.defaultAgentCard ? { defaultAgentCard: options.defaultAgentCard } : {}),
    ...(options.scopeSpendByAgent !== undefined
      ? { scopeSpendByAgent: options.scopeSpendByAgent }
      : {}),
  });

  const baseCounts: Record<Verdict, number> = { ALLOW: 0, DENY: 0, ESCALATE: 0 };
  const candidateCounts: Record<Verdict, number> = { ALLOW: 0, DENY: 0, ESCALATE: 0 };
  const changes: PolicyDiffChange[] = [];

  let unchanged = 0;
  let newlyDenied = 0;
  let newlyAllowed = 0;
  let newlyEscalated = 0;
  let otherChanges = 0;

  for (let i = 0; i < corpus.length; i++) {
    const raw = corpus[i]!;
    const action = isLedgerEntry(raw) ? ledgerEntryToPolicyAction(raw) : raw;

    const [{ decision: baseDec }, { decision: candDec }] = await Promise.all([
      baseFirewall.evaluateAndRecord(action, { commitOnAllow: true }),
      candidateFirewall.evaluateAndRecord(action, { commitOnAllow: true }),
    ]);

    baseCounts[baseDec.verdict] += 1;
    candidateCounts[candDec.verdict] += 1;

    if (baseDec.verdict === candDec.verdict) {
      unchanged += 1;
    } else {
      if (candDec.verdict === 'DENY') newlyDenied += 1;
      else if (candDec.verdict === 'ALLOW') newlyAllowed += 1;
      else if (candDec.verdict === 'ESCALATE') newlyEscalated += 1;
      else otherChanges += 1;

      changes.push({
        index: i,
        actionKind: action.kind,
        label: summarizeActionLabel(action),
        amountUsd: action.amountUsd,
        baseVerdict: baseDec.verdict,
        candidateVerdict: candDec.verdict,
        baseReasonCodes: baseDec.reasonCodes,
        candidateReasonCodes: candDec.reasonCodes,
      });
    }
  }

  return {
    basePolicy: { name: basePolicy.config.name, policyHash: basePolicy.policyHash },
    candidatePolicy: {
      name: candidatePolicy.config.name,
      policyHash: candidatePolicy.policyHash,
    },
    summary: {
      total: corpus.length,
      unchanged,
      newlyDenied,
      newlyAllowed,
      newlyEscalated,
      otherChanges,
      baseCounts,
      candidateCounts,
    },
    changes,
  };
}
