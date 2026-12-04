import type { PrivateKeyAccount } from 'viem/accounts';
import { privateKeyToAccount } from 'viem/accounts';
import type { Erc8004AgentCard } from '../erc8004/types.js';
import { signTransferWithAuthorization } from '../evm/eip3009.js';
import type { LedgerEntry } from '../ledger/types.js';
import type { PolicyFirewall } from '../policy/evaluator.js';
import { extractMerchantHost } from '../policy/evaluator.js';
import type { EvaluationDecision, PolicyAction } from '../policy/types.js';
import type { Hex } from '../types.js';
import { TxwardError } from '../types.js';
import {
  atomicAmountToUsd,
  decodeX402ReceiptHeader,
  encodeX402PaymentHeader,
  parseX402ChallengeFromResponse,
  resolveAssetIdentifier,
} from './protocol.js';
import type {
  X402Challenge,
  X402PaymentPayload,
  X402PaymentRequirement,
  X402SettlementReceipt,
} from './types.js';
import { TxwardBlockedError } from './types.js';

export interface ProtectedFetchDecisionEvent {
  url: string;
  requirement: X402PaymentRequirement;
  decision: EvaluationDecision;
  ledgerEntry: LedgerEntry;
  receipt?: X402SettlementReceipt;
}

export interface ProtectedFetchOptions {
  firewall: PolicyFirewall;
  account?: PrivateKeyAccount;
  privateKey?: Hex;
  agentCard?: Erc8004AgentCard;
  fetchImpl?: typeof fetch;
  assetUsdPrices?: Record<string, number>;
  selectRequirement?: (challenge: X402Challenge) => X402PaymentRequirement | undefined;
  onEscalate?: (
    decision: EvaluationDecision,
    requirement: X402PaymentRequirement,
  ) => Promise<boolean> | boolean;
  onDecision?: (event: ProtectedFetchDecisionEvent) => void;
  clock?: () => number;
}

function resolveRequestUrl(input: Parameters<typeof fetch>[0]): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

export function createProtectedFetch(options: ProtectedFetchOptions): typeof fetch {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const account =
    options.account ??
    (options.privateKey ? privateKeyToAccount(options.privateKey) : undefined);

  if (!account) {
    throw new TxwardError(
      'X402_MISSING_SIGNER',
      'createProtectedFetch requires an account or privateKey for EIP-3009 payment signing',
    );
  }

  return async function protectedFetch(
    input: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ): Promise<Response> {
    const url = resolveRequestUrl(input);
    const initialRes = await fetchFn(input, init);
    if (initialRes.status !== 402) {
      return initialRes;
    }

    const challenge = await parseX402ChallengeFromResponse(initialRes);
    const requirement = options.selectRequirement
      ? options.selectRequirement(challenge)
      : challenge.accepts.find((r) => r.scheme === 'exact');

    if (!requirement) {
      throw new TxwardError(
        'X402_NO_SUPPORTED_REQUIREMENT',
        'No supported exact payment requirement found in HTTP 402 challenge',
      );
    }

    const nowMs = options.clock ? options.clock() : Date.now();
    const nowSec = BigInt(Math.floor(nowMs / 1000));
    const amountAtomic = BigInt(requirement.maxAmountRequired);
    const amountUsd = atomicAmountToUsd(amountAtomic, requirement, options.assetUsdPrices);
    const { symbol: assetSymbol } = resolveAssetIdentifier(requirement);
    const resourceUrl = requirement.resource || url;
    const merchant = extractMerchantHost(url);
    const effectiveCard = options.agentCard ?? options.firewall.defaultAgentCard;

    const action: PolicyAction = {
      kind: 'x402_payment',
      ...(effectiveCard?.agentId ? { agentId: effectiveCard.agentId } : {}),
      chainId: requirement.chainId,
      amountUsd,
      amountAtomic: amountAtomic.toString(),
      asset: assetSymbol,
      merchant,
      resourceUrl,
      payTo: requirement.payTo,
      validitySeconds: requirement.maxTimeoutSeconds,
      ...(effectiveCard ? { agentCard: effectiveCard } : {}),
      timestampMs: nowMs,
    };

    const decision = await options.firewall.evaluate(action, nowMs);

    if (decision.verdict === 'DENY') {
      const ledgerEntry = options.firewall.ledger.append({
        timestampMs: nowMs,
        actionType: 'x402_payment',
        verdict: 'DENY',
        committed: false,
        amountUsd,
        amountAtomic: amountAtomic.toString(),
        asset: assetSymbol,
        chainId: requirement.chainId,
        recipient: requirement.payTo,
        merchant,
        ...(effectiveCard?.agentId ? { agentId: effectiveCard.agentId } : {}),
        policyHash: options.firewall.policy.policyHash,
        reasonCodes: decision.reasonCodes,
        actionSnapshot: { ...action },
        metadata: { resourceUrl, blockedBeforeSigning: true },
      });
      options.onDecision?.({ url, requirement, decision, ledgerEntry });
      throw new TxwardBlockedError({
        verdict: 'DENY',
        decision,
        ledgerEntry,
        challenge,
      });
    }

    let escalationApproved = false;
    if (decision.verdict === 'ESCALATE') {
      escalationApproved = options.onEscalate
        ? Boolean(await options.onEscalate(decision, requirement))
        : false;
      if (!escalationApproved) {
        const ledgerEntry = options.firewall.ledger.append({
          timestampMs: nowMs,
          actionType: 'x402_payment',
          verdict: 'ESCALATE',
          committed: false,
          amountUsd,
          amountAtomic: amountAtomic.toString(),
          asset: assetSymbol,
          chainId: requirement.chainId,
          recipient: requirement.payTo,
          merchant,
          ...(effectiveCard?.agentId ? { agentId: effectiveCard.agentId } : {}),
          policyHash: options.firewall.policy.policyHash,
          reasonCodes: decision.reasonCodes,
          actionSnapshot: { ...action },
          metadata: { resourceUrl, escalationApproved: false, blockedBeforeSigning: true },
        });
        options.onDecision?.({ url, requirement, decision, ledgerEntry });
        throw new TxwardBlockedError({
          verdict: 'ESCALATE',
          decision,
          ledgerEntry,
          challenge,
        });
      }
    }

    // Policy allowed (or escalation explicitly approved): sign real EIP-3009 authorization.
    const validAfter = nowSec > 10n ? nowSec - 10n : 0n;
    const validBefore = nowSec + BigInt(requirement.maxTimeoutSeconds);
    const domain = {
      name: requirement.extra?.name ?? 'USD Coin',
      version: requirement.extra?.version ?? '2',
      chainId: requirement.chainId,
      verifyingContract: requirement.asset,
    };

    const signed = await signTransferWithAuthorization({
      account,
      domain,
      to: requirement.payTo,
      value: amountAtomic,
      validAfter,
      validBefore,
    });

    const paymentPayload: X402PaymentPayload = {
      x402Version: challenge.x402Version,
      scheme: 'exact',
      network: requirement.network,
      chainId: requirement.chainId,
      payload: {
        signature: signed.signature,
        authorization: {
          from: signed.authorization.from,
          to: signed.authorization.to,
          value: signed.authorization.value.toString(),
          validAfter: signed.authorization.validAfter.toString(),
          validBefore: signed.authorization.validBefore.toString(),
          nonce: signed.authorization.nonce,
        },
        domain: signed.domain,
      },
    };

    const headers = new Headers(init?.headers);
    headers.set('X-PAYMENT', encodeX402PaymentHeader(paymentPayload));
    if (effectiveCard?.agentId) {
      headers.set('X-ERC8004-AGENT-ID', effectiveCard.agentId);
    }

    const paidRes = await fetchFn(input, {
      ...init,
      headers,
    });

    let receipt: X402SettlementReceipt | undefined;
    const receiptHeader = paidRes.headers.get('x-payment-response');
    if (receiptHeader) {
      try {
        receipt = decodeX402ReceiptHeader(receiptHeader);
      } catch {
        // Ignore malformed optional receipt header; HTTP status still governs commitment.
      }
    }

    const committed = paidRes.ok && (receipt ? receipt.success : true);
    const ledgerEntry = options.firewall.ledger.append({
      timestampMs: nowMs,
      actionType: 'x402_payment',
      verdict: 'ALLOW',
      committed,
      amountUsd,
      amountAtomic: amountAtomic.toString(),
      asset: assetSymbol,
      chainId: requirement.chainId,
      recipient: requirement.payTo,
      merchant,
      ...(effectiveCard?.agentId ? { agentId: effectiveCard.agentId } : {}),
      policyHash: options.firewall.policy.policyHash,
      reasonCodes: escalationApproved
        ? [...decision.reasonCodes, 'ESCALATION_APPROVED']
        : decision.reasonCodes,
      actionSnapshot: { ...action },
      metadata: {
        resourceUrl,
        authorizationDigest: signed.digest,
        nonce: signed.authorization.nonce,
        httpStatus: paidRes.status,
        ...(receipt?.transactionHash ? { transactionHash: receipt.transactionHash } : {}),
      },
    });

    options.onDecision?.({
      url,
      requirement,
      decision,
      ledgerEntry,
      ...(receipt ? { receipt } : {}),
    });

    return paidRes;
  };
}
