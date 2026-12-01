import { performance } from 'node:perf_hooks';
import type { Erc8004AgentCard } from '../erc8004/types.js';
import { verifyAgentCard } from '../erc8004/validator.js';
import type { DecodedCalldata } from '../evm/decoder.js';
import { decodeCalldata } from '../evm/decoder.js';
import type { LedgerEntry } from '../ledger/types.js';
import { SpendLedger } from '../ledger/store.js';
import type { Address, RuleTrace, Verdict } from '../types.js';
import { normalizeAddress } from '../types.js';
import type { CompiledPolicy, EvaluationDecision, PolicyAction } from './types.js';

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

export function extractMerchantHost(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (trimmed.includes('://')) {
    try {
      return new URL(trimmed).hostname.toLowerCase();
    } catch {
      return trimmed;
    }
  }
  // Strip optional port (e.g. 127.0.0.1:8402 -> 127.0.0.1)
  return trimmed.split(':')[0] ?? trimmed;
}

export function matchesMerchantPattern(host: string, pattern: string): boolean {
  const normalizedHost = extractMerchantHost(host);
  const normalizedPattern = pattern.trim().toLowerCase();
  if (normalizedPattern === '*') return true;
  if (normalizedPattern.startsWith('*.')) {
    const suffix = normalizedPattern.slice(1); // ".example.com"
    return (
      normalizedHost.endsWith(suffix) &&
      normalizedHost.length > suffix.length
    );
  }
  return normalizedHost === extractMerchantHost(normalizedPattern);
}

function isLocalhostHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]';
}

function serializeActionSnapshot(action: PolicyAction): Record<string, unknown> {
  const snapshot: Record<string, unknown> = {
    kind: action.kind,
    amountUsd: action.amountUsd,
  };
  if (action.agentId !== undefined) snapshot.agentId = action.agentId;
  if (action.chainId !== undefined) snapshot.chainId = action.chainId;
  if (action.amountAtomic !== undefined) snapshot.amountAtomic = String(action.amountAtomic);
  if (action.asset !== undefined) snapshot.asset = action.asset;
  if (action.to !== undefined) snapshot.to = action.to;
  if (action.data !== undefined) snapshot.data = action.data;
  if (action.valueWei !== undefined) snapshot.valueWei = String(action.valueWei);
  if (action.expectedFunction !== undefined) snapshot.expectedFunction = action.expectedFunction;
  if (action.expectedSelector !== undefined) snapshot.expectedSelector = action.expectedSelector;
  if (action.expectedRecipient !== undefined) snapshot.expectedRecipient = action.expectedRecipient;
  if (action.expectedAmountOut !== undefined) {
    snapshot.expectedAmountOut = String(action.expectedAmountOut);
  }
  if (action.merchant !== undefined) snapshot.merchant = action.merchant;
  if (action.resourceUrl !== undefined) snapshot.resourceUrl = action.resourceUrl;
  if (action.payTo !== undefined) snapshot.payTo = action.payTo;
  if (action.validitySeconds !== undefined) snapshot.validitySeconds = action.validitySeconds;
  if (action.toolName !== undefined) snapshot.toolName = action.toolName;
  if (action.agentCard !== undefined) snapshot.agentCard = action.agentCard;
  if (action.timestampMs !== undefined) snapshot.timestampMs = action.timestampMs;
  return snapshot;
}

export interface EvaluatePolicyOptions {
  ledger?: SpendLedger;
  defaultAgentCard?: Erc8004AgentCard;
  nowMs?: number;
  scopeSpendByAgent?: boolean;
}

export async function evaluatePolicy(
  action: PolicyAction,
  policy: CompiledPolicy,
  options: EvaluatePolicyOptions = {},
): Promise<EvaluationDecision> {
  const start = performance.now();
  const nowMs = action.timestampMs ?? options.nowMs ?? Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  const traces: RuleTrace[] = [];
  const cfg = policy.config;

  // 1. Chain checks
  if (action.chainId !== undefined && cfg.chains) {
    if (cfg.chains.deny && cfg.chains.deny.includes(action.chainId)) {
      traces.push({
        ruleId: 'chains.deny',
        category: 'chain',
        status: 'DENY',
        reasonCode: 'CHAIN_DENIED',
        message: `Chain ID ${action.chainId} is explicitly denied by policy`,
        observed: action.chainId,
      });
    } else if (
      cfg.chains.allow &&
      cfg.chains.allow.length > 0 &&
      !cfg.chains.allow.includes(action.chainId)
    ) {
      traces.push({
        ruleId: 'chains.allow',
        category: 'chain',
        status: 'DENY',
        reasonCode: 'CHAIN_NOT_ALLOWED',
        message: `Chain ID ${action.chainId} is not in allowed chains [${cfg.chains.allow.join(', ')}]`,
        observed: action.chainId,
      });
    } else {
      traces.push({
        ruleId: 'chains.check',
        category: 'chain',
        status: 'PASS',
        reasonCode: 'CHAIN_ALLOWED',
        message: `Chain ID ${action.chainId} is permitted`,
        observed: action.chainId,
      });
    }
  }

  // 2. Spend limits & rolling windows
  const spendAgentFilter =
    options.scopeSpendByAgent && action.agentId ? { agentId: action.agentId } : {};
  const hourly = options.ledger
    ? options.ledger.getRollingSpend(nowMs, { windowMs: HOUR_MS, ...spendAgentFilter })
    : { totalUsd: 0, count: 0 };
  const daily = options.ledger
    ? options.ledger.getRollingSpend(nowMs, { windowMs: DAY_MS, ...spendAgentFilter })
    : { totalUsd: 0, count: 0 };
  const session = options.ledger
    ? options.ledger.getSessionSpend(spendAgentFilter)
    : { totalUsd: 0, count: 0 };

  const roundUsd = (n: number) => Math.round(n * 1_000_000) / 1_000_000;
  const projectedHourlyUsd = roundUsd(hourly.totalUsd + action.amountUsd);
  const projectedDailyUsd = roundUsd(daily.totalUsd + action.amountUsd);
  const projectedSessionUsd = roundUsd(session.totalUsd + action.amountUsd);

  if (cfg.limits) {
    if (cfg.limits.perTxUsd !== undefined) {
      if (action.amountUsd > cfg.limits.perTxUsd) {
        traces.push({
          ruleId: 'limits.perTxUsd',
          category: 'limit',
          status: 'DENY',
          reasonCode: 'LIMIT_PER_TX_EXCEEDED',
          message: `Transaction amount $${action.amountUsd} exceeds per-tx cap $${cfg.limits.perTxUsd}`,
          observed: action.amountUsd,
          limit: cfg.limits.perTxUsd,
        });
      } else {
        traces.push({
          ruleId: 'limits.perTxUsd',
          category: 'limit',
          status: 'PASS',
          reasonCode: 'LIMIT_PER_TX_OK',
          message: `Transaction amount $${action.amountUsd} is within per-tx cap $${cfg.limits.perTxUsd}`,
          observed: action.amountUsd,
          limit: cfg.limits.perTxUsd,
        });
      }
    }

    if (cfg.limits.hourlyUsd !== undefined) {
      if (projectedHourlyUsd > cfg.limits.hourlyUsd) {
        traces.push({
          ruleId: 'limits.hourlyUsd',
          category: 'limit',
          status: 'DENY',
          reasonCode: 'LIMIT_HOURLY_EXCEEDED',
          message: `Projected 1h spend $${projectedHourlyUsd} exceeds hourly cap $${cfg.limits.hourlyUsd}`,
          observed: projectedHourlyUsd,
          limit: cfg.limits.hourlyUsd,
        });
      } else {
        traces.push({
          ruleId: 'limits.hourlyUsd',
          category: 'limit',
          status: 'PASS',
          reasonCode: 'LIMIT_HOURLY_OK',
          message: `Projected 1h spend $${projectedHourlyUsd} is within hourly cap $${cfg.limits.hourlyUsd}`,
          observed: projectedHourlyUsd,
          limit: cfg.limits.hourlyUsd,
        });
      }
    }

    if (cfg.limits.dailyUsd !== undefined) {
      if (projectedDailyUsd > cfg.limits.dailyUsd) {
        traces.push({
          ruleId: 'limits.dailyUsd',
          category: 'limit',
          status: 'DENY',
          reasonCode: 'LIMIT_DAILY_EXCEEDED',
          message: `Projected 24h spend $${projectedDailyUsd} exceeds daily cap $${cfg.limits.dailyUsd}`,
          observed: projectedDailyUsd,
          limit: cfg.limits.dailyUsd,
        });
      } else {
        traces.push({
          ruleId: 'limits.dailyUsd',
          category: 'limit',
          status: 'PASS',
          reasonCode: 'LIMIT_DAILY_OK',
          message: `Projected 24h spend $${projectedDailyUsd} is within daily cap $${cfg.limits.dailyUsd}`,
          observed: projectedDailyUsd,
          limit: cfg.limits.dailyUsd,
        });
      }
    }

    if (cfg.limits.sessionUsd !== undefined) {
      if (projectedSessionUsd > cfg.limits.sessionUsd) {
        traces.push({
          ruleId: 'limits.sessionUsd',
          category: 'limit',
          status: 'DENY',
          reasonCode: 'LIMIT_SESSION_EXCEEDED',
          message: `Projected session spend $${projectedSessionUsd} exceeds session cap $${cfg.limits.sessionUsd}`,
          observed: projectedSessionUsd,
          limit: cfg.limits.sessionUsd,
        });
      } else {
        traces.push({
          ruleId: 'limits.sessionUsd',
          category: 'limit',
          status: 'PASS',
          reasonCode: 'LIMIT_SESSION_OK',
          message: `Projected session spend $${projectedSessionUsd} is within session cap $${cfg.limits.sessionUsd}`,
          observed: projectedSessionUsd,
          limit: cfg.limits.sessionUsd,
        });
      }
    }

    if (
      cfg.limits.escalateAboveUsd !== undefined &&
      action.amountUsd > cfg.limits.escalateAboveUsd
    ) {
      traces.push({
        ruleId: 'limits.escalateAboveUsd',
        category: 'escalation',
        status: 'ESCALATE',
        reasonCode: 'ESCALATE_AMOUNT_THRESHOLD',
        message: `Amount $${action.amountUsd} exceeds human-escalation threshold $${cfg.limits.escalateAboveUsd}`,
        observed: action.amountUsd,
        limit: cfg.limits.escalateAboveUsd,
      });
    }
  }

  // 3. EVM calldata & contract invariants
  let decodedCalldata: DecodedCalldata | undefined;
  const hasEvmPayload =
    action.kind === 'evm_tx' || action.data !== undefined || action.to !== undefined;

  if (hasEvmPayload) {
    const evmCfg = cfg.evm ?? {
      allowUnknownSelectors: false,
      blockInfiniteApproval: true,
    };

    if (action.to) {
      const target = normalizeAddress(action.to);
      if (evmCfg.deniedContracts?.includes(target)) {
        traces.push({
          ruleId: 'evm.deniedContracts',
          category: 'evm',
          status: 'DENY',
          reasonCode: 'EVM_CONTRACT_DENIED',
          message: `Target contract ${target} is explicitly denied`,
          observed: target,
        });
      } else if (
        evmCfg.allowedContracts &&
        evmCfg.allowedContracts.length > 0 &&
        !evmCfg.allowedContracts.includes(target)
      ) {
        traces.push({
          ruleId: 'evm.allowedContracts',
          category: 'evm',
          status: 'DENY',
          reasonCode: 'EVM_CONTRACT_NOT_ALLOWED',
          message: `Target contract ${target} is not in allowedContracts`,
          observed: target,
        });
      } else {
        traces.push({
          ruleId: 'evm.targetContract',
          category: 'evm',
          status: 'PASS',
          reasonCode: 'EVM_CONTRACT_ALLOWED',
          message: `Target contract ${target} is permitted`,
          observed: target,
        });
      }
    }

    if (evmCfg.maxNativeValueWei !== undefined && action.valueWei !== undefined) {
      const valueBig = BigInt(action.valueWei);
      const maxWei = BigInt(evmCfg.maxNativeValueWei);
      if (valueBig > maxWei) {
        traces.push({
          ruleId: 'evm.maxNativeValueWei',
          category: 'evm',
          status: 'DENY',
          reasonCode: 'EVM_NATIVE_VALUE_EXCEEDED',
          message: `Native value ${valueBig.toString()} wei exceeds limit ${maxWei.toString()} wei`,
          observed: valueBig.toString(),
          limit: maxWei.toString(),
        });
      }
    }

    if (action.data !== undefined) {
      decodedCalldata = decodeCalldata(action.data, {
        ...(action.customAbis ? { customAbis: action.customAbis } : {}),
        ...(action.expectedFunction ? { expectedFunction: action.expectedFunction } : {}),
        ...(action.expectedSelector ? { expectedSelector: action.expectedSelector } : {}),
        ...(action.expectedRecipient ? { expectedRecipient: action.expectedRecipient } : {}),
        ...(action.expectedAmountOut !== undefined
          ? { expectedAmountOut: BigInt(action.expectedAmountOut) }
          : {}),
      });

      if (decodedCalldata.status === 'malformed') {
        traces.push({
          ruleId: 'evm.calldata.decode',
          category: 'evm',
          status: 'DENY',
          reasonCode: 'EVM_MALFORMED_CALLDATA',
          message:
            decodedCalldata.findings[0]?.message ?? 'Calldata failed strict ABI decoding',
        });
      }

      for (const finding of decodedCalldata.findings) {
        if (finding.code === 'EVM_SELECTOR_SPOOFING') {
          traces.push({
            ruleId: 'evm.calldata.selectorSpoofing',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_SELECTOR_SPOOFING',
            message: finding.message,
          });
        } else if (finding.code === 'EVM_RECIPIENT_SPOOFING') {
          traces.push({
            ruleId: 'evm.calldata.recipientSpoofing',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_RECIPIENT_SPOOFING',
            message: finding.message,
          });
        }
      }

      if (decodedCalldata.status === 'unknown_selector') {
        if (!evmCfg.allowUnknownSelectors) {
          traces.push({
            ruleId: 'evm.allowUnknownSelectors',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_UNKNOWN_SELECTOR',
            message: `Selector ${decodedCalldata.selector ?? 'unknown'} is unrecognized and allowUnknownSelectors=false`,
            observed: decodedCalldata.selector ?? 'unknown',
          });
        }
      }

      if (decodedCalldata.selector) {
        const selector = decodedCalldata.selector;
        if (evmCfg.deniedSelectors?.includes(selector)) {
          traces.push({
            ruleId: 'evm.deniedSelectors',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_SELECTOR_DENIED',
            message: `Function selector ${selector} is explicitly denied`,
            observed: selector,
          });
        } else if (
          evmCfg.allowedSelectors &&
          evmCfg.allowedSelectors.length > 0 &&
          !evmCfg.allowedSelectors.includes(selector)
        ) {
          traces.push({
            ruleId: 'evm.allowedSelectors',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_SELECTOR_NOT_ALLOWED',
            message: `Function selector ${selector} (${decodedCalldata.functionName ?? 'unknown'}) is not in allowedSelectors`,
            observed: selector,
          });
        } else if (decodedCalldata.status === 'decoded') {
          traces.push({
            ruleId: 'evm.selector',
            category: 'evm',
            status: 'PASS',
            reasonCode: 'EVM_SELECTOR_ALLOWED',
            message: `Decoded function ${decodedCalldata.functionName} (${selector}) is permitted`,
            observed: selector,
          });
        }
      }

      if (decodedCalldata.approval) {
        const { spender, amount, isInfinite } = decodedCalldata.approval;
        if (isInfinite && evmCfg.blockInfiniteApproval !== false) {
          traces.push({
            ruleId: 'evm.blockInfiniteApproval',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_INFINITE_APPROVAL',
            message: `Blocked infinite ERC-20 approval (${amount.toString()}) for spender ${spender}`,
            observed: amount.toString(),
          });
        }
        if (evmCfg.maxApprovalAmount !== undefined) {
          const maxAllowance = BigInt(evmCfg.maxApprovalAmount);
          if (amount > maxAllowance) {
            traces.push({
              ruleId: 'evm.maxApprovalAmount',
              category: 'evm',
              status: 'DENY',
              reasonCode: 'EVM_APPROVAL_EXCEEDS_MAX',
              message: `Approval amount ${amount.toString()} exceeds maxApprovalAmount ${maxAllowance.toString()}`,
              observed: amount.toString(),
              limit: maxAllowance.toString(),
            });
          }
        }
        if (evmCfg.deniedSpenders?.includes(spender)) {
          traces.push({
            ruleId: 'evm.deniedSpenders',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_SPENDER_DENIED',
            message: `Spender ${spender} is explicitly denied`,
            observed: spender,
          });
        } else if (
          evmCfg.allowedSpenders &&
          evmCfg.allowedSpenders.length > 0 &&
          !evmCfg.allowedSpenders.includes(spender)
        ) {
          traces.push({
            ruleId: 'evm.allowedSpenders',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_SPENDER_NOT_ALLOWED',
            message: `Spender ${spender} is not in allowedSpenders`,
            observed: spender,
          });
        }
      }

      if (decodedCalldata.swap && decodedCalldata.swap.computedSlippageBps !== undefined) {
        const bps = decodedCalldata.swap.computedSlippageBps;
        if (evmCfg.maxSlippageBps !== undefined && bps > evmCfg.maxSlippageBps) {
          traces.push({
            ruleId: 'evm.maxSlippageBps',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_EXCESSIVE_SLIPPAGE',
            message: `Computed swap slippage ${bps} bps exceeds ceiling ${evmCfg.maxSlippageBps} bps`,
            observed: bps,
            limit: evmCfg.maxSlippageBps,
          });
        } else if (
          cfg.escalation?.escalateAboveSlippageBps !== undefined &&
          bps > cfg.escalation.escalateAboveSlippageBps
        ) {
          traces.push({
            ruleId: 'escalation.escalateAboveSlippageBps',
            category: 'escalation',
            status: 'ESCALATE',
            reasonCode: 'ESCALATE_SLIPPAGE_THRESHOLD',
            message: `Computed swap slippage ${bps} bps exceeds escalation threshold ${cfg.escalation.escalateAboveSlippageBps} bps`,
            observed: bps,
            limit: cfg.escalation.escalateAboveSlippageBps,
          });
        } else if (evmCfg.maxSlippageBps !== undefined) {
          traces.push({
            ruleId: 'evm.maxSlippageBps',
            category: 'evm',
            status: 'PASS',
            reasonCode: 'EVM_SLIPPAGE_OK',
            message: `Swap slippage ${bps} bps is within limit ${evmCfg.maxSlippageBps} bps`,
            observed: bps,
            limit: evmCfg.maxSlippageBps,
          });
        }
      }
    }

    // Recipient checks (applies to decoded transfer/swap recipient or explicit payTo)
    const recipient: Address | undefined =
      decodedCalldata?.recipient ??
      (action.payTo ? normalizeAddress(action.payTo) : undefined) ??
      (decodedCalldata?.status === 'native_transfer' && action.to
        ? normalizeAddress(action.to)
        : undefined);

    if (recipient) {
      if (evmCfg.deniedRecipients?.includes(recipient)) {
        traces.push({
          ruleId: 'evm.deniedRecipients',
          category: 'evm',
          status: 'DENY',
          reasonCode: 'EVM_RECIPIENT_DENIED',
          message: `Recipient ${recipient} is explicitly denied`,
          observed: recipient,
        });
      } else if (
        evmCfg.allowedRecipients &&
        evmCfg.allowedRecipients.length > 0 &&
        !evmCfg.allowedRecipients.includes(recipient)
      ) {
        if (cfg.escalation?.escalateUnknownRecipients) {
          traces.push({
            ruleId: 'escalation.escalateUnknownRecipients',
            category: 'escalation',
            status: 'ESCALATE',
            reasonCode: 'ESCALATE_UNKNOWN_RECIPIENT',
            message: `Recipient ${recipient} is not in allowedRecipients; escalating for approval`,
            observed: recipient,
          });
        } else {
          traces.push({
            ruleId: 'evm.allowedRecipients',
            category: 'evm',
            status: 'DENY',
            reasonCode: 'EVM_RECIPIENT_NOT_ALLOWED',
            message: `Recipient ${recipient} is not in allowedRecipients`,
            observed: recipient,
          });
        }
      }
    }
  }

  // 4. x402 HTTP micropayment invariants
  const hasX402Payload =
    action.kind === 'x402_payment' ||
    action.merchant !== undefined ||
    action.resourceUrl !== undefined;

  if (hasX402Payload) {
    const x402Cfg = cfg.x402 ?? {};
    const merchantSource = action.merchant ?? action.resourceUrl;

    if (merchantSource) {
      const merchantHost = extractMerchantHost(merchantSource);
      if (
        x402Cfg.deniedMerchants?.some((pat) => matchesMerchantPattern(merchantHost, pat))
      ) {
        traces.push({
          ruleId: 'x402.deniedMerchants',
          category: 'x402',
          status: 'DENY',
          reasonCode: 'X402_MERCHANT_DENIED',
          message: `Merchant '${merchantHost}' is explicitly denied`,
          observed: merchantHost,
        });
      } else if (x402Cfg.allowedMerchants && x402Cfg.allowedMerchants.length > 0) {
        const matched = x402Cfg.allowedMerchants.some((pat) =>
          matchesMerchantPattern(merchantHost, pat),
        );
        if (!matched) {
          if (cfg.escalation?.escalateUnknownMerchants) {
            traces.push({
              ruleId: 'escalation.escalateUnknownMerchants',
              category: 'escalation',
              status: 'ESCALATE',
              reasonCode: 'ESCALATE_UNKNOWN_MERCHANT',
              message: `Merchant '${merchantHost}' is not in allowedMerchants; escalating`,
              observed: merchantHost,
            });
          } else {
            traces.push({
              ruleId: 'x402.allowedMerchants',
              category: 'x402',
              status: 'DENY',
              reasonCode: 'X402_MERCHANT_NOT_ALLOWED',
              message: `Merchant '${merchantHost}' is not in allowedMerchants`,
              observed: merchantHost,
            });
          }
        } else {
          traces.push({
            ruleId: 'x402.allowedMerchants',
            category: 'x402',
            status: 'PASS',
            reasonCode: 'X402_MERCHANT_ALLOWED',
            message: `Merchant '${merchantHost}' matched allowlist`,
            observed: merchantHost,
          });
        }
      }
    }

    if (x402Cfg.requireHttps && action.resourceUrl) {
      try {
        const url = new URL(action.resourceUrl);
        const allowLocal = x402Cfg.allowLocalhostHttp ?? true;
        if (url.protocol !== 'https:' && !(allowLocal && isLocalhostHost(url.hostname))) {
          traces.push({
            ruleId: 'x402.requireHttps',
            category: 'x402',
            status: 'DENY',
            reasonCode: 'X402_INSECURE_TRANSPORT',
            message: `x402 resource URL must use HTTPS: ${action.resourceUrl}`,
            observed: url.protocol,
          });
        }
      } catch {
        traces.push({
          ruleId: 'x402.requireHttps',
          category: 'x402',
          status: 'DENY',
          reasonCode: 'X402_INVALID_URL',
          message: `Invalid x402 resource URL: ${action.resourceUrl}`,
        });
      }
    }

    if (x402Cfg.allowedAssets && x402Cfg.allowedAssets.length > 0 && action.asset) {
      const normalizedAllowed = new Set(x402Cfg.allowedAssets.map((a) => a.toLowerCase()));
      if (!normalizedAllowed.has(action.asset.toLowerCase())) {
        traces.push({
          ruleId: 'x402.allowedAssets',
          category: 'x402',
          status: 'DENY',
          reasonCode: 'X402_ASSET_NOT_ALLOWED',
          message: `Payment asset '${action.asset}' is not in allowedAssets [${x402Cfg.allowedAssets.join(', ')}]`,
          observed: action.asset,
        });
      } else {
        traces.push({
          ruleId: 'x402.allowedAssets',
          category: 'x402',
          status: 'PASS',
          reasonCode: 'X402_ASSET_ALLOWED',
          message: `Payment asset '${action.asset}' is permitted`,
          observed: action.asset,
        });
      }
    }

    if (x402Cfg.maxPaymentUsd !== undefined && action.amountUsd > x402Cfg.maxPaymentUsd) {
      traces.push({
        ruleId: 'x402.maxPaymentUsd',
        category: 'x402',
        status: 'DENY',
        reasonCode: 'X402_PAYMENT_EXCEEDS_MAX',
        message: `x402 payment $${action.amountUsd} exceeds x402.maxPaymentUsd $${x402Cfg.maxPaymentUsd}`,
        observed: action.amountUsd,
        limit: x402Cfg.maxPaymentUsd,
      });
    }

    if (
      x402Cfg.maxValiditySeconds !== undefined &&
      action.validitySeconds !== undefined &&
      action.validitySeconds > x402Cfg.maxValiditySeconds
    ) {
      traces.push({
        ruleId: 'x402.maxValiditySeconds',
        category: 'x402',
        status: 'DENY',
        reasonCode: 'X402_VALIDITY_TOO_LONG',
        message: `EIP-3009 validity window ${action.validitySeconds}s exceeds maxValiditySeconds ${x402Cfg.maxValiditySeconds}s`,
        observed: action.validitySeconds,
        limit: x402Cfg.maxValiditySeconds,
      });
    }

    // Also enforce recipient deny/allow rules on x402 payTo address when configured
    if (action.payTo && cfg.evm) {
      const payTo = normalizeAddress(action.payTo);
      if (cfg.evm.deniedRecipients?.includes(payTo)) {
        traces.push({
          ruleId: 'evm.deniedRecipients',
          category: 'x402',
          status: 'DENY',
          reasonCode: 'EVM_RECIPIENT_DENIED',
          message: `x402 payTo address ${payTo} is explicitly denied`,
          observed: payTo,
        });
      } else if (
        cfg.evm.allowedRecipients &&
        cfg.evm.allowedRecipients.length > 0 &&
        !cfg.evm.allowedRecipients.includes(payTo)
      ) {
        if (cfg.escalation?.escalateUnknownRecipients) {
          traces.push({
            ruleId: 'escalation.escalateUnknownRecipients',
            category: 'escalation',
            status: 'ESCALATE',
            reasonCode: 'ESCALATE_UNKNOWN_RECIPIENT',
            message: `x402 payTo address ${payTo} is not in allowedRecipients; escalating`,
            observed: payTo,
          });
        } else {
          traces.push({
            ruleId: 'evm.allowedRecipients',
            category: 'x402',
            status: 'DENY',
            reasonCode: 'EVM_RECIPIENT_NOT_ALLOWED',
            message: `x402 payTo address ${payTo} is not in allowedRecipients`,
            observed: payTo,
          });
        }
      }
    }
  }

  // 5. ERC-8004 identity & trust-tier gate
  const effectiveCard = action.agentCard ?? options.defaultAgentCard;
  if (cfg.erc8004 && (cfg.erc8004.required || effectiveCard !== undefined)) {
    const ercResult = await verifyAgentCard(effectiveCard, {
      nowSeconds,
      trustGate: cfg.erc8004,
    });
    if (!ercResult.passedTrustGate) {
      for (const violation of ercResult.violations) {
        traces.push({
          ruleId: 'erc8004.trustGate',
          category: 'erc8004',
          status: 'DENY',
          reasonCode: violation.code,
          message: violation.message,
        });
      }
    } else {
      traces.push({
        ruleId: 'erc8004.trustGate',
        category: 'erc8004',
        status: 'PASS',
        reasonCode: 'ERC8004_TRUST_VERIFIED',
        message: `ERC-8004 card for '${effectiveCard?.agentId ?? 'agent'}' passed trust gate (${effectiveCard?.trustTier}, score=${effectiveCard?.reputationScore})`,
      });
    }
  }

  // 6. Verdict resolution: DENY > ESCALATE > ALLOW
  let verdict: Verdict = 'ALLOW';
  if (traces.some((t) => t.status === 'DENY')) {
    verdict = 'DENY';
  } else if (traces.some((t) => t.status === 'ESCALATE')) {
    verdict = 'ESCALATE';
  }

  const reasonCodes = [
    ...new Set(
      traces
        .filter((t) => t.status === 'DENY' || t.status === 'ESCALATE')
        .map((t) => t.reasonCode),
    ),
  ];

  const evaluationUs = Math.max(1, Math.round((performance.now() - start) * 1000));

  return {
    verdict,
    reasonCodes,
    traces,
    policyName: cfg.name,
    policyHash: policy.policyHash,
    ...(decodedCalldata ? { decodedCalldata } : {}),
    evaluatedAt: new Date(nowMs).toISOString(),
    evaluationUs,
    spendSnapshot: {
      hourlyUsd: hourly.totalUsd,
      dailyUsd: daily.totalUsd,
      sessionUsd: session.totalUsd,
      projectedHourlyUsd,
      projectedDailyUsd,
      projectedSessionUsd,
    },
  };
}

export interface PolicyFirewallOptions {
  policy: CompiledPolicy;
  ledger?: SpendLedger;
  defaultAgentCard?: Erc8004AgentCard;
  scopeSpendByAgent?: boolean;
}

export class PolicyFirewall {
  readonly policy: CompiledPolicy;
  readonly ledger: SpendLedger;
  readonly defaultAgentCard?: Erc8004AgentCard;
  readonly scopeSpendByAgent: boolean;

  constructor(options: PolicyFirewallOptions) {
    this.policy = options.policy;
    this.ledger = options.ledger ?? new SpendLedger();
    this.defaultAgentCard = options.defaultAgentCard;
    this.scopeSpendByAgent = options.scopeSpendByAgent ?? false;
  }

  async evaluate(action: PolicyAction, nowMs?: number): Promise<EvaluationDecision> {
    return evaluatePolicy(action, this.policy, {
      ledger: this.ledger,
      ...(this.defaultAgentCard ? { defaultAgentCard: this.defaultAgentCard } : {}),
      ...(nowMs !== undefined ? { nowMs } : {}),
      scopeSpendByAgent: this.scopeSpendByAgent,
    });
  }

  async evaluateAndRecord(
    action: PolicyAction,
    options: { commitOnAllow?: boolean; nowMs?: number; metadata?: Record<string, unknown> } = {},
  ): Promise<{ decision: EvaluationDecision; ledgerEntry: LedgerEntry }> {
    const nowMs = action.timestampMs ?? options.nowMs ?? Date.now();
    const decision = await this.evaluate(action, nowMs);
    const committed = (options.commitOnAllow ?? true) && decision.verdict === 'ALLOW';
    const recipient =
      decision.decodedCalldata?.recipient ??
      (action.payTo ? normalizeAddress(action.payTo) : undefined);

    const ledgerEntry = this.ledger.append({
      timestampMs: nowMs,
      actionType: action.kind,
      verdict: decision.verdict,
      committed,
      amountUsd: action.amountUsd,
      ...(action.amountAtomic !== undefined
        ? { amountAtomic: String(action.amountAtomic) }
        : {}),
      ...(action.asset ? { asset: action.asset } : {}),
      ...(action.chainId !== undefined ? { chainId: action.chainId } : {}),
      ...(action.to ? { target: normalizeAddress(action.to) } : {}),
      ...(recipient ? { recipient } : {}),
      ...(decision.decodedCalldata?.selector
        ? { selector: decision.decodedCalldata.selector }
        : {}),
      ...(action.merchant
        ? { merchant: extractMerchantHost(action.merchant) }
        : action.resourceUrl
          ? { merchant: extractMerchantHost(action.resourceUrl) }
          : {}),
      ...(action.agentId
        ? { agentId: action.agentId }
        : action.agentCard?.agentId
          ? { agentId: action.agentCard.agentId }
          : this.defaultAgentCard?.agentId
            ? { agentId: this.defaultAgentCard.agentId }
            : {}),
      ...(action.toolName ? { toolName: action.toolName } : {}),
      policyHash: this.policy.policyHash,
      reasonCodes: decision.reasonCodes,
      actionSnapshot: serializeActionSnapshot(action),
      ...(options.metadata ? { metadata: options.metadata } : {}),
    });

    return { decision, ledgerEntry };
  }
}
