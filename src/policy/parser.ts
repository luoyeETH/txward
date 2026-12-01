import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import type { Erc8004TrustGateConfig, TrustTier } from '../erc8004/types.js';
import { canonicalizeJson } from '../ledger/store.js';
import type { Address, Hex } from '../types.js';
import { TxwardError, isValidAddress, normalizeAddress, normalizeHex } from '../types.js';
import type {
  ChainPolicy,
  CompiledPolicy,
  EscalationPolicy,
  EvmPolicy,
  LimitsPolicy,
  PolicyConfig,
  X402Policy,
} from './types.js';

const VALID_TRUST_TIERS = new Set<TrustTier>(['unverified', 'community', 'verified', 'audited']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertNonNegativeNumber(value: unknown, fieldPath: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field '${fieldPath}' must be a non-negative finite number`,
    );
  }
  return value;
}

function assertBigIntString(value: unknown, fieldPath: string): string {
  const str = typeof value === 'number' || typeof value === 'bigint' ? String(value) : value;
  if (typeof str !== 'string' || !/^[0-9]+$/.test(str.trim())) {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field '${fieldPath}' must be a non-negative integer string`,
    );
  }
  return BigInt(str.trim()).toString();
}

function assertAddressList(value: unknown, fieldPath: string): Address[] {
  if (!Array.isArray(value)) {
    throw new TxwardError('INVALID_POLICY', `Field '${fieldPath}' must be an array of addresses`);
  }
  return value.map((item, idx) => {
    if (!isValidAddress(item)) {
      throw new TxwardError(
        'INVALID_POLICY',
        `Field '${fieldPath}[${idx}]' is not a valid EVM address: ${String(item)}`,
      );
    }
    return normalizeAddress(item);
  });
}

function assertSelectorList(value: unknown, fieldPath: string): Hex[] {
  if (!Array.isArray(value)) {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field '${fieldPath}' must be an array of 4-byte hex selectors`,
    );
  }
  return value.map((item, idx) => {
    if (typeof item !== 'string' || !/^0x[0-9a-fA-F]{8}$/.test(item.trim())) {
      throw new TxwardError(
        'INVALID_POLICY',
        `Field '${fieldPath}[${idx}]' must be a 4-byte hex selector (0x + 8 hex chars): ${String(item)}`,
      );
    }
    return normalizeHex(item);
  });
}

function assertStringList(value: unknown, fieldPath: string): string[] {
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string' || v.trim() === '')) {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field '${fieldPath}' must be an array of non-empty strings`,
    );
  }
  return value.map((v) => v.trim());
}

function assertChainList(value: unknown, fieldPath: string): number[] {
  if (
    !Array.isArray(value) ||
    value.some((v) => typeof v !== 'number' || !Number.isInteger(v) || v <= 0)
  ) {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field '${fieldPath}' must be an array of positive integer chain IDs`,
    );
  }
  return [...value];
}

function parseChains(raw: unknown): ChainPolicy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'chains' must be an object`);
  }
  const out: ChainPolicy = {};
  if (raw.allow !== undefined) out.allow = assertChainList(raw.allow, 'chains.allow');
  if (raw.deny !== undefined) out.deny = assertChainList(raw.deny, 'chains.deny');
  return out;
}

function parseLimits(raw: unknown): LimitsPolicy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'limits' must be an object`);
  }
  const out: LimitsPolicy = {};
  if (raw.perTxUsd !== undefined) {
    out.perTxUsd = assertNonNegativeNumber(raw.perTxUsd, 'limits.perTxUsd');
  }
  if (raw.hourlyUsd !== undefined) {
    out.hourlyUsd = assertNonNegativeNumber(raw.hourlyUsd, 'limits.hourlyUsd');
  }
  if (raw.dailyUsd !== undefined) {
    out.dailyUsd = assertNonNegativeNumber(raw.dailyUsd, 'limits.dailyUsd');
  }
  if (raw.sessionUsd !== undefined) {
    out.sessionUsd = assertNonNegativeNumber(raw.sessionUsd, 'limits.sessionUsd');
  }
  if (raw.escalateAboveUsd !== undefined) {
    out.escalateAboveUsd = assertNonNegativeNumber(
      raw.escalateAboveUsd,
      'limits.escalateAboveUsd',
    );
  }
  return out;
}

function parseEvm(raw: unknown): EvmPolicy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'evm' must be an object`);
  }
  const out: EvmPolicy = {
    allowUnknownSelectors:
      raw.allowUnknownSelectors !== undefined ? Boolean(raw.allowUnknownSelectors) : false,
    blockInfiniteApproval:
      raw.blockInfiniteApproval !== undefined ? Boolean(raw.blockInfiniteApproval) : true,
  };
  if (raw.allowedContracts !== undefined) {
    out.allowedContracts = assertAddressList(raw.allowedContracts, 'evm.allowedContracts');
  }
  if (raw.deniedContracts !== undefined) {
    out.deniedContracts = assertAddressList(raw.deniedContracts, 'evm.deniedContracts');
  }
  if (raw.allowedSelectors !== undefined) {
    out.allowedSelectors = assertSelectorList(raw.allowedSelectors, 'evm.allowedSelectors');
  }
  if (raw.deniedSelectors !== undefined) {
    out.deniedSelectors = assertSelectorList(raw.deniedSelectors, 'evm.deniedSelectors');
  }
  if (raw.allowedRecipients !== undefined) {
    out.allowedRecipients = assertAddressList(raw.allowedRecipients, 'evm.allowedRecipients');
  }
  if (raw.deniedRecipients !== undefined) {
    out.deniedRecipients = assertAddressList(raw.deniedRecipients, 'evm.deniedRecipients');
  }
  if (raw.allowedSpenders !== undefined) {
    out.allowedSpenders = assertAddressList(raw.allowedSpenders, 'evm.allowedSpenders');
  }
  if (raw.deniedSpenders !== undefined) {
    out.deniedSpenders = assertAddressList(raw.deniedSpenders, 'evm.deniedSpenders');
  }
  if (raw.maxApprovalAmount !== undefined) {
    out.maxApprovalAmount = assertBigIntString(raw.maxApprovalAmount, 'evm.maxApprovalAmount');
  }
  if (raw.maxSlippageBps !== undefined) {
    const bps = assertNonNegativeNumber(raw.maxSlippageBps, 'evm.maxSlippageBps');
    if (bps > 10_000) {
      throw new TxwardError('INVALID_POLICY', `Field 'evm.maxSlippageBps' cannot exceed 10000`);
    }
    out.maxSlippageBps = bps;
  }
  if (raw.maxNativeValueWei !== undefined) {
    out.maxNativeValueWei = assertBigIntString(raw.maxNativeValueWei, 'evm.maxNativeValueWei');
  }
  return out;
}

function parseX402(raw: unknown): X402Policy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'x402' must be an object`);
  }
  const out: X402Policy = {
    requireHttps: raw.requireHttps !== undefined ? Boolean(raw.requireHttps) : false,
    allowLocalhostHttp:
      raw.allowLocalhostHttp !== undefined ? Boolean(raw.allowLocalhostHttp) : true,
  };
  if (raw.allowedMerchants !== undefined) {
    out.allowedMerchants = assertStringList(raw.allowedMerchants, 'x402.allowedMerchants').map(
      (m) => m.toLowerCase(),
    );
  }
  if (raw.deniedMerchants !== undefined) {
    out.deniedMerchants = assertStringList(raw.deniedMerchants, 'x402.deniedMerchants').map((m) =>
      m.toLowerCase(),
    );
  }
  if (raw.allowedAssets !== undefined) {
    out.allowedAssets = assertStringList(raw.allowedAssets, 'x402.allowedAssets');
  }
  if (raw.maxPaymentUsd !== undefined) {
    out.maxPaymentUsd = assertNonNegativeNumber(raw.maxPaymentUsd, 'x402.maxPaymentUsd');
  }
  if (raw.maxValiditySeconds !== undefined) {
    out.maxValiditySeconds = assertNonNegativeNumber(
      raw.maxValiditySeconds,
      'x402.maxValiditySeconds',
    );
  }
  return out;
}

function parseErc8004(raw: unknown): Erc8004TrustGateConfig {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'erc8004' must be an object`);
  }
  const out: Erc8004TrustGateConfig = {};
  if (raw.required !== undefined) out.required = Boolean(raw.required);
  if (raw.requireAttestation !== undefined) {
    out.requireAttestation = Boolean(raw.requireAttestation);
  }
  if (raw.allowInsecureLocalEndpoints !== undefined) {
    out.allowInsecureLocalEndpoints = Boolean(raw.allowInsecureLocalEndpoints);
  }
  if (raw.minTrustTier !== undefined) {
    if (typeof raw.minTrustTier !== 'string' || !VALID_TRUST_TIERS.has(raw.minTrustTier as TrustTier)) {
      throw new TxwardError(
        'INVALID_POLICY',
        `Field 'erc8004.minTrustTier' must be one of unverified|community|verified|audited`,
      );
    }
    out.minTrustTier = raw.minTrustTier as TrustTier;
  }
  if (raw.minReputationScore !== undefined) {
    const score = assertNonNegativeNumber(raw.minReputationScore, 'erc8004.minReputationScore');
    if (score > 100) {
      throw new TxwardError(
        'INVALID_POLICY',
        `Field 'erc8004.minReputationScore' cannot exceed 100`,
      );
    }
    out.minReputationScore = score;
  }
  if (raw.trustedAttesters !== undefined) {
    out.trustedAttesters = assertAddressList(raw.trustedAttesters, 'erc8004.trustedAttesters');
  }
  if (raw.revokedAgents !== undefined) {
    out.revokedAgents = assertStringList(raw.revokedAgents, 'erc8004.revokedAgents');
  }
  if (raw.requiredCapabilities !== undefined) {
    out.requiredCapabilities = assertStringList(
      raw.requiredCapabilities,
      'erc8004.requiredCapabilities',
    );
  }
  return out;
}

function parseEscalation(raw: unknown): EscalationPolicy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', `Field 'escalation' must be an object`);
  }
  const out: EscalationPolicy = {};
  if (raw.escalateUnknownMerchants !== undefined) {
    out.escalateUnknownMerchants = Boolean(raw.escalateUnknownMerchants);
  }
  if (raw.escalateUnknownRecipients !== undefined) {
    out.escalateUnknownRecipients = Boolean(raw.escalateUnknownRecipients);
  }
  if (raw.escalateAboveSlippageBps !== undefined) {
    const bps = assertNonNegativeNumber(
      raw.escalateAboveSlippageBps,
      'escalation.escalateAboveSlippageBps',
    );
    if (bps > 10_000) {
      throw new TxwardError(
        'INVALID_POLICY',
        `Field 'escalation.escalateAboveSlippageBps' cannot exceed 10000`,
      );
    }
    out.escalateAboveSlippageBps = bps;
  }
  return out;
}

export function compilePolicy(raw: unknown): CompiledPolicy {
  if (!isRecord(raw)) {
    throw new TxwardError('INVALID_POLICY', 'Policy document must be a YAML/JSON object');
  }

  const versionStr = String(raw.version ?? '1');
  if (versionStr !== '1') {
    throw new TxwardError(
      'INVALID_POLICY',
      `Unsupported policy version '${versionStr}'. Expected '1'.`,
    );
  }

  if (typeof raw.name !== 'string' || raw.name.trim() === '') {
    throw new TxwardError('INVALID_POLICY', `Field 'name' must be a non-empty string`);
  }

  const defaultAction = raw.defaultAction ?? 'deny';
  if (defaultAction !== 'deny' && defaultAction !== 'escalate') {
    throw new TxwardError(
      'INVALID_POLICY',
      `Field 'defaultAction' must be 'deny' or 'escalate'`,
    );
  }

  const config: PolicyConfig = {
    version: '1',
    name: raw.name.trim(),
    ...(typeof raw.description === 'string' ? { description: raw.description.trim() } : {}),
    defaultAction,
    ...(raw.chains !== undefined ? { chains: parseChains(raw.chains) } : {}),
    ...(raw.limits !== undefined ? { limits: parseLimits(raw.limits) } : {}),
    ...(raw.evm !== undefined ? { evm: parseEvm(raw.evm) } : {}),
    ...(raw.x402 !== undefined ? { x402: parseX402(raw.x402) } : {}),
    ...(raw.erc8004 !== undefined ? { erc8004: parseErc8004(raw.erc8004) } : {}),
    ...(raw.escalation !== undefined ? { escalation: parseEscalation(raw.escalation) } : {}),
  };

  const policyHash = createHash('sha256')
    .update(canonicalizeJson(config), 'utf8')
    .digest('hex');

  return { config, policyHash };
}

export function parsePolicyYaml(yamlContent: string): CompiledPolicy {
  let parsed: unknown;
  try {
    parsed = parseYaml(yamlContent);
  } catch (err) {
    throw new TxwardError(
      'INVALID_POLICY_YAML',
      `Failed to parse policy YAML: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  return compilePolicy(parsed);
}

export function loadPolicyFile(filePath: string): CompiledPolicy {
  const content = readFileSync(filePath, 'utf8');
  return parsePolicyYaml(content);
}
