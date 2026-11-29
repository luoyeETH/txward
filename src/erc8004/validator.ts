import { readFileSync } from 'node:fs';
import { hashTypedData, keccak256, recoverTypedDataAddress, stringToHex } from 'viem';
import type { PrivateKeyAccount } from 'viem/accounts';
import { privateKeyToAccount } from 'viem/accounts';
import { canonicalizeJson } from '../ledger/store.js';
import type { Address, Hex } from '../types.js';
import { isValidAddress, normalizeAddress } from '../types.js';
import type {
  AgentCardVerificationResult,
  AgentCardViolation,
  Erc8004AgentCard,
  Erc8004TrustGateConfig,
  TrustTier,
} from './types.js';
import { TRUST_TIER_RANK } from './types.js';

export const ERC8004_ATTESTATION_TYPES = {
  AgentRegistration: [
    { name: 'erc8004Version', type: 'string' },
    { name: 'agentId', type: 'string' },
    { name: 'name', type: 'string' },
    { name: 'operatorAddress', type: 'address' },
    { name: 'trustTier', type: 'string' },
    { name: 'reputationScore', type: 'uint256' },
    { name: 'endpointsHash', type: 'bytes32' },
    { name: 'capabilitiesHash', type: 'bytes32' },
    { name: 'issuedAt', type: 'uint256' },
    { name: 'expiresAt', type: 'uint256' },
  ],
} as const;

export const DEFAULT_ERC8004_REGISTRY =
  '0x8004000000000000000000000000000000008004' as Address;

const VALID_TIERS = new Set<TrustTier>(['unverified', 'community', 'verified', 'audited']);

function buildTypedMessage(card: Erc8004AgentCard) {
  const endpointsHash = keccak256(stringToHex(canonicalizeJson(card.endpoints)));
  const capabilitiesHash = keccak256(
    stringToHex(canonicalizeJson([...card.capabilities].sort())),
  );
  return {
    erc8004Version: card.erc8004Version,
    agentId: card.agentId,
    name: card.name,
    operatorAddress: normalizeAddress(card.operatorAddress),
    trustTier: card.trustTier,
    reputationScore: BigInt(Math.round(card.reputationScore)),
    endpointsHash,
    capabilitiesHash,
    issuedAt: BigInt(card.issuedAt),
    expiresAt: BigInt(card.expiresAt),
  };
}

function buildDomain(chainId: number, registryAddress: Address) {
  return {
    name: 'ERC8004AgentRegistry',
    version: '1',
    chainId: BigInt(chainId),
    verifyingContract: normalizeAddress(registryAddress),
  };
}

export interface SignAgentCardOptions {
  account?: PrivateKeyAccount;
  privateKey?: Hex;
  chainId?: number;
  registryAddress?: Address;
}

export async function signAgentCard(
  card: Omit<Erc8004AgentCard, 'attestation'>,
  options: SignAgentCardOptions,
): Promise<Erc8004AgentCard> {
  const account =
    options.account ??
    (options.privateKey ? privateKeyToAccount(options.privateKey) : undefined);
  if (!account) {
    throw new Error('signAgentCard requires either account or privateKey');
  }

  const chainId = options.chainId ?? 8453;
  const registryAddress = normalizeAddress(
    options.registryAddress ?? DEFAULT_ERC8004_REGISTRY,
  );
  const normalizedCard: Erc8004AgentCard = {
    ...card,
    operatorAddress: normalizeAddress(card.operatorAddress),
  };
  const domain = buildDomain(chainId, registryAddress);
  const message = buildTypedMessage(normalizedCard);

  const signature = (await account.signTypedData({
    domain,
    types: ERC8004_ATTESTATION_TYPES,
    primaryType: 'AgentRegistration',
    message,
  })) as Hex;

  return {
    ...normalizedCard,
    attestation: {
      type: 'eip712',
      attester: normalizeAddress(account.address),
      chainId,
      registryAddress,
      signature,
    },
  };
}

export interface VerifyAgentCardOptions {
  nowSeconds?: number;
  trustGate?: Erc8004TrustGateConfig;
}

function isEndpointAllowed(endpointUrl: string, allowLocal: boolean): boolean {
  try {
    const parsed = new URL(endpointUrl);
    if (parsed.protocol === 'https:') return true;
    if (
      allowLocal &&
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' ||
        parsed.hostname === 'localhost' ||
        parsed.hostname === '::1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function verifyAgentCard(
  card: Erc8004AgentCard | null | undefined,
  options: VerifyAgentCardOptions = {},
): Promise<AgentCardVerificationResult> {
  const violations: AgentCardViolation[] = [];
  const gate = options.trustGate ?? {};
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (!card || typeof card !== 'object') {
    violations.push({
      code: 'ERC8004_MISSING_CARD',
      message: 'ERC-8004 agent registration card is missing',
    });
    return { valid: false, passedTrustGate: false, violations };
  }

  if (card.erc8004Version !== '1.0') {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: `Unsupported erc8004Version: ${String(card.erc8004Version)}`,
    });
  }

  if (!card.agentId || typeof card.agentId !== 'string') {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: 'Missing or invalid agentId',
    });
  }

  if (!card.name || typeof card.name !== 'string') {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: 'Missing or invalid agent name',
    });
  }

  if (!isValidAddress(card.operatorAddress)) {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: `Invalid operatorAddress: ${String(card.operatorAddress)}`,
    });
  }

  if (!VALID_TIERS.has(card.trustTier)) {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: `Invalid trustTier: ${String(card.trustTier)}`,
    });
  }

  if (
    typeof card.reputationScore !== 'number' ||
    Number.isNaN(card.reputationScore) ||
    card.reputationScore < 0 ||
    card.reputationScore > 100
  ) {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: `reputationScore must be between 0 and 100, got ${String(card.reputationScore)}`,
    });
  }

  if (!Array.isArray(card.endpoints) || card.endpoints.length === 0) {
    violations.push({
      code: 'ERC8004_INVALID_ENDPOINTS',
      message: 'Agent card must declare at least one endpoint',
    });
  } else {
    const allowLocal = gate.allowInsecureLocalEndpoints ?? true;
    for (const ep of card.endpoints) {
      if (!ep?.name || !ep?.endpoint || !isEndpointAllowed(ep.endpoint, allowLocal)) {
        violations.push({
          code: 'ERC8004_INVALID_ENDPOINTS',
          message: `Invalid or insecure endpoint declaration: ${ep?.endpoint ?? '<missing>'}`,
        });
      }
    }
  }

  if (typeof card.issuedAt !== 'number' || typeof card.expiresAt !== 'number') {
    violations.push({
      code: 'ERC8004_INVALID_SCHEMA',
      message: 'issuedAt and expiresAt must be numeric unix timestamps',
    });
  } else {
    if (card.expiresAt <= card.issuedAt) {
      violations.push({
        code: 'ERC8004_EXPIRED',
        message: 'Agent card expiresAt must be greater than issuedAt',
      });
    } else if (nowSeconds >= card.expiresAt) {
      violations.push({
        code: 'ERC8004_EXPIRED',
        message: `Agent card expired at ${card.expiresAt} (now=${nowSeconds})`,
      });
    } else if (nowSeconds < card.issuedAt) {
      violations.push({
        code: 'ERC8004_NOT_YET_VALID',
        message: `Agent card is not valid until ${card.issuedAt} (now=${nowSeconds})`,
      });
    }
  }

  let recoveredAttester: Address | undefined;
  let cardDigest: Hex | undefined;
  const requireAttestation = gate.requireAttestation ?? true;

  if (!card.attestation) {
    if (requireAttestation) {
      violations.push({
        code: 'ERC8004_MISSING_ATTESTATION',
        message: 'Agent card is missing required EIP-712 attestation proof',
      });
    }
  } else if (isValidAddress(card.operatorAddress) && isValidAddress(card.attestation.attester)) {
    try {
      const domain = buildDomain(card.attestation.chainId, card.attestation.registryAddress);
      const message = buildTypedMessage(card);
      cardDigest = hashTypedData({
        domain,
        types: ERC8004_ATTESTATION_TYPES,
        primaryType: 'AgentRegistration',
        message,
      });
      const recovered = await recoverTypedDataAddress({
        domain,
        types: ERC8004_ATTESTATION_TYPES,
        primaryType: 'AgentRegistration',
        message,
        signature: card.attestation.signature,
      });
      recoveredAttester = normalizeAddress(recovered);
      const declaredAttester = normalizeAddress(card.attestation.attester);
      if (recoveredAttester !== declaredAttester) {
        violations.push({
          code: 'ERC8004_INVALID_SIGNATURE',
          message: `Recovered attester ${recoveredAttester} does not match declared attester ${declaredAttester}`,
        });
      }
    } catch (err) {
      violations.push({
        code: 'ERC8004_INVALID_SIGNATURE',
        message: `Failed to verify EIP-712 attestation: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  } else {
    violations.push({
      code: 'ERC8004_INVALID_SIGNATURE',
      message: 'Attestation attester or operatorAddress is not a valid EVM address',
    });
  }

  const schemaAndCryptoValid = violations.length === 0;

  // Trust-gate enforcement
  if (gate.revokedAgents && gate.revokedAgents.includes(card.agentId)) {
    violations.push({
      code: 'ERC8004_AGENT_REVOKED',
      message: `Agent ${card.agentId} is listed in revokedAgents`,
    });
  }

  if (gate.trustedAttesters && gate.trustedAttesters.length > 0) {
    const trusted = new Set(gate.trustedAttesters.map((addr) => normalizeAddress(addr)));
    if (!recoveredAttester || !trusted.has(recoveredAttester)) {
      violations.push({
        code: 'ERC8004_UNTRUSTED_ATTESTER',
        message: `Attester ${recoveredAttester ?? 'none'} is not in trustedAttesters`,
      });
    }
  }

  if (gate.minTrustTier && VALID_TIERS.has(card.trustTier)) {
    if (TRUST_TIER_RANK[card.trustTier] < TRUST_TIER_RANK[gate.minTrustTier]) {
      violations.push({
        code: 'ERC8004_TRUST_TIER_TOO_LOW',
        message: `Agent trustTier '${card.trustTier}' is below required minimum '${gate.minTrustTier}'`,
      });
    }
  }

  if (
    gate.minReputationScore !== undefined &&
    typeof card.reputationScore === 'number' &&
    card.reputationScore < gate.minReputationScore
  ) {
    violations.push({
      code: 'ERC8004_REPUTATION_TOO_LOW',
      message: `Agent reputationScore ${card.reputationScore} is below required minimum ${gate.minReputationScore}`,
    });
  }

  if (gate.requiredCapabilities && gate.requiredCapabilities.length > 0) {
    const declared = new Set(Array.isArray(card.capabilities) ? card.capabilities : []);
    for (const cap of gate.requiredCapabilities) {
      if (!declared.has(cap)) {
        violations.push({
          code: 'ERC8004_MISSING_CAPABILITY',
          message: `Agent card does not declare required capability '${cap}'`,
        });
      }
    }
  }

  return {
    valid: schemaAndCryptoValid,
    passedTrustGate: violations.length === 0,
    ...(recoveredAttester ? { recoveredAttester } : {}),
    ...(cardDigest ? { cardDigest } : {}),
    violations,
  };
}

export function loadAgentCardFile(filePath: string): Erc8004AgentCard {
  const raw = readFileSync(filePath, 'utf8');
  return JSON.parse(raw) as Erc8004AgentCard;
}
