import type { Address, Hex } from '../types.js';

export type TrustTier = 'unverified' | 'community' | 'verified' | 'audited';

export const TRUST_TIER_RANK: Record<TrustTier, number> = {
  unverified: 0,
  community: 1,
  verified: 2,
  audited: 3,
};

export interface AgentEndpoint {
  name: string;
  endpoint: string;
  protocol?: 'mcp' | 'a2a' | 'x402' | 'https';
  version?: string;
}

export interface AgentCardAttestation {
  type: 'eip712';
  attester: Address;
  chainId: number;
  registryAddress: Address;
  signature: Hex;
}

export interface Erc8004AgentCard {
  erc8004Version: '1.0';
  agentId: string;
  name: string;
  description: string;
  operatorAddress: Address;
  endpoints: AgentEndpoint[];
  capabilities: string[];
  trustTier: TrustTier;
  reputationScore: number;
  issuedAt: number;
  expiresAt: number;
  attestation?: AgentCardAttestation;
}

export interface Erc8004TrustGateConfig {
  required?: boolean;
  minTrustTier?: TrustTier;
  minReputationScore?: number;
  trustedAttesters?: Address[];
  revokedAgents?: string[];
  requiredCapabilities?: string[];
  requireAttestation?: boolean;
  allowInsecureLocalEndpoints?: boolean;
}

export interface AgentCardViolation {
  code: string;
  message: string;
}

export interface AgentCardVerificationResult {
  valid: boolean;
  passedTrustGate: boolean;
  recoveredAttester?: Address;
  cardDigest?: Hex;
  violations: AgentCardViolation[];
}
