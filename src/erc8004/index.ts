export { TRUST_TIER_RANK } from './types.js';
export type {
  AgentCardAttestation,
  AgentCardVerificationResult,
  AgentCardViolation,
  AgentEndpoint,
  Erc8004AgentCard,
  Erc8004TrustGateConfig,
  TrustTier,
} from './types.js';
export {
  DEFAULT_ERC8004_REGISTRY,
  ERC8004_ATTESTATION_TYPES,
  loadAgentCardFile,
  signAgentCard,
  verifyAgentCard,
} from './validator.js';
export type { SignAgentCardOptions, VerifyAgentCardOptions } from './validator.js';
