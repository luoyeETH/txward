import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parsePolicyYaml } from '../src/policy/index.js';
import { TxwardError } from '../src/types.js';

const SAMPLE_YAML = `
version: "1"
name: strict-treasury-agent
description: Strict DeFi and x402 payment invariants
defaultAction: deny
chains:
  allow: [8453, 84532]
limits:
  perTxUsd: 25
  hourlyUsd: 100
  dailyUsd: 300
  sessionUsd: 500
  escalateAboveUsd: 10
evm:
  allowedContracts:
    - "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  allowedSelectors:
    - "0x095ea7b3"
    - "0xa9059cbb"
  blockInfiniteApproval: true
  maxApprovalAmount: "100000000"
  maxSlippageBps: 100
x402:
  allowedMerchants:
    - "127.0.0.1"
    - "*.trusted-data.io"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 5
  maxValiditySeconds: 300
erc8004:
  required: true
  minTrustTier: verified
  minReputationScore: 75
`;

describe('YAML policy parser and schema validator', () => {
  it('parses valid policy YAML, normalizes addresses/selectors, and computes deterministic hash', () => {
    const p1 = parsePolicyYaml(SAMPLE_YAML);
    const p2 = parsePolicyYaml(SAMPLE_YAML);

    assert.equal(p1.config.name, 'strict-treasury-agent');
    assert.equal(p1.policyHash, p2.policyHash);
    assert.equal(p1.policyHash.length, 64);
    assert.deepEqual(p1.config.evm?.allowedContracts, [
      '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    ]);
    assert.equal(p1.config.evm?.blockInfiniteApproval, true);
    assert.equal(p1.config.erc8004?.minTrustTier, 'verified');
  });

  it('rejects malformed addresses, selectors, negative limits, and invalid trust tiers', () => {
    assert.throws(
      () =>
        parsePolicyYaml(`
version: "1"
name: bad-address
evm:
  allowedContracts: ["0xnotanaddress"]
`),
      (err: unknown) => err instanceof TxwardError && err.code === 'INVALID_POLICY',
    );

    assert.throws(
      () =>
        parsePolicyYaml(`
version: "1"
name: bad-selector
evm:
  allowedSelectors: ["0x1234"]
`),
      (err: unknown) => err instanceof TxwardError && err.code === 'INVALID_POLICY',
    );

    assert.throws(
      () =>
        parsePolicyYaml(`
version: "1"
name: bad-limit
limits:
  perTxUsd: -5
`),
      (err: unknown) => err instanceof TxwardError && err.code === 'INVALID_POLICY',
    );

    assert.throws(
      () =>
        parsePolicyYaml(`
version: "1"
name: bad-tier
erc8004:
  minTrustTier: superadmin
`),
      (err: unknown) => err instanceof TxwardError && err.code === 'INVALID_POLICY',
    );
  });
});
