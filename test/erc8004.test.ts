import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createEphemeralAccount } from '../src/evm/index.js';
import { signAgentCard, verifyAgentCard } from '../src/erc8004/index.js';

describe('ERC-8004 agent manifest validator and trust gate', () => {
  it('signs and verifies a compliant agent card passing trust-tier gates', async () => {
    const operator = createEphemeralAccount();
    const attester = createEphemeralAccount();
    const now = 1_760_000_000;

    const card = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004000000000000000000000000000000008004#101',
        name: 'TreasuryResearchAgent',
        description: 'Autonomous market-data buyer with strict spend bounds',
        operatorAddress: operator.address,
        endpoints: [
          {
            name: 'x402-client',
            endpoint: 'https://agent.luoye.de/erc8004/card.json',
            protocol: 'x402',
            version: '1.0',
          },
        ],
        capabilities: ['x402-payer', 'evm-read'],
        trustTier: 'verified',
        reputationScore: 92,
        issuedAt: now - 3600,
        expiresAt: now + 86400,
      },
      { account: attester.account, chainId: 8453 },
    );

    const res = await verifyAgentCard(card, {
      nowSeconds: now,
      trustGate: {
        minTrustTier: 'verified',
        minReputationScore: 80,
        trustedAttesters: [attester.address],
        requiredCapabilities: ['x402-payer'],
      },
    });

    assert.equal(res.valid, true);
    assert.equal(res.passedTrustGate, true);
    assert.equal(res.recoveredAttester, attester.address);
    assert.equal(res.violations.length, 0);
  });

  it('rejects tampered metadata, untrusted attester, expired card, low tier, and revoked agent', async () => {
    const operator = createEphemeralAccount();
    const attester = createEphemeralAccount();
    const trustedAttester = createEphemeralAccount();
    const now = 1_760_000_000;

    const card = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004#7',
        name: 'RiskyBot',
        description: 'Community agent',
        operatorAddress: operator.address,
        endpoints: [{ name: 'mcp', endpoint: 'https://bot.example.com/mcp', protocol: 'mcp' }],
        capabilities: ['evm-tx'],
        trustTier: 'community',
        reputationScore: 45,
        issuedAt: now - 3600,
        expiresAt: now + 60,
      },
      { account: attester.account },
    );

    // Tamper reputationScore after signing
    const tampered = { ...card, reputationScore: 99 };
    const tamperRes = await verifyAgentCard(tampered, { nowSeconds: now });
    assert.equal(tamperRes.valid, false);
    assert.ok(tamperRes.violations.some((v) => v.code === 'ERC8004_INVALID_SIGNATURE'));

    // Trust gate failures (untrusted attester, tier too low, low score, revoked, missing cap, expired)
    const gateRes = await verifyAgentCard(card, {
      nowSeconds: now + 120,
      trustGate: {
        minTrustTier: 'audited',
        minReputationScore: 80,
        trustedAttesters: [trustedAttester.address],
        revokedAgents: ['eip155:8453:0x8004#7'],
        requiredCapabilities: ['x402-payer'],
      },
    });
    assert.equal(gateRes.passedTrustGate, false);
    const codes = new Set(gateRes.violations.map((v) => v.code));
    assert.ok(codes.has('ERC8004_EXPIRED'));
    assert.ok(codes.has('ERC8004_UNTRUSTED_ATTESTER'));
    assert.ok(codes.has('ERC8004_TRUST_TIER_TOO_LOW'));
    assert.ok(codes.has('ERC8004_REPUTATION_TOO_LOW'));
    assert.ok(codes.has('ERC8004_AGENT_REVOKED'));
    assert.ok(codes.has('ERC8004_MISSING_CAPABILITY'));
  });
});
