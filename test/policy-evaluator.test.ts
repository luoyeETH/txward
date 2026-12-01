import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { encodeFunctionData } from 'viem';
import { signAgentCard } from '../src/erc8004/index.js';
import {
  ERC20_ABI,
  MAX_UINT256,
  UNISWAP_V2_ROUTER_ABI,
  createEphemeralAccount,
} from '../src/evm/index.js';
import {
  PolicyFirewall,
  diffPolicies,
  parsePolicyYaml,
} from '../src/policy/index.js';
import type { PolicyAction } from '../src/policy/index.js';

const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const ROUTER = '0x2626664c2603336e57b271c5c0b26f421741e481' as const;
const WETH = '0x4200000000000000000000000000000000000006' as const;
const SAFE_RECIPIENT = '0x2222222222222222222222222222222222222222' as const;
const ATTACKER = '0xdead00000000000000000000000000000000beef' as const;

const STRICT_POLICY = parsePolicyYaml(`
version: "1"
name: strict
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 20
  hourlyUsd: 30
  dailyUsd: 100
  escalateAboveUsd: 10
evm:
  allowedContracts:
    - "${USDC}"
    - "${ROUTER}"
  allowedSelectors:
    - "0x095ea7b3"
    - "0xa9059cbb"
    - "0x38ed1739"
  allowedRecipients:
    - "${SAFE_RECIPIENT}"
  blockInfiniteApproval: true
  maxApprovalAmount: "25000000"
  maxSlippageBps: 100
x402:
  allowedMerchants:
    - "*.trusted.io"
    - "127.0.0.1"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 15
  maxValiditySeconds: 300
erc8004:
  required: true
  minTrustTier: verified
  minReputationScore: 70
`);

const RELAXED_POLICY = parsePolicyYaml(`
version: "1"
name: relaxed
defaultAction: escalate
chains:
  allow: [8453]
limits:
  perTxUsd: 100
  hourlyUsd: 250
  dailyUsd: 1000
  escalateAboveUsd: 50
evm:
  blockInfiniteApproval: true
  maxSlippageBps: 300
x402:
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 100
erc8004:
  required: false
`);

describe('Deterministic policy evaluator and policy-diff replay', () => {
  it('enforces EVM calldata invariants, rolling caps, escalation, and ERC-8004 gates', async () => {
    const attester = createEphemeralAccount();
    const nowMs = 1_760_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);

    const card = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004#1',
        name: 'ResearchAgent',
        description: 'Verified agent',
        operatorAddress: attester.address,
        endpoints: [{ name: 'x402', endpoint: 'https://agent.trusted.io/card', protocol: 'x402' }],
        capabilities: ['x402-payer'],
        trustTier: 'verified',
        reputationScore: 88,
        issuedAt: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
      { account: attester.account },
    );

    const firewall = new PolicyFirewall({
      policy: STRICT_POLICY,
      defaultAgentCard: card,
    });

    // 1. Safe bounded approve -> ALLOW
    const safeApprove = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [ROUTER, 10_000_000n],
    });
    const r1 = await firewall.evaluateAndRecord({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 8,
      to: USDC,
      data: safeApprove,
      timestampMs: nowMs,
    });
    assert.equal(r1.decision.verdict, 'ALLOW');

    // 2. Infinite approve -> DENY
    const infApprove = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [ROUTER, MAX_UINT256],
    });
    const r2 = await firewall.evaluateAndRecord({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 1,
      to: USDC,
      data: infApprove,
      timestampMs: nowMs + 1000,
    });
    assert.equal(r2.decision.verdict, 'DENY');
    assert.ok(r2.decision.reasonCodes.includes('EVM_INFINITE_APPROVAL'));

    // 3. Swap with excessive slippage & attacker recipient -> DENY
    const badSwap = encodeFunctionData({
      abi: UNISWAP_V2_ROUTER_ABI,
      functionName: 'swapExactTokensForTokens',
      args: [1_000_000n, 900_000n, [USDC, WETH], ATTACKER, BigInt(nowSec + 300)],
    });
    const r3 = await firewall.evaluateAndRecord({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 5,
      to: ROUTER,
      data: badSwap,
      expectedAmountOut: 1_000_000n,
      timestampMs: nowMs + 2000,
    });
    assert.equal(r3.decision.verdict, 'DENY');
    assert.ok(r3.decision.reasonCodes.includes('EVM_EXCESSIVE_SLIPPAGE'));
    assert.ok(r3.decision.reasonCodes.includes('EVM_RECIPIENT_NOT_ALLOWED'));

    // 4. Amount above escalation threshold ($12 > $10) but under perTx cap ($20) -> ESCALATE
    const r4 = await firewall.evaluateAndRecord({
      kind: 'x402_payment',
      chainId: 8453,
      amountUsd: 12,
      asset: 'USDC',
      merchant: 'data.trusted.io',
      validitySeconds: 60,
      timestampMs: nowMs + 3000,
    });
    assert.equal(r4.decision.verdict, 'ESCALATE');
    assert.ok(r4.decision.reasonCodes.includes('ESCALATE_AMOUNT_THRESHOLD'));

    // 5. Rolling hourly cap saturation: $8 already spent, spend $10 + $10 = $28 OK, then $5 -> DENY ($33 > $30)
    const r5 = await firewall.evaluateAndRecord({
      kind: 'x402_payment',
      chainId: 8453,
      amountUsd: 10,
      asset: 'USDC',
      merchant: 'data.trusted.io',
      timestampMs: nowMs + 4000,
    });
    assert.equal(r5.decision.verdict, 'ALLOW');

    const r6 = await firewall.evaluateAndRecord({
      kind: 'x402_payment',
      chainId: 8453,
      amountUsd: 10,
      asset: 'USDC',
      merchant: 'data.trusted.io',
      timestampMs: nowMs + 5000,
    });
    assert.equal(r6.decision.verdict, 'ALLOW');

    const r7 = await firewall.evaluateAndRecord({
      kind: 'x402_payment',
      chainId: 8453,
      amountUsd: 5,
      asset: 'USDC',
      merchant: 'data.trusted.io',
      timestampMs: nowMs + 6000,
    });
    assert.equal(r7.decision.verdict, 'DENY');
    assert.ok(r7.decision.reasonCodes.includes('LIMIT_HOURLY_EXCEEDED'));

    // Ledger remains cryptographically valid
    assert.equal(firewall.ledger.verify().valid, true);
  });

  it('replays historical actions across two policies in diffPolicies', async () => {
    const nowMs = 1_760_000_000_000;
    const actions: PolicyAction[] = [
      {
        kind: 'x402_payment',
        chainId: 8453,
        amountUsd: 5,
        asset: 'USDC',
        merchant: 'api.unlisted-vendor.com',
        timestampMs: nowMs,
      },
      {
        kind: 'x402_payment',
        chainId: 8453,
        amountUsd: 40,
        asset: 'USDC',
        merchant: 'api.trusted.io',
        timestampMs: nowMs + 1000,
      },
      {
        kind: 'evm_tx',
        chainId: 8453,
        amountUsd: 1,
        to: USDC,
        data: encodeFunctionData({
          abi: ERC20_ABI,
          functionName: 'approve',
          args: [ROUTER, MAX_UINT256],
        }),
        timestampMs: nowMs + 2000,
      },
    ];

    const diff = await diffPolicies(RELAXED_POLICY, STRICT_POLICY, actions);
    assert.equal(diff.summary.total, 3);
    assert.equal(diff.summary.newlyDenied, 2);
    assert.equal(diff.summary.unchanged, 1); // infinite approve denied by both
    assert.equal(diff.changes.length, 2);
    assert.equal(diff.changes[0]?.baseVerdict, 'ALLOW');
    assert.equal(diff.changes[0]?.candidateVerdict, 'DENY');
  });
});
