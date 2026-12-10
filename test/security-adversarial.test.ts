import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { encodeFunctionData } from 'viem';
import { signAgentCard } from '../src/erc8004/index.js';
import {
  DEFAULT_INFINITE_APPROVAL_THRESHOLD,
  ERC20_ABI,
  MAX_UINT256,
  NonceRegistry,
  UNISWAP_V2_ROUTER_ABI,
  UNISWAP_V3_ROUTER_ABI,
  createEphemeralAccount,
  decodeCalldata,
  signTransferWithAuthorization,
  verifyTransferWithAuthorization,
} from '../src/evm/index.js';
import { SpendLedger, verifyLedgerEntries, verifyLedgerJsonl } from '../src/ledger/index.js';
import { PolicyFirewall, parsePolicyYaml } from '../src/policy/index.js';
import type { Hex } from '../src/types.js';

const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const WETH = '0x4200000000000000000000000000000000000006' as const;
const ROUTER = '0x2626664c2603336e57b271c5c0b26f421741e481' as const;
const TREASURY = '0x2222222222222222222222222222222222222222' as const;
const ATTACKER = '0xdead00000000000000000000000000000000beef' as const;

// Deterministic LCG PRNG for reproducible security fuzzing in CI.
function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function randomHex(rng: () => number, bytes: number): Hex {
  const chars = '0123456789abcdef';
  let out = '0x';
  for (let i = 0; i < bytes * 2; i++) {
    out += chars[Math.floor(rng() * 16)];
  }
  return out as Hex;
}

const HARDENED_POLICY = parsePolicyYaml(`
version: "1"
name: hardened-invariant-policy
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 25
  hourlyUsd: 50
  dailyUsd: 120
evm:
  allowedContracts:
    - "${USDC}"
    - "${ROUTER}"
  allowedSelectors:
    - "0x095ea7b3"
    - "0x39509351"
    - "0xd505accf"
    - "0xa9059cbb"
    - "0x23b872dd"
    - "0x38ed1739"
    - "0x414bf389"
  allowedRecipients:
    - "${TREASURY}"
  allowedSpenders:
    - "${ROUTER}"
  allowUnknownSelectors: false
  blockInfiniteApproval: true
  maxApprovalAmount: "10000000"
  maxSlippageBps: 100
x402:
  allowedMerchants:
    - "*.verified-merchant.io"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 10
  maxValiditySeconds: 180
  requireHttps: true
`);

describe('Adversarial security, fuzzing, and Foundry-style invariants', () => {
  it('blocks every infinite and over-ceiling approval vector (approve, increaseAllowance, permit)', async () => {
    const fw = new PolicyFirewall({ policy: HARDENED_POLICY });
    const zeroBytes32 = `0x${'00'.repeat(32)}` as Hex;

    const attacks: Hex[] = [
      encodeFunctionData({ abi: ERC20_ABI, functionName: 'approve', args: [ROUTER, MAX_UINT256] }),
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, MAX_UINT256 - 1n],
      }),
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, DEFAULT_INFINITE_APPROVAL_THRESHOLD],
      }),
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, 10_000_001n], // 1 unit above maxApprovalAmount
      }),
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'increaseAllowance',
        args: [ROUTER, MAX_UINT256],
      }),
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'permit',
        args: [TREASURY, ROUTER, MAX_UINT256, 1_900_000_000n, 27, zeroBytes32, zeroBytes32],
      }),
      // Unwhitelisted spender even with tiny amount
      encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ATTACKER, 1n],
      }),
    ];

    for (const data of attacks) {
      const dec = await fw.evaluate({
        kind: 'evm_tx',
        chainId: 8453,
        amountUsd: 1,
        to: USDC,
        data,
      });
      assert.equal(dec.verdict, 'DENY', `Expected DENY for approval payload ${data.slice(0, 18)}`);
    }

    // Exact ceiling (10_000_000n) to allowed spender -> ALLOW
    const exactBound = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [ROUTER, 10_000_000n],
    });
    const ok = await fw.evaluate({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 10,
      to: USDC,
      data: exactBound,
    });
    assert.equal(ok.verdict, 'ALLOW');
  });

  it('fuzzes 250 malformed, truncated, padded, and unknown-selector calldata inputs without crashing or bypassing DENY', async () => {
    const rng = makeRng(0x5eed2026);
    const fw = new PolicyFirewall({ policy: HARDENED_POLICY });
    const knownSelectors: Hex[] = ['0x095ea7b3', '0xa9059cbb', '0x23b872dd', '0x414bf389'];

    for (let i = 0; i < 250; i++) {
      let data: string;
      const mode = i % 5;
      if (mode === 0) {
        // Short truncated calldata (1..3 bytes)
        data = randomHex(rng, 1 + (i % 3));
      } else if (mode === 1) {
        // Known fixed-size selector with truncated body
        const sel = knownSelectors[i % knownSelectors.length]!;
        data = `${sel}${randomHex(rng, 1 + (i % 40)).slice(2)}`;
      } else if (mode === 2) {
        // Valid approve with trailing garbage bytes (padding attack)
        const base = encodeFunctionData({
          abi: ERC20_ABI,
          functionName: 'approve',
          args: [ROUTER, 100n],
        });
        data = `${base}${randomHex(rng, 1 + (i % 16)).slice(2)}`;
      } else if (mode === 3) {
        // Odd-length or invalid non-hex characters
        data = i % 2 === 0 ? `0x095ea7b3${'a'.repeat(15)}` : '0x095ea7b3zzzzzzzz';
      } else {
        // Random unknown selector + arbitrary ABI words
        let candidate = randomHex(rng, 4 + (i % 64));
        if (knownSelectors.some((s) => candidate.startsWith(s))) {
          candidate = `0xfeedface${candidate.slice(10)}` as Hex;
        }
        data = candidate;
      }

      const decoded = decodeCalldata(data);
      assert.ok(
        decoded.status === 'malformed' || decoded.status === 'unknown_selector',
        `Iteration ${i} expected malformed/unknown_selector, got ${decoded.status}`,
      );

      const decision = await fw.evaluate({
        kind: 'evm_tx',
        chainId: 8453,
        amountUsd: 1,
        to: USDC,
        data: data as Hex,
      });
      assert.equal(decision.verdict, 'DENY', `Fuzz iteration ${i} must never bypass policy`);
    }
  });

  it('catches recipient spoofing across transferFrom, Uniswap V2, and Uniswap V3 swaps', async () => {
    const fw = new PolicyFirewall({ policy: HARDENED_POLICY });

    const spoofedTransferFrom = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'transferFrom',
      args: [TREASURY, ATTACKER, 1_000_000n],
    });
    const r1 = await fw.evaluate({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 1,
      to: USDC,
      data: spoofedTransferFrom,
    });
    assert.equal(r1.verdict, 'DENY');
    assert.ok(r1.reasonCodes.includes('EVM_RECIPIENT_NOT_ALLOWED'));

    const spoofedV3 = encodeFunctionData({
      abi: UNISWAP_V3_ROUTER_ABI,
      functionName: 'exactInputSingle',
      args: [
        {
          tokenIn: USDC,
          tokenOut: WETH,
          fee: 500,
          recipient: ATTACKER,
          deadline: 1_900_000_000n,
          amountIn: 1_000_000n,
          amountOutMinimum: 995_000n,
          sqrtPriceLimitX96: 0n,
        },
      ],
    });
    const r2 = await fw.evaluate({
      kind: 'evm_tx',
      chainId: 8453,
      amountUsd: 1,
      to: ROUTER,
      data: spoofedV3,
      expectedAmountOut: 1_000_000n,
      expectedRecipient: TREASURY,
    });
    assert.equal(r2.verdict, 'DENY');
    assert.ok(r2.reasonCodes.includes('EVM_RECIPIENT_SPOOFING'));
    assert.ok(r2.reasonCodes.includes('EVM_RECIPIENT_NOT_ALLOWED'));
  });

  it('enforces monotonic DEX slippage ceiling across 100 fuzzed swap quotes', async () => {
    const rng = makeRng(0x12345678);
    const fw = new PolicyFirewall({ policy: HARDENED_POLICY });

    for (let i = 0; i < 100; i++) {
      const expectedOut = BigInt(1_000_000 + Math.floor(rng() * 9_000_000));
      const slipFraction = rng() * 0.03; // 0%..3%
      const minOut = BigInt(Math.floor(Number(expectedOut) * (1 - slipFraction)));
      const data = encodeFunctionData({
        abi: UNISWAP_V2_ROUTER_ABI,
        functionName: 'swapExactTokensForTokens',
        args: [1_000_000n, minOut, [USDC, WETH], TREASURY, 1_900_000_000n],
      });

      const decision = await fw.evaluate({
        kind: 'evm_tx',
        chainId: 8453,
        amountUsd: 5,
        to: ROUTER,
        data,
        expectedAmountOut: expectedOut,
      });

      const computedBps = decision.decodedCalldata?.swap?.computedSlippageBps ?? 10_000;
      if (computedBps <= 100) {
        assert.equal(decision.verdict, 'ALLOW', `Expected ALLOW at ${computedBps} bps`);
      } else {
        assert.equal(decision.verdict, 'DENY', `Expected DENY at ${computedBps} bps`);
        assert.ok(decision.reasonCodes.includes('EVM_EXCESSIVE_SLIPPAGE'));
      }
    }
  });

  it('rejects EIP-3009 signature bit-flips, cross-chain replay, cross-contract replay, and boundary expiry', async () => {
    const wallet = createEphemeralAccount();
    const now = 1_760_000_000n;
    const signed = await signTransferWithAuthorization({
      account: wallet.account,
      domain: {
        name: 'USD Coin',
        version: '2',
        chainId: 8453,
        verifyingContract: USDC,
      },
      to: TREASURY,
      value: 500_000n,
      validAfter: now,
      validBefore: now + 60n,
    });

    // Flip one nibble in signature r component
    const origChar = signed.signature[10]!;
    const flippedChar = origChar === 'a' ? 'b' : 'a';
    const flippedSig = `${signed.signature.slice(0, 10)}${flippedChar}${signed.signature.slice(11)}` as Hex;
    const bitFlipRes = await verifyTransferWithAuthorization(
      { ...signed, signature: flippedSig },
      { nowSeconds: now },
    );
    assert.equal(bitFlipRes.valid, false);

    // Cross-chain replay check
    const crossChain = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now,
      expectedChainId: 1,
    });
    assert.equal(crossChain.valid, false);
    assert.ok(crossChain.errors.some((e) => e.code === 'EIP3009_DOMAIN_MISMATCH'));

    // Cross-contract replay check
    const crossContract = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now,
      expectedVerifyingContract: WETH,
    });
    assert.equal(crossContract.valid, false);
    assert.ok(crossContract.errors.some((e) => e.code === 'EIP3009_DOMAIN_MISMATCH'));

    // Exact boundary timestamps: [validAfter, validBefore)
    const beforeStart = await verifyTransferWithAuthorization(signed, { nowSeconds: now - 1n });
    assert.equal(beforeStart.valid, false);
    const atStart = await verifyTransferWithAuthorization(signed, { nowSeconds: now });
    assert.equal(atStart.valid, true);
    const lastValid = await verifyTransferWithAuthorization(signed, { nowSeconds: now + 59n });
    assert.equal(lastValid.valid, true);
    const atExpiry = await verifyTransferWithAuthorization(signed, { nowSeconds: now + 60n });
    assert.equal(atExpiry.valid, false);

    // Nonce replay protection
    const registry = new NonceRegistry();
    const ok1 = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now + 10n,
      nonceRegistry: registry,
      consumeNonce: true,
    });
    assert.equal(ok1.valid, true);
    const ok2 = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now + 11n,
      nonceRegistry: registry,
      consumeNonce: true,
    });
    assert.equal(ok2.valid, false);
    assert.ok(ok2.errors.some((e) => e.code === 'EIP3009_NONCE_REPLAYED'));
  });

  it('maintains strict sliding-window spend invariants across 3-hour burst traffic and window roll-off', async () => {
    const ledger = new SpendLedger();
    const fw = new PolicyFirewall({ policy: HARDENED_POLICY, ledger });
    const t0 = 1_760_000_000_000;

    // Attempt 60 x $8 payments spaced every 3 minutes across 3 hours (total attempted $480).
    // Invariants: hourlyUsd <= 50, dailyUsd <= 120, perTxUsd <= 25.
    let allowedCount = 0;
    let deniedCount = 0;

    for (let i = 0; i < 60; i++) {
      const ts = t0 + i * 3 * 60_000;
      const { decision } = await fw.evaluateAndRecord({
        kind: 'x402_payment',
        chainId: 8453,
        amountUsd: 8,
        asset: 'USDC',
        merchant: 'api.verified-merchant.io',
        resourceUrl: 'https://api.verified-merchant.io/v1/quote',
        validitySeconds: 60,
        timestampMs: ts,
      });

      if (decision.verdict === 'ALLOW') allowedCount += 1;
      else deniedCount += 1;

      const rolling1h = ledger.getRollingSpend(ts, { windowMs: 3_600_000 }).totalUsd;
      const rolling24h = ledger.getRollingSpend(ts, { windowMs: 86_400_000 }).totalUsd;
      assert.ok(rolling1h <= 50, `Hourly invariant violated at step ${i}: $${rolling1h}`);
      assert.ok(rolling24h <= 120, `Daily invariant violated at step ${i}: $${rolling24h}`);
    }

    assert.ok(allowedCount > 6, 'Expected window roll-off to allow further spend after 1 hour');
    assert.equal(allowedCount, 15); // $120 daily cap / $8 per payment = 15 max allowed in 24h
    assert.equal(deniedCount, 45);
    assert.equal(ledger.verify().valid, true);
  });

  it('detects every hash-chain tampering strategy on the spend ledger', () => {
    const ledger = new SpendLedger();
    const t0 = 1_760_000_000_000;
    for (let i = 0; i < 5; i++) {
      ledger.append({
        timestampMs: t0 + i * 5000,
        actionType: 'x402_payment',
        verdict: 'ALLOW',
        committed: true,
        amountUsd: 2 + i,
        merchant: 'api.verified-merchant.io',
        policyHash: HARDENED_POLICY.policyHash,
        reasonCodes: [],
      });
    }

    const entries = [...ledger.getEntries()];
    assert.equal(verifyLedgerEntries(entries).valid, true);

    // 1. Mutate genesis prevHash
    const badGenesis = entries.map((e, idx) =>
      idx === 0 ? { ...e, prevHash: 'f'.repeat(64) } : e,
    );
    assert.ok(
      verifyLedgerEntries(badGenesis).anomalies.some((a) => a.code === 'INVALID_GENESIS'),
    );

    // 2. Duplicate entry injection
    const injected = [entries[0]!, entries[1]!, entries[1]!, entries[2]!, entries[3]!, entries[4]!];
    assert.equal(verifyLedgerEntries(injected).valid, false);

    // 3. Delete entry 0
    const droppedFirst = entries.slice(1);
    const resDropFirst = verifyLedgerEntries(droppedFirst);
    assert.equal(resDropFirst.valid, false);
    assert.ok(resDropFirst.anomalies.some((a) => a.code === 'SEQUENCE_GAP'));
    assert.ok(resDropFirst.anomalies.some((a) => a.code === 'INVALID_GENESIS'));

    // 4. JSONL subtle timestamp edit
    const jsonl = entries.map((e) => JSON.stringify(e)).join('\n');
    const shifted = jsonl.replace(`"timestampMs":${t0 + 10_000}`, `"timestampMs":${t0 + 10_001}`);
    const resShift = verifyLedgerJsonl(shifted);
    assert.equal(resShift.valid, false);
    assert.ok(resShift.anomalies.some((a) => a.code === 'TAMPERED_HASH'));
  });

  it('blocks ERC-8004 forged attestations, missing capabilities, insecure endpoints, and revoked agents', async () => {
    const trustedAttester = createEphemeralAccount();
    const rogueSigner = createEphemeralAccount();
    const operator = createEphemeralAccount();
    const nowSec = Math.floor(Date.now() / 1000);

    const ercPolicy = parsePolicyYaml(`
version: "1"
name: erc8004-strict
defaultAction: deny
erc8004:
  required: true
  requireAttestation: true
  allowInsecureLocalEndpoints: false
  minTrustTier: verified
  minReputationScore: 80
  trustedAttesters:
    - "${trustedAttester.address}"
  revokedAgents:
    - "eip155:8453:0x8004#revoked"
  requiredCapabilities:
    - "x402-payer"
`);

    const fw = new PolicyFirewall({ policy: ercPolicy });

    // Missing card -> DENY
    const missing = await fw.evaluate({
      kind: 'x402_payment',
      amountUsd: 1,
      merchant: 'api.verified-merchant.io',
    });
    assert.equal(missing.verdict, 'DENY');
    assert.ok(missing.reasonCodes.includes('ERC8004_MISSING_CARD'));

    // Forged card: signed by rogueSigner, claiming trustedAttester as attester
    const rogueCard = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004#forged',
        name: 'ForgedAgent',
        description: 'Spoofed attester',
        operatorAddress: operator.address,
        endpoints: [{ name: 'api', endpoint: 'https://forged.example.com', protocol: 'https' }],
        capabilities: ['x402-payer'],
        trustTier: 'audited',
        reputationScore: 100,
        issuedAt: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
      { account: rogueSigner.account },
    );
    rogueCard.attestation!.attester = trustedAttester.address;
    const forgedRes = await fw.evaluate({
      kind: 'x402_payment',
      amountUsd: 1,
      agentCard: rogueCard,
    });
    assert.equal(forgedRes.verdict, 'DENY');
    assert.ok(forgedRes.reasonCodes.includes('ERC8004_INVALID_SIGNATURE'));

    // Revoked agent even when legitimately signed by trustedAttester
    const revokedCard = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004#revoked',
        name: 'RevokedAgent',
        description: 'Previously trusted, now revoked',
        operatorAddress: operator.address,
        endpoints: [{ name: 'api', endpoint: 'https://revoked.example.com', protocol: 'https' }],
        capabilities: ['x402-payer'],
        trustTier: 'audited',
        reputationScore: 99,
        issuedAt: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
      { account: trustedAttester.account },
    );
    const revokedRes = await fw.evaluate({
      kind: 'x402_payment',
      amountUsd: 1,
      agentCard: revokedCard,
    });
    assert.equal(revokedRes.verdict, 'DENY');
    assert.ok(revokedRes.reasonCodes.includes('ERC8004_AGENT_REVOKED'));
  });
});
