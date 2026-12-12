import { performance } from 'node:perf_hooks';
import { resolve } from 'node:path';
import { encodeFunctionData } from 'viem';
import {
  ERC20_ABI,
  PolicyFirewall,
  SpendLedger,
  UNISWAP_V3_ROUTER_ABI,
  createEphemeralAccount,
  decodeCalldata,
  loadPolicyFile,
  signAgentCard,
  signTransferWithAuthorization,
  verifyAgentCard,
  verifyTransferWithAuthorization,
} from '../src/index.js';

const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const WETH = '0x4200000000000000000000000000000000000006' as const;
const ROUTER = '0x2626664c2603336e57b271c5c0b26f421741e481' as const;
const TREASURY = '0x2222222222222222222222222222222222222222' as const;

interface BenchStats {
  name: string;
  iterations: number;
  p50Us: number;
  p95Us: number;
  p99Us: number;
  opsPerSec: number;
}

function summarize(name: string, samplesUs: number[], totalMs: number): BenchStats {
  const sorted = [...samplesUs].sort((a, b) => a - b);
  const pct = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] ?? 0;
  return {
    name,
    iterations: samplesUs.length,
    p50Us: Math.round(pct(0.5) * 10) / 10,
    p95Us: Math.round(pct(0.95) * 10) / 10,
    p99Us: Math.round(pct(0.99) * 10) / 10,
    opsPerSec: Math.round((samplesUs.length / totalMs) * 1000),
  };
}

async function benchAsync(
  name: string,
  iterations: number,
  fn: () => Promise<void> | void,
): Promise<BenchStats> {
  // Warmup
  const warmup = Math.min(25, Math.max(5, Math.floor(iterations / 20)));
  for (let i = 0; i < warmup; i++) {
    await fn();
  }
  const samplesUs: number[] = [];
  const totalStart = performance.now();
  for (let i = 0; i < iterations; i++) {
    const s = performance.now();
    await fn();
    samplesUs.push((performance.now() - s) * 1000);
  }
  const totalMs = performance.now() - totalStart;
  return summarize(name, samplesUs, totalMs);
}

async function main() {
  const policy = loadPolicyFile(resolve('policies/strict-agent.yaml'));
  const firewall = new PolicyFirewall({ policy });
  const wallet = createEphemeralAccount();

  const approveData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'approve',
    args: [ROUTER, 5_000_000n],
  });

  const swapData = encodeFunctionData({
    abi: UNISWAP_V3_ROUTER_ABI,
    functionName: 'exactInputSingle',
    args: [
      {
        tokenIn: USDC,
        tokenOut: WETH,
        fee: 500,
        recipient: TREASURY,
        deadline: 1_900_000_000n,
        amountIn: 5_000_000n,
        amountOutMinimum: 995_000n,
        sqrtPriceLimitX96: 0n,
      },
    ],
  });

  const results: BenchStats[] = [];

  results.push(
    await benchAsync('EVM calldata decode (ERC-20 approve)', 5000, () => {
      decodeCalldata(approveData);
    }),
  );

  results.push(
    await benchAsync('EVM calldata decode (Uniswap V3 swap)', 5000, () => {
      decodeCalldata(swapData, { expectedAmountOut: 1_000_000n });
    }),
  );

  results.push(
    await benchAsync('PolicyFirewall.evaluate (EVM swap + invariants)', 5000, async () => {
      await firewall.evaluate({
        kind: 'evm_tx',
        chainId: 8453,
        amountUsd: 5,
        to: ROUTER,
        data: swapData,
        expectedAmountOut: 1_000_000n,
      });
    }),
  );

  // Hash-chained ledger append & full chain verify (1,000 entries)
  const ledger = new SpendLedger();
  const appendSamples: number[] = [];
  const appendStart = performance.now();
  const baseTs = 1_760_000_000_000;
  for (let i = 0; i < 1000; i++) {
    const s = performance.now();
    ledger.append({
      timestampMs: baseTs + i * 1000,
      actionType: 'x402_payment',
      verdict: 'ALLOW',
      committed: true,
      amountUsd: 0.25,
      merchant: 'quotes.verified-data.io',
      policyHash: policy.policyHash,
      reasonCodes: [],
    });
    appendSamples.push((performance.now() - s) * 1000);
  }
  results.push(
    summarize('SpendLedger.append (SHA-256 chain)', appendSamples, performance.now() - appendStart),
  );

  results.push(
    await benchAsync('SpendLedger.verify (1,000-entry chain)', 50, () => {
      const check = ledger.verify();
      if (!check.valid) throw new Error('Ledger verification unexpectedly failed');
    }),
  );

  // Real EIP-3009 secp256k1 sign + verify
  const domain = {
    name: 'USD Coin',
    version: '2',
    chainId: 8453,
    verifyingContract: USDC,
  };
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  results.push(
    await benchAsync('EIP-3009 sign + verify (secp256k1)', 100, async () => {
      const signed = await signTransferWithAuthorization({
        account: wallet.account,
        domain,
        to: TREASURY,
        value: 250_000n,
        validAfter: nowSec - 10n,
        validBefore: nowSec + 300n,
      });
      const verified = await verifyTransferWithAuthorization(signed, { nowSeconds: nowSec });
      if (!verified.valid) throw new Error('EIP-3009 verification failed');
    }),
  );

  // Real ERC-8004 agent card EIP-712 verification
  const card = await signAgentCard(
    {
      erc8004Version: '1.0',
      agentId: 'eip155:8453:0x8004#bench',
      name: 'BenchAgent',
      description: 'Benchmark agent card',
      operatorAddress: wallet.address,
      endpoints: [{ name: 'x402', endpoint: 'https://agent.verified-data.io/card', protocol: 'x402' }],
      capabilities: ['x402-payer'],
      trustTier: 'verified',
      reputationScore: 95,
      issuedAt: Number(nowSec) - 60,
      expiresAt: Number(nowSec) + 3600,
    },
    { account: wallet.account, chainId: 8453 },
  );
  results.push(
    await benchAsync('ERC-8004 card EIP-712 verify + gate', 100, async () => {
      const res = await verifyAgentCard(card, {
        nowSeconds: Number(nowSec),
        trustGate: { minTrustTier: 'verified', minReputationScore: 80 },
      });
      if (!res.passedTrustGate) throw new Error('ERC-8004 check failed');
    }),
  );

  console.log(`txward Benchmark (Node ${process.version}, ${process.platform}/${process.arch})\n`);
  console.log(
    '| Operation | Iterations | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) |',
  );
  console.log('| --- | ---: | ---: | ---: | ---: | ---: |');
  for (const r of results) {
    console.log(
      `| ${r.name} | ${r.iterations} | ${r.p50Us} | ${r.p95Us} | ${r.p99Us} | ${r.opsPerSec.toLocaleString('en-US')} |`,
    );
  }
}

void main();
