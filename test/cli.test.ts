import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { encodeFunctionData } from 'viem';
import { ERC20_ABI, MAX_UINT256 } from '../src/evm/index.js';

const CLI_ENTRY = resolve('dist/cli/index.js');
const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const ROUTER = '0x2626664c2603336e57b271c5c0b26f421741e481' as const;

function runCliProc(args: string[], input?: string) {
  return spawnSync(process.execPath, [CLI_ENTRY, ...args], {
    encoding: 'utf8',
    ...(input !== undefined ? { input } : {}),
  });
}

describe('txward CLI end-to-end', () => {
  it('prints help and version cleanly', () => {
    const ver = execFileSync(process.execPath, [CLI_ENTRY, '--version'], { encoding: 'utf8' });
    assert.match(ver.trim(), /^txward 0\.1\.0$/);

    const help = runCliProc(['--help']);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /demo-x402/);
    assert.match(help.stdout, /mcp-proxy/);
  });

  it('executes check, simulate, diff-policy, verify-ledger, and demo-x402 with accurate exit codes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'txward-cli-'));
    try {
      const strictPath = join(dir, 'strict.yaml');
      const relaxedPath = join(dir, 'relaxed.yaml');
      const corpusPath = join(dir, 'actions.json');
      const ledgerPath = join(dir, 'ledger.jsonl');

      writeFileSync(
        strictPath,
        `version: "1"
name: strict-cli
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 20
  hourlyUsd: 30
  escalateAboveUsd: 10
evm:
  allowedContracts: ["${USDC}"]
  allowedSelectors: ["0x095ea7b3", "0xa9059cbb"]
  blockInfiniteApproval: true
  maxApprovalAmount: "20000000"
x402:
  allowedMerchants: ["api.trusted.io", "127.0.0.1"]
  allowedAssets: ["USDC"]
  maxPaymentUsd: 15
`,
        'utf8',
      );

      writeFileSync(
        relaxedPath,
        `version: "1"
name: relaxed-cli
defaultAction: escalate
chains:
  allow: [8453]
limits:
  perTxUsd: 100
  hourlyUsd: 200
evm:
  blockInfiniteApproval: true
x402:
  allowedAssets: ["USDC"]
  maxPaymentUsd: 100
`,
        'utf8',
      );

      const safeApprove = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, 5_000_000n],
      });
      const infApprove = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, MAX_UINT256],
      });

      // 1. check ALLOW -> exit 0
      const allowRes = runCliProc([
        'check',
        '--policy',
        strictPath,
        '--chain',
        '8453',
        '--to',
        USDC,
        '--data',
        safeApprove,
        '--amount-usd',
        '5',
        '--ledger',
        ledgerPath,
        '--record',
        '--json',
      ]);
      assert.equal(allowRes.status, 0, allowRes.stderr);
      const allowJson = JSON.parse(allowRes.stdout) as { verdict: string };
      assert.equal(allowJson.verdict, 'ALLOW');

      // 2. check DENY (infinite approve) -> exit 2
      const denyRes = runCliProc([
        'check',
        '--policy',
        strictPath,
        '--chain',
        '8453',
        '--to',
        USDC,
        '--data',
        infApprove,
        '--amount-usd',
        '1',
        '--ledger',
        ledgerPath,
        '--record',
        '--json',
      ]);
      assert.equal(denyRes.status, 2);
      const denyJson = JSON.parse(denyRes.stdout) as { verdict: string; reasonCodes: string[] };
      assert.equal(denyJson.verdict, 'DENY');
      assert.ok(denyJson.reasonCodes.includes('EVM_INFINITE_APPROVAL'));

      // 3. check ESCALATE -> exit 3
      const escRes = runCliProc([
        'check',
        '--policy',
        strictPath,
        '--kind',
        'x402_payment',
        '--chain',
        '8453',
        '--merchant',
        'api.trusted.io',
        '--asset',
        'USDC',
        '--amount-usd',
        '12',
        '--json',
      ]);
      assert.equal(escRes.status, 3);

      // 4. verify-ledger VALID -> exit 0; then tamper -> exit 2
      const verifyOk = runCliProc(['verify-ledger', '--ledger', ledgerPath, '--json']);
      assert.equal(verifyOk.status, 0);
      assert.equal((JSON.parse(verifyOk.stdout) as { valid: boolean }).valid, true);

      const tamperedPath = join(dir, 'tampered.jsonl');
      writeFileSync(
        tamperedPath,
        readFileSync(ledgerPath, 'utf8').replace('"amountUsd":5', '"amountUsd":0'),
        'utf8',
      );
      const verifyBad = runCliProc(['verify-ledger', '--ledger', tamperedPath, '--json']);
      assert.equal(verifyBad.status, 2);
      assert.equal((JSON.parse(verifyBad.stdout) as { valid: boolean }).valid, false);

      // 5. simulate & diff-policy
      writeFileSync(
        corpusPath,
        JSON.stringify([
          {
            kind: 'x402_payment',
            chainId: 8453,
            merchant: 'api.trusted.io',
            asset: 'USDC',
            amountUsd: 2,
          },
          {
            kind: 'x402_payment',
            chainId: 8453,
            merchant: 'unknown.vendor.io',
            asset: 'USDC',
            amountUsd: 40,
          },
        ]),
        'utf8',
      );
      const simRes = runCliProc([
        'simulate',
        '--policy',
        strictPath,
        '--input',
        corpusPath,
        '--json',
      ]);
      assert.equal(simRes.status, 2);
      const simJson = JSON.parse(simRes.stdout) as { summary: { allowed: number; denied: number } };
      assert.equal(simJson.summary.allowed, 1);
      assert.equal(simJson.summary.denied, 1);

      const diffRes = runCliProc([
        'diff-policy',
        '--base',
        relaxedPath,
        '--candidate',
        strictPath,
        '--input',
        corpusPath,
        '--json',
      ]);
      assert.equal(diffRes.status, 0);
      const diffJson = JSON.parse(diffRes.stdout) as { summary: { newlyDenied: number } };
      assert.equal(diffJson.summary.newlyDenied, 1);

      // 6. demo-x402 -> exit 0 with real EIP-3009 settlement & blocked breaches
      const demoRes = runCliProc(['demo-x402', '--json']);
      assert.equal(demoRes.status, 0, demoRes.stderr);
      const demoJson = JSON.parse(demoRes.stdout) as {
        settlementsExecuted: number;
        ledgerAudit: { valid: boolean; entryCount: number };
        outcomes: Array<{ verdict: string }>;
      };
      assert.equal(demoJson.settlementsExecuted, 1);
      assert.equal(demoJson.ledgerAudit.valid, true);
      assert.equal(demoJson.ledgerAudit.entryCount, 4);
      assert.deepEqual(
        demoJson.outcomes.map((o) => o.verdict),
        ['ALLOW', 'DENY', 'DENY', 'ESCALATE'],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
