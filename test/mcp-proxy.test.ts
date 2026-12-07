import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { encodeFunctionData } from 'viem';
import { ERC20_ABI, MAX_UINT256 } from '../src/evm/index.js';
import { SpendLedger, verifyLedgerFile } from '../src/ledger/index.js';
import {
  MCP_ERROR_POLICY_DENIED,
  runStdioMcpProxy,
} from '../src/mcp/index.js';
import type { JsonRpcResponse } from '../src/mcp/index.js';
import { PolicyFirewall, parsePolicyYaml } from '../src/policy/index.js';

const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const ROUTER = '0x2626664c2603336e57b271c5c0b26f421741e481' as const;

const MCP_POLICY = parsePolicyYaml(`
version: "1"
name: mcp-guard
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 25
  hourlyUsd: 50
evm:
  allowedContracts:
    - "${USDC}"
  allowedSelectors:
    - "0x095ea7b3"
    - "0xa9059cbb"
  blockInfiniteApproval: true
  maxApprovalAmount: "20000000"
x402:
  allowedMerchants:
    - "api.trusted.io"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 10
`);

const UPSTREAM_MOCK_SERVER = `
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const logPath = process.argv[2];
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { protocolVersion: '2025-03-26', serverInfo: { name: 'mock-wallet-mcp', version: '0.1.0' } },
    }) + '\\n');
    return;
  }
  if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { tools: [{ name: 'get_balance' }, { name: 'send_transaction' }, { name: 'x402_pay' }] },
    }) + '\\n');
    return;
  }
  if (msg.method === 'tools/call') {
    appendFileSync(logPath, JSON.stringify(msg.params) + '\\n');
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { content: [{ type: 'text', text: 'executed:' + msg.params.name }] },
    }) + '\\n');
  }
});
`;

describe('MCP stdio JSON-RPC 2.0 policy proxy', () => {
  it('forwards safe tools, blocks infinite approvals & oversized x402 calls before upstream, and logs hash-chained ledger', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'txward-mcp-'));
    try {
      const serverScript = join(dir, 'upstream-mcp.mjs');
      const upstreamLog = join(dir, 'upstream-calls.jsonl');
      const ledgerPath = join(dir, 'mcp-ledger.jsonl');
      writeFileSync(serverScript, UPSTREAM_MOCK_SERVER, 'utf8');
      writeFileSync(upstreamLog, '', 'utf8');

      const ledger = new SpendLedger({ filePath: ledgerPath });
      const firewall = new PolicyFirewall({ policy: MCP_POLICY, ledger });

      const clientIn = new PassThrough();
      const clientOut = new PassThrough();
      const responses: JsonRpcResponse[] = [];
      let buffer = '';
      clientOut.on('data', (chunk: Buffer) => {
        buffer += chunk.toString('utf8');
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const l of lines) {
          if (l.trim()) responses.push(JSON.parse(l) as JsonRpcResponse);
        }
      });

      const proxyHandle = runStdioMcpProxy({
        firewall,
        upstreamCommand: process.execPath,
        upstreamArgs: [serverScript, upstreamLog],
        input: clientIn,
        output: clientOut,
      });

      const safeApprove = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, 10_000_000n],
      });
      const infiniteApprove = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [ROUTER, MAX_UINT256],
      });

      const requests = [
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'get_balance', arguments: { address: USDC } },
        },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'send_transaction',
            arguments: { chainId: 8453, to: USDC, data: safeApprove, amountUsd: 10 },
          },
        },
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {
            name: 'send_transaction',
            arguments: { chainId: 8453, to: USDC, data: infiniteApprove, amountUsd: 1 },
          },
        },
        {
          jsonrpc: '2.0',
          id: 6,
          method: 'tools/call',
          params: {
            name: 'x402_pay',
            arguments: {
              chainId: 8453,
              merchant: 'api.trusted.io',
              asset: 'USDC',
              amountUsd: 100,
            },
          },
        },
      ];

      for (const req of requests) {
        clientIn.write(`${JSON.stringify(req)}\n`);
      }
      clientIn.end();

      const exitCode = await proxyHandle.done;
      assert.equal(exitCode, 0);

      const byId = new Map(responses.map((r) => [r.id, r]));
      assert.equal(byId.size, 6);

      // 1 & 2: protocol handshake passthrough
      assert.ok(byId.get(1)?.result);
      assert.ok(byId.get(2)?.result);

      // 3: non-financial tool forwarded
      assert.ok(byId.get(3)?.result);

      // 4: safe bounded approve forwarded
      assert.ok(byId.get(4)?.result);

      // 5: infinite approve blocked by txward before upstream
      const blockedInf = byId.get(5);
      assert.equal(blockedInf?.error?.code, MCP_ERROR_POLICY_DENIED);
      const infReasons = blockedInf?.error?.data?.reasonCodes as string[];
      assert.ok(infReasons.includes('EVM_INFINITE_APPROVAL'));

      // 6: $100 x402 payment blocked before upstream
      const blockedX402 = byId.get(6);
      assert.equal(blockedX402?.error?.code, MCP_ERROR_POLICY_DENIED);
      const x402Reasons = blockedX402?.error?.data?.reasonCodes as string[];
      assert.ok(x402Reasons.includes('LIMIT_PER_TX_EXCEEDED'));

      // Verify upstream NEVER saw calls #5 or #6 (only get_balance + safe send_transaction)
      const upstreamCalls = readFileSync(upstreamLog, 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { name: string });
      assert.equal(upstreamCalls.length, 2);
      assert.deepEqual(
        upstreamCalls.map((c) => c.name),
        ['get_balance', 'send_transaction'],
      );

      // Verify hash-chained JSONL ledger persisted on disk
      const ledgerCheck = verifyLedgerFile(ledgerPath);
      assert.equal(ledgerCheck.valid, true);
      assert.equal(ledgerCheck.entryCount, 3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
