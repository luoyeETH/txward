import { resolve } from 'node:path';
import {
  PolicyFirewall,
  SpendLedger,
  TxwardBlockedError,
  createEphemeralAccount,
  createProtectedFetch,
  decodeX402ReceiptHeader,
  loadPolicyFile,
  signAgentCard,
  startMockX402Server,
} from '../src/index.js';

async function main() {
  const policy = loadPolicyFile(resolve('policies/strict-agent.yaml'));
  const ledger = new SpendLedger();
  const wallet = createEphemeralAccount();
  const server = await startMockX402Server({
    merchantAddress: '0x3333333333333333333333333333333333333333',
  });

  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const agentCard = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004000000000000000000000000000000008004#42',
        name: 'AutonomousMarketBuyer',
        description: 'Local x402 SDK example agent',
        operatorAddress: wallet.address,
        endpoints: [
          {
            name: 'x402',
            endpoint: `${server.url}/api/market-data`,
            protocol: 'x402',
          },
        ],
        capabilities: ['x402-payer'],
        trustTier: 'verified',
        reputationScore: 95,
        issuedAt: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
      { account: wallet.account, chainId: 8453 },
    );

    const firewall = new PolicyFirewall({
      policy,
      ledger,
      defaultAgentCard: agentCard,
    });

    const protectedFetch = createProtectedFetch({
      firewall,
      account: wallet.account,
      agentCard,
    });

    console.log(`Started local mock x402 merchant at ${server.url}`);
    console.log(`Ephemeral payer wallet: ${wallet.address}\n`);

    // 1. Cheap allowed request ($0.25 USDC)
    const okRes = await protectedFetch(`${server.url}/api/market-data`);
    const receipt = decodeX402ReceiptHeader(okRes.headers.get('x-payment-response')!);
    const marketData = (await okRes.json()) as Record<string, unknown>;
    console.log('[ALLOW] /api/market-data -> HTTP', okRes.status);
    console.log('  Settlement tx:', receipt.transactionHash);
    console.log('  Payload:', JSON.stringify(marketData));

    // 2. Policy-denied high-cost endpoint ($250 USDC)
    try {
      await protectedFetch(`${server.url}/api/whale-feed`);
    } catch (err) {
      if (err instanceof TxwardBlockedError) {
        console.log(
          `\n[${err.verdict}] /api/whale-feed blocked before signing:`,
          err.decision.reasonCodes.join(', '),
        );
      } else {
        throw err;
      }
    }

    // 3. Escalated mid-tier endpoint ($15 USDC)
    try {
      await protectedFetch(`${server.url}/api/premium-report`);
    } catch (err) {
      if (err instanceof TxwardBlockedError) {
        console.log(
          `[${err.verdict}] /api/premium-report requires approval:`,
          err.decision.reasonCodes.join(', '),
        );
      } else {
        throw err;
      }
    }

    const audit = ledger.verify();
    console.log(
      `\nLedger audit: valid=${audit.valid} entries=${audit.entryCount} head=${audit.headHash.slice(0, 16)}...`,
    );
  } finally {
    await server.close();
  }
}

void main();
