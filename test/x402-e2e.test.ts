import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { signAgentCard } from '../src/erc8004/index.js';
import { createEphemeralAccount, signTransferWithAuthorization } from '../src/evm/index.js';
import { PolicyFirewall, parsePolicyYaml } from '../src/policy/index.js';
import {
  BASE_USDC_ADDRESS,
  TxwardBlockedError,
  createProtectedFetch,
  decodeX402ReceiptHeader,
  encodeX402PaymentHeader,
  startMockX402Server,
} from '../src/x402/index.js';

const DEMO_POLICY = parsePolicyYaml(`
version: "1"
name: x402-e2e-policy
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 20
  hourlyUsd: 16
  dailyUsd: 50
  escalateAboveUsd: 5
x402:
  allowedMerchants:
    - "127.0.0.1"
    - "localhost"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 20
  maxValiditySeconds: 300
erc8004:
  required: true
  minTrustTier: verified
  minReputationScore: 80
`);

describe('Live localhost x402 end-to-end payment firewall', () => {
  it('allows valid micropayments with real EIP-3009 crypto, blocks breaches, enforces escalation and rolling caps', async () => {
    const server = await startMockX402Server();
    try {
      const wallet = createEphemeralAccount();
      const nowSec = Math.floor(Date.now() / 1000);
      const card = await signAgentCard(
        {
          erc8004Version: '1.0',
          agentId: 'eip155:8453:0x8004#42',
          name: 'LocalDemoAgent',
          description: 'End-to-end x402 test agent',
          operatorAddress: wallet.address,
          endpoints: [
            { name: 'x402', endpoint: `${server.url}/api/market-data`, protocol: 'x402' },
          ],
          capabilities: ['x402-payer'],
          trustTier: 'verified',
          reputationScore: 95,
          issuedAt: nowSec - 60,
          expiresAt: nowSec + 3600,
        },
        { account: wallet.account },
      );

      const firewall = new PolicyFirewall({
        policy: DEMO_POLICY,
        defaultAgentCard: card,
      });

      let allowEscalation = false;
      const protectedFetch = createProtectedFetch({
        firewall,
        account: wallet.account,
        agentCard: card,
        onEscalate: async () => allowEscalation,
      });

      // 1. $0.25 market data -> ALLOW + real EIP-3009 sign + HTTP 200 settlement receipt
      const okRes = await protectedFetch(`${server.url}/api/market-data`);
      assert.equal(okRes.status, 200);
      const receiptHeader = okRes.headers.get('x-payment-response');
      assert.ok(receiptHeader);
      const receipt = decodeX402ReceiptHeader(receiptHeader);
      assert.equal(receipt.success, true);
      assert.equal(receipt.payer, wallet.address);
      assert.equal(receipt.amount, '250000');
      const data = (await okRes.json()) as { pair: string };
      assert.equal(data.pair, 'ETH/USDC');
      assert.equal(server.settlements.length, 1);

      // 2. $250 whale feed -> DENY before signing!
      await assert.rejects(
        () => protectedFetch(`${server.url}/api/whale-feed`),
        (err: unknown) => {
          assert.ok(err instanceof TxwardBlockedError);
          assert.equal(err.verdict, 'DENY');
          assert.ok(err.decision.reasonCodes.includes('LIMIT_PER_TX_EXCEEDED'));
          return true;
        },
      );
      assert.equal(server.settlements.length, 1);

      // 3. Unwhitelisted exotic asset -> DENY before signing!
      await assert.rejects(
        () => protectedFetch(`${server.url}/api/exotic-token`),
        (err: unknown) => {
          assert.ok(err instanceof TxwardBlockedError);
          assert.equal(err.verdict, 'DENY');
          assert.ok(err.decision.reasonCodes.includes('X402_ASSET_NOT_ALLOWED'));
          return true;
        },
      );
      assert.equal(server.settlements.length, 1);

      // 4. $15 premium report -> ESCALATE (rejected first, then approved)
      await assert.rejects(
        () => protectedFetch(`${server.url}/api/premium-report`),
        (err: unknown) => {
          assert.ok(err instanceof TxwardBlockedError);
          assert.equal(err.verdict, 'ESCALATE');
          return true;
        },
      );
      assert.equal(server.settlements.length, 1);

      allowEscalation = true;
      const escalatedRes = await protectedFetch(`${server.url}/api/premium-report`);
      assert.equal(escalatedRes.status, 200);
      assert.equal(server.settlements.length, 2);

      // 5. Hourly rolling cap is $16; spent $15.25 so far -> another $15 report exceeds hourly cap -> DENY!
      await assert.rejects(
        () => protectedFetch(`${server.url}/api/premium-report`),
        (err: unknown) => {
          assert.ok(err instanceof TxwardBlockedError);
          assert.equal(err.verdict, 'DENY');
          assert.ok(err.decision.reasonCodes.includes('LIMIT_HOURLY_EXCEEDED'));
          return true;
        },
      );

      // Ledger integrity check
      assert.equal(firewall.ledger.verify().valid, true);
      assert.equal(firewall.ledger.getEntries().length, 6);
    } finally {
      await server.close();
    }
  });

  it('rejects replayed nonces and forged signatures at the local x402 facilitator', async () => {
    const server = await startMockX402Server();
    try {
      const wallet = createEphemeralAccount();
      const nowSec = BigInt(Math.floor(Date.now() / 1000));

      const signed = await signTransferWithAuthorization({
        account: wallet.account,
        domain: {
          name: 'USD Coin',
          version: '2',
          chainId: 8453,
          verifyingContract: BASE_USDC_ADDRESS,
        },
        to: server.merchantAddress,
        value: 250_000n,
        validAfter: nowSec - 10n,
        validBefore: nowSec + 120n,
      });

      const validHeader = encodeX402PaymentHeader({
        x402Version: 1,
        scheme: 'exact',
        network: 'base',
        chainId: 8453,
        payload: {
          signature: signed.signature,
          authorization: {
            from: signed.authorization.from,
            to: signed.authorization.to,
            value: signed.authorization.value.toString(),
            validAfter: signed.authorization.validAfter.toString(),
            validBefore: signed.authorization.validBefore.toString(),
            nonce: signed.authorization.nonce,
          },
          domain: signed.domain,
        },
      });

      // First use settles
      const first = await fetch(`${server.url}/api/market-data`, {
        headers: { 'X-PAYMENT': validHeader },
      });
      assert.equal(first.status, 200);

      // Exact replay rejected by facilitator nonce registry
      const replay = await fetch(`${server.url}/api/market-data`, {
        headers: { 'X-PAYMENT': validHeader },
      });
      assert.equal(replay.status, 402);
      const replayBody = (await replay.json()) as {
        verificationErrors?: Array<{ code: string }>;
      };
      assert.ok(replayBody.verificationErrors?.some((e) => e.code === 'EIP3009_NONCE_REPLAYED'));

      // Tampered payload rejected by EIP-712 signature recovery
      const tamperedHeader = encodeX402PaymentHeader({
        x402Version: 1,
        scheme: 'exact',
        network: 'base',
        chainId: 8453,
        payload: {
          signature: signed.signature,
          authorization: {
            from: signed.authorization.from,
            to: signed.authorization.to,
            value: '500000', // altered after signing!
            validAfter: signed.authorization.validAfter.toString(),
            validBefore: signed.authorization.validBefore.toString(),
            nonce: signed.authorization.nonce,
          },
          domain: signed.domain,
        },
      });
      const tampered = await fetch(`${server.url}/api/market-data`, {
        headers: { 'X-PAYMENT': tamperedHeader },
      });
      assert.equal(tampered.status, 402);
      const tamperedBody = (await tampered.json()) as {
        verificationErrors?: Array<{ code: string }>;
      };
      assert.ok(
        tamperedBody.verificationErrors?.some((e) => e.code === 'EIP3009_SIGNER_MISMATCH'),
      );
    } finally {
      await server.close();
    }
  });
});
