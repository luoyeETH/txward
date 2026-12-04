import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  atomicAmountToUsd,
  decodeX402PaymentHeader,
  encodeX402PaymentHeader,
  parseX402Challenge,
  resolveNetworkChainId,
} from '../src/x402/index.js';

const USDC_BASE = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const MERCHANT = '0x3333333333333333333333333333333333333333' as const;

describe('x402 challenge parser and wire protocol codecs', () => {
  it('parses standard x402 challenge and resolves chainId and USD conversion', () => {
    const challenge = parseX402Challenge({
      x402Version: 1,
      accepts: [
        {
          scheme: 'exact',
          network: 'base',
          maxAmountRequired: '250000',
          resource: 'http://127.0.0.1:8402/api/market-data',
          description: 'Live orderbook snapshot',
          payTo: MERCHANT,
          maxTimeoutSeconds: 120,
          asset: USDC_BASE,
          extra: { name: 'USD Coin', version: '2' },
        },
      ],
    });

    assert.equal(challenge.accepts.length, 1);
    const req = challenge.accepts[0]!;
    assert.equal(req.chainId, 8453);
    assert.equal(req.assetSymbol, 'USDC');
    assert.equal(req.decimals, 6);
    assert.equal(atomicAmountToUsd(BigInt(req.maxAmountRequired), req), 0.25);
    assert.equal(resolveNetworkChainId('eip155:84532'), 84532);
  });

  it('round-trips base64 X-PAYMENT headers', () => {
    const encoded = encodeX402PaymentHeader({
      x402Version: 1,
      scheme: 'exact',
      network: 'base',
      chainId: 8453,
      payload: {
        signature: '0x1234',
        authorization: {
          from: MERCHANT,
          to: MERCHANT,
          value: '250000',
          validAfter: '0',
          validBefore: '1900000000',
          nonce: `0x${'ab'.repeat(32)}`,
        },
        domain: {
          name: 'USD Coin',
          version: '2',
          chainId: 8453,
          verifyingContract: USDC_BASE,
        },
      },
    });
    const decoded = decodeX402PaymentHeader(encoded);
    assert.equal(decoded.chainId, 8453);
    assert.equal(decoded.payload.authorization.value, '250000');
  });
});
