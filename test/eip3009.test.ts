import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  NonceRegistry,
  createEphemeralAccount,
  signTransferWithAuthorization,
  verifyTransferWithAuthorization,
} from '../src/evm/index.js';

const USDC_BASE = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const MERCHANT = '0x3333333333333333333333333333333333333333' as const;
const ATTACKER = '0xdead00000000000000000000000000000000beef' as const;

const DOMAIN = {
  name: 'USD Coin',
  version: '2',
  chainId: 8453,
  verifyingContract: USDC_BASE,
} as const;

describe('EIP-712 / EIP-3009 TransferWithAuthorization', () => {
  it('signs and cryptographically verifies a valid TransferWithAuthorization', async () => {
    const wallet = createEphemeralAccount();
    const now = 1_760_000_000n;
    const signed = await signTransferWithAuthorization({
      account: wallet.account,
      domain: DOMAIN,
      to: MERCHANT,
      value: 250_000n,
      validAfter: now - 10n,
      validBefore: now + 300n,
    });

    const registry = new NonceRegistry();
    const res = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now,
      expectedTo: MERCHANT,
      minValue: 250_000n,
      expectedChainId: 8453,
      expectedVerifyingContract: USDC_BASE,
      nonceRegistry: registry,
      consumeNonce: true,
    });

    assert.equal(res.valid, true);
    assert.equal(res.recoveredAddress, wallet.address);
    assert.equal(res.errors.length, 0);
    assert.equal(registry.size, 1);
  });

  it('rejects tampered value or recipient after signing', async () => {
    const wallet = createEphemeralAccount();
    const now = 1_760_000_000n;
    const signed = await signTransferWithAuthorization({
      account: wallet.account,
      domain: DOMAIN,
      to: MERCHANT,
      value: 250_000n,
      validAfter: now - 10n,
      validBefore: now + 300n,
    });

    const tamperedValue = {
      ...signed,
      authorization: { ...signed.authorization, value: 999_999_999n },
    };
    const resVal = await verifyTransferWithAuthorization(tamperedValue, { nowSeconds: now });
    assert.equal(resVal.valid, false);
    assert.ok(resVal.errors.some((e) => e.code === 'EIP3009_SIGNER_MISMATCH'));

    const tamperedRecipient = {
      ...signed,
      authorization: { ...signed.authorization, to: ATTACKER },
    };
    const resTo = await verifyTransferWithAuthorization(tamperedRecipient, { nowSeconds: now });
    assert.equal(resTo.valid, false);
    assert.ok(resTo.errors.some((e) => e.code === 'EIP3009_SIGNER_MISMATCH'));
  });

  it('rejects expired, not-yet-valid, and replayed authorizations', async () => {
    const wallet = createEphemeralAccount();
    const now = 1_760_000_000n;
    const signed = await signTransferWithAuthorization({
      account: wallet.account,
      domain: DOMAIN,
      to: MERCHANT,
      value: 100_000n,
      validAfter: now + 10n,
      validBefore: now + 60n,
    });

    const tooEarly = await verifyTransferWithAuthorization(signed, { nowSeconds: now });
    assert.equal(tooEarly.valid, false);
    assert.ok(tooEarly.errors.some((e) => e.code === 'EIP3009_NOT_YET_VALID'));

    const expired = await verifyTransferWithAuthorization(signed, { nowSeconds: now + 60n });
    assert.equal(expired.valid, false);
    assert.ok(expired.errors.some((e) => e.code === 'EIP3009_EXPIRED'));

    const registry = new NonceRegistry();
    const first = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now + 20n,
      nonceRegistry: registry,
      consumeNonce: true,
    });
    assert.equal(first.valid, true);

    const replay = await verifyTransferWithAuthorization(signed, {
      nowSeconds: now + 25n,
      nonceRegistry: registry,
      consumeNonce: true,
    });
    assert.equal(replay.valid, false);
    assert.ok(replay.errors.some((e) => e.code === 'EIP3009_NONCE_REPLAYED'));
  });
});
