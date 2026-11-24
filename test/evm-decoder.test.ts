import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Abi } from 'viem';
import { encodeFunctionData } from 'viem';
import {
  ERC20_ABI,
  MAX_UINT256,
  UNISWAP_V2_ROUTER_ABI,
  UNISWAP_V3_ROUTER_ABI,
  WETH_ABI,
  decodeCalldata,
} from '../src/evm/index.js';

const SPENDER = '0x1111111254fb6c44bac0bed2854e76f90643097d' as const;
const RECIPIENT = '0x2222222222222222222222222222222222222222' as const;
const ATTACKER = '0xdead00000000000000000000000000000000beef' as const;
const USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as const;
const WETH = '0x4200000000000000000000000000000000000006' as const;

describe('EVM ABI & calldata decoder', () => {
  it('decodes bounded ERC-20 approve without flagging infinite approval', () => {
    const data = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [SPENDER, 50_000_000n],
    });
    const decoded = decodeCalldata(data);
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.standard, 'ERC20');
    assert.equal(decoded.functionName, 'approve');
    assert.equal(decoded.selector, '0x095ea7b3');
    assert.equal(decoded.approval?.spender, SPENDER);
    assert.equal(decoded.approval?.amount, 50_000_000n);
    assert.equal(decoded.approval?.isInfinite, false);
    assert.equal(decoded.findings.length, 0);
  });

  it('detects infinite ERC-20 approve (uint256.max)', () => {
    const data = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [SPENDER, MAX_UINT256],
    });
    const decoded = decodeCalldata(data);
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.approval?.isInfinite, true);
    assert.ok(decoded.findings.some((f) => f.code === 'EVM_INFINITE_APPROVAL'));
  });

  it('decodes ERC-20 transfer and detects recipient spoofing', () => {
    const data = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'transfer',
      args: [ATTACKER, 1_000_000n],
    });
    const decoded = decodeCalldata(data, { expectedRecipient: RECIPIENT });
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.transfer?.to, ATTACKER);
    assert.equal(decoded.transfer?.amount, 1_000_000n);
    assert.ok(decoded.findings.some((f) => f.code === 'EVM_RECIPIENT_SPOOFING'));
  });

  it('decodes WETH withdraw', () => {
    const data = encodeFunctionData({
      abi: WETH_ABI,
      functionName: 'withdraw',
      args: [250_000_000_000_000_000n],
    });
    const decoded = decodeCalldata(data);
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.standard, 'WETH');
    assert.equal(decoded.functionName, 'withdraw');
    assert.equal(decoded.amount, 250_000_000_000_000_000n);
  });

  it('decodes Uniswap V2 swapExactTokensForTokens and computes slippage bps', () => {
    const data = encodeFunctionData({
      abi: UNISWAP_V2_ROUTER_ABI,
      functionName: 'swapExactTokensForTokens',
      args: [1_000_000_000n, 970_000_000n, [USDC, WETH], RECIPIENT, 1_800_000_000n],
    });
    const decoded = decodeCalldata(data, { expectedAmountOut: 1_000_000_000n });
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.standard, 'UNISWAP_V2');
    assert.equal(decoded.swap?.tokenIn, USDC);
    assert.equal(decoded.swap?.tokenOut, WETH);
    assert.equal(decoded.swap?.recipient, RECIPIENT);
    assert.equal(decoded.swap?.computedSlippageBps, 300);
  });

  it('decodes Uniswap V3 exactInputSingle and flags zero amountOutMinimum', () => {
    const data = encodeFunctionData({
      abi: UNISWAP_V3_ROUTER_ABI,
      functionName: 'exactInputSingle',
      args: [
        {
          tokenIn: USDC,
          tokenOut: WETH,
          fee: 500,
          recipient: RECIPIENT,
          deadline: 1_800_000_000n,
          amountIn: 500_000_000n,
          amountOutMinimum: 0n,
          sqrtPriceLimitX96: 0n,
        },
      ],
    });
    const decoded = decodeCalldata(data);
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.standard, 'UNISWAP_V3');
    assert.equal(decoded.swap?.computedSlippageBps, 10_000);
    assert.ok(decoded.findings.some((f) => f.code === 'EVM_ZERO_MIN_OUT'));
  });

  it('supports custom ABI decoding', () => {
    const customAbi = [
      {
        type: 'function',
        name: 'setTreasuryLimit',
        stateMutability: 'nonpayable',
        inputs: [
          { name: 'agent', type: 'address' },
          { name: 'capUsd6', type: 'uint256' },
        ],
        outputs: [],
      },
    ] as const satisfies Abi;
    const data = encodeFunctionData({
      abi: customAbi,
      functionName: 'setTreasuryLimit',
      args: [RECIPIENT, 50_000_000n],
    });
    const decoded = decodeCalldata(data, {
      customAbis: [{ name: 'VaultGuard', abi: customAbi }],
    });
    assert.equal(decoded.status, 'decoded');
    assert.equal(decoded.standard, 'CUSTOM');
    assert.equal(decoded.functionName, 'setTreasuryLimit');
    assert.equal(decoded.args?.capUsd6, '50000000');
  });

  it('rejects malformed, truncated, or padded calldata and detects selector spoofing', () => {
    const shortRes = decodeCalldata('0x095e');
    assert.equal(shortRes.status, 'malformed');
    assert.ok(shortRes.findings.some((f) => f.code === 'EVM_MALFORMED_CALLDATA'));

    const validApprove = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'approve',
      args: [SPENDER, 100n],
    });
    const padded = `${validApprove}deadbeef`;
    const paddedRes = decodeCalldata(padded);
    assert.equal(paddedRes.status, 'malformed');

    const spoofedRes = decodeCalldata(validApprove, { expectedFunction: 'transfer' });
    assert.ok(spoofedRes.findings.some((f) => f.code === 'EVM_SELECTOR_SPOOFING'));
  });
});
