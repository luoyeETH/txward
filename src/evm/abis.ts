import type { Abi, AbiFunction } from 'viem';
import { toFunctionSelector } from 'viem';
import type { Hex } from '../types.js';

export const ERC20_ABI = [
  {
    type: 'function',
    name: 'approve',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'spender', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'transfer',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'to', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'transferFrom',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'from', type: 'address' },
      { name: 'to', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'increaseAllowance',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'spender', type: 'address' },
      { name: 'addedValue', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'permit',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'owner', type: 'address' },
      { name: 'spender', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'deadline', type: 'uint256' },
      { name: 'v', type: 'uint8' },
      { name: 'r', type: 'bytes32' },
      { name: 's', type: 'bytes32' },
    ],
    outputs: [],
  },
] as const satisfies Abi;

export const WETH_ABI = [
  {
    type: 'function',
    name: 'deposit',
    stateMutability: 'payable',
    inputs: [],
    outputs: [],
  },
  {
    type: 'function',
    name: 'withdraw',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'wad', type: 'uint256' }],
    outputs: [],
  },
] as const satisfies Abi;

export const UNISWAP_V2_ROUTER_ABI = [
  {
    type: 'function',
    name: 'swapExactTokensForTokens',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'amountIn', type: 'uint256' },
      { name: 'amountOutMin', type: 'uint256' },
      { name: 'path', type: 'address[]' },
      { name: 'to', type: 'address' },
      { name: 'deadline', type: 'uint256' },
    ],
    outputs: [{ name: 'amounts', type: 'uint256[]' }],
  },
  {
    type: 'function',
    name: 'swapExactETHForTokens',
    stateMutability: 'payable',
    inputs: [
      { name: 'amountOutMin', type: 'uint256' },
      { name: 'path', type: 'address[]' },
      { name: 'to', type: 'address' },
      { name: 'deadline', type: 'uint256' },
    ],
    outputs: [{ name: 'amounts', type: 'uint256[]' }],
  },
] as const satisfies Abi;

export const UNISWAP_V3_ROUTER_ABI = [
  {
    type: 'function',
    name: 'exactInputSingle',
    stateMutability: 'payable',
    inputs: [
      {
        name: 'params',
        type: 'tuple',
        components: [
          { name: 'tokenIn', type: 'address' },
          { name: 'tokenOut', type: 'address' },
          { name: 'fee', type: 'uint24' },
          { name: 'recipient', type: 'address' },
          { name: 'deadline', type: 'uint256' },
          { name: 'amountIn', type: 'uint256' },
          { name: 'amountOutMinimum', type: 'uint256' },
          { name: 'sqrtPriceLimitX96', type: 'uint160' },
        ],
      },
    ],
    outputs: [{ name: 'amountOut', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'exactInput',
    stateMutability: 'payable',
    inputs: [
      {
        name: 'params',
        type: 'tuple',
        components: [
          { name: 'path', type: 'bytes' },
          { name: 'recipient', type: 'address' },
          { name: 'deadline', type: 'uint256' },
          { name: 'amountIn', type: 'uint256' },
          { name: 'amountOutMinimum', type: 'uint256' },
        ],
      },
    ],
    outputs: [{ name: 'amountOut', type: 'uint256' }],
  },
] as const satisfies Abi;

export type ContractStandard =
  | 'ERC20'
  | 'WETH'
  | 'UNISWAP_V2'
  | 'UNISWAP_V3'
  | 'CUSTOM'
  | 'NATIVE'
  | 'UNKNOWN';

export interface RegisteredFunction {
  selector: Hex;
  standard: ContractStandard;
  abiName: string;
  item: AbiFunction;
  abi: Abi;
  fixedByteLength?: number;
}

const FIXED_BYTE_LENGTHS: Record<string, number> = {
  '0x095ea7b3': 4 + 32 * 2, // approve(address,uint256)
  '0xa9059cbb': 4 + 32 * 2, // transfer(address,uint256)
  '0x23b872dd': 4 + 32 * 3, // transferFrom(address,address,uint256)
  '0x39509351': 4 + 32 * 2, // increaseAllowance(address,uint256)
  '0xd505accf': 4 + 32 * 7, // permit(...)
  '0xd0e30db0': 4, // deposit()
  '0x2e1a7d4d': 4 + 32, // withdraw(uint256)
  '0x414bf389': 4 + 32 * 8, // exactInputSingle((...))
};

export class AbiRegistry {
  private readonly bySelector = new Map<Hex, RegisteredFunction>();

  constructor(includeBuiltins = true) {
    if (includeBuiltins) {
      this.registerAbi('ERC20', ERC20_ABI, 'ERC20');
      this.registerAbi('WETH', WETH_ABI, 'WETH');
      this.registerAbi('UNISWAP_V2', UNISWAP_V2_ROUTER_ABI, 'UNISWAP_V2');
      this.registerAbi('UNISWAP_V3', UNISWAP_V3_ROUTER_ABI, 'UNISWAP_V3');
    }
  }

  registerAbi(abiName: string, abi: Abi, standard: ContractStandard = 'CUSTOM'): void {
    for (const entry of abi) {
      if (entry.type !== 'function') continue;
      const selector = toFunctionSelector(entry).toLowerCase() as Hex;
      const fixedByteLength = FIXED_BYTE_LENGTHS[selector];
      this.bySelector.set(selector, {
        selector,
        standard,
        abiName,
        item: entry,
        abi: [entry],
        ...(fixedByteLength !== undefined ? { fixedByteLength } : {}),
      });
    }
  }

  lookup(selector: Hex): RegisteredFunction | undefined {
    return this.bySelector.get(selector.toLowerCase() as Hex);
  }

  listSelectors(): Hex[] {
    return [...this.bySelector.keys()].sort();
  }
}

export const defaultAbiRegistry = new AbiRegistry(true);
