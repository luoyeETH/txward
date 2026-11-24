import type { Abi } from 'viem';
import { decodeFunctionData } from 'viem';
import type { Address, Hex } from '../types.js';
import { normalizeAddress } from '../types.js';
import type { ContractStandard } from './abis.js';
import { AbiRegistry, defaultAbiRegistry } from './abis.js';

export const MAX_UINT256 = (1n << 256n) - 1n;
export const DEFAULT_INFINITE_APPROVAL_THRESHOLD = 1n << 255n;

export interface CalldataFinding {
  code: string;
  severity: 'high' | 'medium' | 'info';
  message: string;
}

export interface DecodedApproval {
  spender: Address;
  amount: bigint;
  owner?: Address;
  deadline?: bigint;
  isInfinite: boolean;
  isIncreaseAllowance: boolean;
}

export interface DecodedTransfer {
  from?: Address;
  to: Address;
  amount: bigint;
}

export interface DecodedSwap {
  protocol: 'UNISWAP_V2' | 'UNISWAP_V3';
  tokenIn?: Address;
  tokenOut?: Address;
  amountIn?: bigint;
  amountOutMin: bigint;
  recipient: Address;
  deadline?: bigint;
  expectedAmountOut?: bigint;
  computedSlippageBps?: number;
}

export interface DecodedCalldata {
  status: 'decoded' | 'native_transfer' | 'unknown_selector' | 'malformed';
  rawData: Hex;
  byteLength: number;
  selector?: Hex;
  standard: ContractStandard;
  functionName?: string;
  abiName?: string;
  args?: Record<string, unknown>;
  recipient?: Address;
  spender?: Address;
  amount?: bigint;
  approval?: DecodedApproval;
  transfer?: DecodedTransfer;
  swap?: DecodedSwap;
  findings: CalldataFinding[];
}

export interface DecodeCalldataOptions {
  registry?: AbiRegistry;
  customAbis?: Array<{ name: string; abi: Abi }>;
  infiniteApprovalThreshold?: bigint;
  expectedSelector?: Hex;
  expectedFunction?: string;
  expectedAmountOut?: bigint;
  expectedRecipient?: Address;
}

function serializeArgValue(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.map(serializeArgValue);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = serializeArgValue(v);
    }
    return out;
  }
  return value;
}

function computeSlippageBps(amountOutMin: bigint, expectedAmountOut?: bigint): number | undefined {
  if (amountOutMin === 0n) {
    return 10_000;
  }
  if (expectedAmountOut === undefined || expectedAmountOut <= 0n) {
    return undefined;
  }
  if (amountOutMin >= expectedAmountOut) {
    return 0;
  }
  const diff = expectedAmountOut - amountOutMin;
  // Ceiling basis points so rounding never understates slippage risk.
  const bps = (diff * 10_000n + expectedAmountOut - 1n) / expectedAmountOut;
  return Number(bps > 10_000n ? 10_000n : bps);
}

export function decodeCalldata(
  rawInput: string | Hex | undefined,
  options: DecodeCalldataOptions = {},
): DecodedCalldata {
  const findings: CalldataFinding[] = [];
  const trimmed = (rawInput ?? '0x').trim();

  if (trimmed === '' || trimmed === '0x') {
    return {
      status: 'native_transfer',
      rawData: '0x',
      byteLength: 0,
      standard: 'NATIVE',
      findings,
    };
  }

  if (!/^0x[0-9a-fA-F]*$/.test(trimmed) || trimmed.length % 2 !== 0) {
    findings.push({
      code: 'EVM_MALFORMED_CALLDATA',
      severity: 'high',
      message: 'Calldata is not valid even-length hexadecimal',
    });
    return {
      status: 'malformed',
      rawData: (trimmed.startsWith('0x') ? trimmed : `0x${trimmed}`) as Hex,
      byteLength: Math.floor(Math.max(0, trimmed.length - 2) / 2),
      standard: 'UNKNOWN',
      findings,
    };
  }

  const rawData = trimmed.toLowerCase() as Hex;
  const byteLength = (rawData.length - 2) / 2;

  if (byteLength < 4) {
    findings.push({
      code: 'EVM_MALFORMED_CALLDATA',
      severity: 'high',
      message: `Calldata too short for a 4-byte function selector (${byteLength} bytes)`,
    });
    return {
      status: 'malformed',
      rawData,
      byteLength,
      standard: 'UNKNOWN',
      findings,
    };
  }

  const selector = rawData.slice(0, 10) as Hex;

  if (options.expectedSelector && options.expectedSelector.toLowerCase() !== selector) {
    findings.push({
      code: 'EVM_SELECTOR_SPOOFING',
      severity: 'high',
      message: `Selector mismatch: expected ${options.expectedSelector.toLowerCase()}, got ${selector}`,
    });
  }

  let registry = options.registry ?? defaultAbiRegistry;
  if (options.customAbis && options.customAbis.length > 0) {
    const derived = new AbiRegistry(true);
    for (const custom of options.customAbis) {
      derived.registerAbi(custom.name, custom.abi, 'CUSTOM');
    }
    registry = derived;
  }

  const registered = registry.lookup(selector);
  if (!registered) {
    findings.push({
      code: 'EVM_UNKNOWN_SELECTOR',
      severity: 'medium',
      message: `Unrecognized 4-byte function selector ${selector}`,
    });
    return {
      status: 'unknown_selector',
      rawData,
      byteLength,
      selector,
      standard: 'UNKNOWN',
      findings,
    };
  }

  if (
    registered.fixedByteLength !== undefined &&
    byteLength !== registered.fixedByteLength
  ) {
    findings.push({
      code: 'EVM_MALFORMED_CALLDATA',
      severity: 'high',
      message: `Calldata length mismatch for ${registered.item.name}: expected ${registered.fixedByteLength} bytes, got ${byteLength}`,
    });
    return {
      status: 'malformed',
      rawData,
      byteLength,
      selector,
      standard: registered.standard,
      functionName: registered.item.name,
      abiName: registered.abiName,
      findings,
    };
  }

  let decoded: { functionName: string; args?: readonly unknown[] };
  try {
    decoded = decodeFunctionData({
      abi: registered.abi,
      data: rawData,
    });
  } catch (err) {
    findings.push({
      code: 'EVM_MALFORMED_CALLDATA',
      severity: 'high',
      message: `ABI decoding failed for ${registered.item.name}: ${err instanceof Error ? err.message : String(err)}`,
    });
    return {
      status: 'malformed',
      rawData,
      byteLength,
      selector,
      standard: registered.standard,
      functionName: registered.item.name,
      abiName: registered.abiName,
      findings,
    };
  }

  if (options.expectedFunction && options.expectedFunction !== decoded.functionName) {
    findings.push({
      code: 'EVM_SELECTOR_SPOOFING',
      severity: 'high',
      message: `Function mismatch: expected ${options.expectedFunction}, decoded ${decoded.functionName} (${selector})`,
    });
  }

  const namedArgs: Record<string, unknown> = {};
  const rawArgs = decoded.args ?? [];
  registered.item.inputs.forEach((input, idx) => {
    const key = input.name || `arg${idx}`;
    namedArgs[key] = serializeArgValue(rawArgs[idx]);
  });

  const infiniteThreshold =
    options.infiniteApprovalThreshold ?? DEFAULT_INFINITE_APPROVAL_THRESHOLD;

  const result: DecodedCalldata = {
    status: 'decoded',
    rawData,
    byteLength,
    selector,
    standard: registered.standard,
    functionName: decoded.functionName,
    abiName: registered.abiName,
    args: namedArgs,
    findings,
  };

  if (registered.standard === 'ERC20') {
    if (decoded.functionName === 'approve' || decoded.functionName === 'increaseAllowance') {
      const spender = normalizeAddress(String(rawArgs[0]));
      const amount = BigInt(rawArgs[1] as bigint);
      const isInfinite = amount >= infiniteThreshold;
      result.spender = spender;
      result.amount = amount;
      result.approval = {
        spender,
        amount,
        isInfinite,
        isIncreaseAllowance: decoded.functionName === 'increaseAllowance',
      };
      if (isInfinite) {
        findings.push({
          code: 'EVM_INFINITE_APPROVAL',
          severity: 'high',
          message: `Infinite or near-infinite ERC-20 allowance detected (${amount.toString()}) for spender ${spender}`,
        });
      }
    } else if (decoded.functionName === 'permit') {
      const owner = normalizeAddress(String(rawArgs[0]));
      const spender = normalizeAddress(String(rawArgs[1]));
      const amount = BigInt(rawArgs[2] as bigint);
      const deadline = BigInt(rawArgs[3] as bigint);
      const isInfinite = amount >= infiniteThreshold;
      result.spender = spender;
      result.amount = amount;
      result.approval = {
        owner,
        spender,
        amount,
        deadline,
        isInfinite,
        isIncreaseAllowance: false,
      };
      if (isInfinite) {
        findings.push({
          code: 'EVM_INFINITE_APPROVAL',
          severity: 'high',
          message: `Infinite ERC-20 permit allowance detected (${amount.toString()}) for spender ${spender}`,
        });
      }
    } else if (decoded.functionName === 'transfer') {
      const to = normalizeAddress(String(rawArgs[0]));
      const amount = BigInt(rawArgs[1] as bigint);
      result.recipient = to;
      result.amount = amount;
      result.transfer = { to, amount };
    } else if (decoded.functionName === 'transferFrom') {
      const from = normalizeAddress(String(rawArgs[0]));
      const to = normalizeAddress(String(rawArgs[1]));
      const amount = BigInt(rawArgs[2] as bigint);
      result.recipient = to;
      result.amount = amount;
      result.transfer = { from, to, amount };
    }
  } else if (registered.standard === 'WETH') {
    if (decoded.functionName === 'withdraw') {
      result.amount = BigInt(rawArgs[0] as bigint);
    }
  } else if (registered.standard === 'UNISWAP_V2') {
    if (decoded.functionName === 'swapExactTokensForTokens') {
      const amountIn = BigInt(rawArgs[0] as bigint);
      const amountOutMin = BigInt(rawArgs[1] as bigint);
      const path = (rawArgs[2] as readonly string[]).map((addr) => normalizeAddress(addr));
      const recipient = normalizeAddress(String(rawArgs[3]));
      const deadline = BigInt(rawArgs[4] as bigint);
      const slippageBps = computeSlippageBps(amountOutMin, options.expectedAmountOut);
      result.recipient = recipient;
      result.amount = amountIn;
      result.swap = {
        protocol: 'UNISWAP_V2',
        ...(path[0] ? { tokenIn: path[0] } : {}),
        ...(path[path.length - 1] ? { tokenOut: path[path.length - 1] } : {}),
        amountIn,
        amountOutMin,
        recipient,
        deadline,
        ...(options.expectedAmountOut !== undefined
          ? { expectedAmountOut: options.expectedAmountOut }
          : {}),
        ...(slippageBps !== undefined ? { computedSlippageBps: slippageBps } : {}),
      };
      if (amountOutMin === 0n) {
        findings.push({
          code: 'EVM_ZERO_MIN_OUT',
          severity: 'high',
          message: 'Swap sets amountOutMin=0 (100% slippage exposure)',
        });
      }
    } else if (decoded.functionName === 'swapExactETHForTokens') {
      const amountOutMin = BigInt(rawArgs[0] as bigint);
      const path = (rawArgs[1] as readonly string[]).map((addr) => normalizeAddress(addr));
      const recipient = normalizeAddress(String(rawArgs[2]));
      const deadline = BigInt(rawArgs[3] as bigint);
      const slippageBps = computeSlippageBps(amountOutMin, options.expectedAmountOut);
      result.recipient = recipient;
      result.swap = {
        protocol: 'UNISWAP_V2',
        ...(path[0] ? { tokenIn: path[0] } : {}),
        ...(path[path.length - 1] ? { tokenOut: path[path.length - 1] } : {}),
        amountOutMin,
        recipient,
        deadline,
        ...(options.expectedAmountOut !== undefined
          ? { expectedAmountOut: options.expectedAmountOut }
          : {}),
        ...(slippageBps !== undefined ? { computedSlippageBps: slippageBps } : {}),
      };
      if (amountOutMin === 0n) {
        findings.push({
          code: 'EVM_ZERO_MIN_OUT',
          severity: 'high',
          message: 'ETH swap sets amountOutMin=0 (100% slippage exposure)',
        });
      }
    }
  } else if (registered.standard === 'UNISWAP_V3') {
    if (decoded.functionName === 'exactInputSingle') {
      const params = rawArgs[0] as {
        tokenIn: string;
        tokenOut: string;
        recipient: string;
        deadline: bigint;
        amountIn: bigint;
        amountOutMinimum: bigint;
      };
      const tokenIn = normalizeAddress(params.tokenIn);
      const tokenOut = normalizeAddress(params.tokenOut);
      const recipient = normalizeAddress(params.recipient);
      const amountIn = BigInt(params.amountIn);
      const amountOutMin = BigInt(params.amountOutMinimum);
      const deadline = BigInt(params.deadline);
      const slippageBps = computeSlippageBps(amountOutMin, options.expectedAmountOut);
      result.recipient = recipient;
      result.amount = amountIn;
      result.swap = {
        protocol: 'UNISWAP_V3',
        tokenIn,
        tokenOut,
        amountIn,
        amountOutMin,
        recipient,
        deadline,
        ...(options.expectedAmountOut !== undefined
          ? { expectedAmountOut: options.expectedAmountOut }
          : {}),
        ...(slippageBps !== undefined ? { computedSlippageBps: slippageBps } : {}),
      };
      if (amountOutMin === 0n) {
        findings.push({
          code: 'EVM_ZERO_MIN_OUT',
          severity: 'high',
          message: 'Uniswap V3 exactInputSingle sets amountOutMinimum=0 (100% slippage exposure)',
        });
      }
    } else if (decoded.functionName === 'exactInput') {
      const params = rawArgs[0] as {
        path: Hex;
        recipient: string;
        deadline: bigint;
        amountIn: bigint;
        amountOutMinimum: bigint;
      };
      const recipient = normalizeAddress(params.recipient);
      const amountIn = BigInt(params.amountIn);
      const amountOutMin = BigInt(params.amountOutMinimum);
      const deadline = BigInt(params.deadline);
      const slippageBps = computeSlippageBps(amountOutMin, options.expectedAmountOut);
      // Extract first & last 20-byte token addresses from packed Uniswap V3 path when valid.
      const pathHex = params.path.toLowerCase();
      const tokenIn =
        pathHex.length >= 42 ? normalizeAddress(`0x${pathHex.slice(2, 42)}`) : undefined;
      const tokenOut =
        pathHex.length >= 42
          ? normalizeAddress(`0x${pathHex.slice(pathHex.length - 40)}`)
          : undefined;
      result.recipient = recipient;
      result.amount = amountIn;
      result.swap = {
        protocol: 'UNISWAP_V3',
        ...(tokenIn ? { tokenIn } : {}),
        ...(tokenOut ? { tokenOut } : {}),
        amountIn,
        amountOutMin,
        recipient,
        deadline,
        ...(options.expectedAmountOut !== undefined
          ? { expectedAmountOut: options.expectedAmountOut }
          : {}),
        ...(slippageBps !== undefined ? { computedSlippageBps: slippageBps } : {}),
      };
      if (amountOutMin === 0n) {
        findings.push({
          code: 'EVM_ZERO_MIN_OUT',
          severity: 'high',
          message: 'Uniswap V3 exactInput sets amountOutMinimum=0 (100% slippage exposure)',
        });
      }
    }
  }

  if (
    options.expectedRecipient &&
    result.recipient &&
    normalizeAddress(options.expectedRecipient) !== result.recipient
  ) {
    findings.push({
      code: 'EVM_RECIPIENT_SPOOFING',
      severity: 'high',
      message: `Decoded recipient ${result.recipient} does not match expected recipient ${normalizeAddress(options.expectedRecipient)}`,
    });
  }

  return result;
}
