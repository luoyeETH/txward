import type { Address } from '../types.js';
import { TxwardError, isValidAddress, normalizeAddress } from '../types.js';
import type {
  X402Challenge,
  X402PaymentPayload,
  X402PaymentRequirement,
  X402SettlementReceipt,
} from './types.js';

const NETWORK_TO_CHAIN_ID: Record<string, number> = {
  ethereum: 1,
  mainnet: 1,
  optimism: 10,
  polygon: 137,
  base: 8453,
  arbitrum: 42161,
  'base-sepolia': 84532,
  sepolia: 11155111,
};

const KNOWN_ASSETS: Record<string, { symbol: string; decimals: number; usdPrice: number }> = {
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913': { symbol: 'USDC', decimals: 6, usdPrice: 1 },
  '0x036cbd53842c5426634e7929541ec2318f3dcf7e': { symbol: 'USDC', decimals: 6, usdPrice: 1 },
  '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48': { symbol: 'USDC', decimals: 6, usdPrice: 1 },
  '0xdac17f958d2ee523a2206206994597c13d831ec7': { symbol: 'USDT', decimals: 6, usdPrice: 1 },
  '0x6b175474e89094c44da98b954eedeac495271d0f': { symbol: 'DAI', decimals: 18, usdPrice: 1 },
};

const SYMBOL_DEFAULTS: Record<string, { decimals: number; usdPrice: number }> = {
  USDC: { decimals: 6, usdPrice: 1 },
  USDT: { decimals: 6, usdPrice: 1 },
  DAI: { decimals: 18, usdPrice: 1 },
  ETH: { decimals: 18, usdPrice: 2500 },
  WETH: { decimals: 18, usdPrice: 2500 },
};

export function resolveNetworkChainId(network: string, explicitChainId?: number): number {
  if (explicitChainId !== undefined && Number.isInteger(explicitChainId) && explicitChainId > 0) {
    return explicitChainId;
  }
  const lower = network.trim().toLowerCase();
  if (lower.startsWith('eip155:')) {
    const parsed = Number(lower.slice('eip155:'.length));
    if (Number.isInteger(parsed) && parsed > 0) return parsed;
  }
  const mapped = NETWORK_TO_CHAIN_ID[lower];
  if (mapped !== undefined) return mapped;
  throw new TxwardError('X402_UNKNOWN_NETWORK', `Unable to resolve chainId for network '${network}'`);
}

function normalizeRequirement(raw: unknown): X402PaymentRequirement {
  if (typeof raw !== 'object' || raw === null) {
    throw new TxwardError('X402_INVALID_CHALLENGE', 'Payment requirement entry must be an object');
  }
  const rec = raw as Record<string, unknown>;
  if (rec.scheme !== 'exact') {
    throw new TxwardError('X402_UNSUPPORTED_SCHEME', `Unsupported x402 scheme: ${String(rec.scheme)}`);
  }
  if (typeof rec.network !== 'string' || rec.network.trim() === '') {
    throw new TxwardError('X402_INVALID_CHALLENGE', 'Payment requirement missing network');
  }
  if (!isValidAddress(rec.payTo)) {
    throw new TxwardError('X402_INVALID_CHALLENGE', `Invalid payTo address: ${String(rec.payTo)}`);
  }
  if (!isValidAddress(rec.asset)) {
    throw new TxwardError('X402_INVALID_CHALLENGE', `Invalid asset address: ${String(rec.asset)}`);
  }
  const amountStr = String(rec.maxAmountRequired ?? '');
  if (!/^[0-9]+$/.test(amountStr)) {
    throw new TxwardError(
      'X402_INVALID_CHALLENGE',
      `Invalid maxAmountRequired: ${String(rec.maxAmountRequired)}`,
    );
  }
  const asset = normalizeAddress(rec.asset);
  const known = KNOWN_ASSETS[asset];
  const chainId = resolveNetworkChainId(
    rec.network,
    typeof rec.chainId === 'number' ? rec.chainId : undefined,
  );
  const maxTimeoutSeconds =
    typeof rec.maxTimeoutSeconds === 'number' && rec.maxTimeoutSeconds > 0
      ? rec.maxTimeoutSeconds
      : 300;
  const assetSymbol =
    typeof rec.assetSymbol === 'string' && rec.assetSymbol.trim() !== ''
      ? rec.assetSymbol.trim()
      : known?.symbol;
  const decimals =
    typeof rec.decimals === 'number' && Number.isInteger(rec.decimals) && rec.decimals >= 0
      ? rec.decimals
      : known?.decimals ?? (assetSymbol ? SYMBOL_DEFAULTS[assetSymbol.toUpperCase()]?.decimals : undefined) ?? 6;

  return {
    scheme: 'exact',
    network: rec.network,
    chainId,
    maxAmountRequired: amountStr,
    resource: typeof rec.resource === 'string' ? rec.resource : '',
    ...(typeof rec.description === 'string' ? { description: rec.description } : {}),
    ...(typeof rec.mimeType === 'string' ? { mimeType: rec.mimeType } : {}),
    payTo: normalizeAddress(rec.payTo),
    maxTimeoutSeconds,
    asset,
    ...(assetSymbol ? { assetSymbol } : {}),
    decimals,
    ...(typeof rec.extra === 'object' && rec.extra !== null
      ? { extra: rec.extra as { name?: string; version?: string } }
      : {}),
  };
}

export function parseX402Challenge(raw: unknown): X402Challenge {
  if (typeof raw !== 'object' || raw === null) {
    throw new TxwardError('X402_INVALID_CHALLENGE', 'x402 challenge payload must be an object');
  }
  const rec = raw as Record<string, unknown>;
  if (!Array.isArray(rec.accepts) || rec.accepts.length === 0) {
    throw new TxwardError('X402_INVALID_CHALLENGE', 'x402 challenge must include non-empty accepts[]');
  }
  return {
    x402Version: typeof rec.x402Version === 'number' ? rec.x402Version : 1,
    accepts: rec.accepts.map((entry) => normalizeRequirement(entry)),
    ...(typeof rec.error === 'string' ? { error: rec.error } : {}),
  };
}

export async function parseX402ChallengeFromResponse(response: Response): Promise<X402Challenge> {
  const headerRaw =
    response.headers.get('x-payment-required') ?? response.headers.get('payment-required');
  if (headerRaw) {
    try {
      const decoded = Buffer.from(headerRaw, 'base64').toString('utf8');
      return parseX402Challenge(JSON.parse(decoded));
    } catch {
      try {
        return parseX402Challenge(JSON.parse(headerRaw));
      } catch (err) {
        throw new TxwardError(
          'X402_INVALID_CHALLENGE',
          `Failed to parse X-PAYMENT-REQUIRED header: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  let body: unknown;
  try {
    body = await response.clone().json();
  } catch (err) {
    throw new TxwardError(
      'X402_INVALID_CHALLENGE',
      `HTTP 402 response did not contain a valid x402 JSON body or header`,
      { cause: err },
    );
  }
  return parseX402Challenge(body);
}

export function encodeX402PaymentHeader(payload: X402PaymentPayload): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

export function decodeX402PaymentHeader(headerValue: string): X402PaymentPayload {
  try {
    const trimmed = headerValue.trim();
    const jsonText = trimmed.startsWith('{')
      ? trimmed
      : Buffer.from(trimmed, 'base64').toString('utf8');
    const parsed = JSON.parse(jsonText) as X402PaymentPayload;
    if (!parsed || typeof parsed !== 'object' || !parsed.payload?.authorization || !parsed.payload?.signature) {
      throw new Error('Missing authorization or signature fields');
    }
    return parsed;
  } catch (err) {
    throw new TxwardError(
      'X402_INVALID_PAYMENT_HEADER',
      `Failed to decode X-PAYMENT header: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
}

export function encodeX402ReceiptHeader(receipt: X402SettlementReceipt): string {
  return Buffer.from(JSON.stringify(receipt), 'utf8').toString('base64');
}

export function decodeX402ReceiptHeader(headerValue: string): X402SettlementReceipt {
  const trimmed = headerValue.trim();
  const jsonText = trimmed.startsWith('{')
    ? trimmed
    : Buffer.from(trimmed, 'base64').toString('utf8');
  return JSON.parse(jsonText) as X402SettlementReceipt;
}

export function atomicAmountToUsd(
  amountAtomic: bigint,
  requirement: Pick<X402PaymentRequirement, 'asset' | 'assetSymbol' | 'decimals'>,
  priceOverrides: Record<string, number> = {},
): number {
  const normalizedAsset = normalizeAddress(requirement.asset);
  const known = KNOWN_ASSETS[normalizedAsset];
  const symbol = (requirement.assetSymbol ?? known?.symbol ?? 'USDC').toUpperCase();
  const decimals =
    requirement.decimals ?? known?.decimals ?? SYMBOL_DEFAULTS[symbol]?.decimals ?? 6;
  const priceUsd =
    priceOverrides[normalizedAsset] ??
    priceOverrides[symbol] ??
    priceOverrides[symbol.toLowerCase()] ??
    known?.usdPrice ??
    SYMBOL_DEFAULTS[symbol]?.usdPrice ??
    1;

  const divisor = 10 ** decimals;
  const units = Number(amountAtomic) / divisor;
  return Math.round(units * priceUsd * 1_000_000) / 1_000_000;
}

export function resolveAssetIdentifier(
  requirement: Pick<X402PaymentRequirement, 'asset' | 'assetSymbol'>,
): { symbol: string; address: Address } {
  const address = normalizeAddress(requirement.asset);
  const symbol = requirement.assetSymbol ?? KNOWN_ASSETS[address]?.symbol ?? address;
  return { symbol, address };
}
