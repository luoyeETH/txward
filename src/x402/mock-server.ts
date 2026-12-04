import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { keccak256, stringToHex } from 'viem';
import {
  NonceRegistry,
  createEphemeralAccount,
  verifyTransferWithAuthorization,
} from '../evm/eip3009.js';
import type { Address, Hex } from '../types.js';
import { normalizeAddress } from '../types.js';
import {
  decodeX402PaymentHeader,
  encodeX402ReceiptHeader,
} from './protocol.js';
import type {
  X402Challenge,
  X402PaymentPayload,
  X402PaymentRequirement,
  X402SettlementReceipt,
} from './types.js';

export const BASE_USDC_ADDRESS =
  '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' as Address;
export const MOCK_EXOTIC_ASSET_ADDRESS =
  '0x000000000000000000000000000000000000cafe' as Address;

export interface MockX402Route {
  path: string;
  priceAtomic: string;
  description: string;
  network?: string;
  chainId?: number;
  asset?: Address;
  assetSymbol?: string;
  decimals?: number;
  maxTimeoutSeconds?: number;
  payTo?: Address;
  extra?: { name?: string; version?: string };
  responseBody: Record<string, unknown>;
}

export interface MockX402ServerOptions {
  host?: string;
  port?: number;
  merchantAddress?: Address;
  routes?: MockX402Route[];
}

export interface MockX402ServerHandle {
  url: string;
  host: string;
  port: number;
  merchantAddress: Address;
  nonceRegistry: NonceRegistry;
  settlements: X402SettlementReceipt[];
  close: () => Promise<void>;
}

function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw.trim() ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload).toString(),
    ...extraHeaders,
  });
  res.end(payload);
}

export function createDefaultMockRoutes(merchantAddress: Address): MockX402Route[] {
  return [
    {
      path: '/api/market-data',
      priceAtomic: '250000', // $0.25 USDC
      description: 'Real-time DEX orderbook & mid-price snapshot ($0.25 USDC)',
      network: 'base',
      chainId: 8453,
      asset: BASE_USDC_ADDRESS,
      assetSymbol: 'USDC',
      decimals: 6,
      maxTimeoutSeconds: 120,
      payTo: merchantAddress,
      extra: { name: 'USD Coin', version: '2' },
      responseBody: {
        pair: 'ETH/USDC',
        midPrice: 3241.85,
        bid: 3241.6,
        ask: 3242.1,
        spreadBps: 1.54,
        venue: 'txward-local-mock-dex',
      },
    },
    {
      path: '/api/premium-report',
      priceAtomic: '15000000', // $15.00 USDC
      description: 'Institutional MEV & liquidity depth report ($15.00 USDC)',
      network: 'base',
      chainId: 8453,
      asset: BASE_USDC_ADDRESS,
      assetSymbol: 'USDC',
      decimals: 6,
      maxTimeoutSeconds: 180,
      payTo: merchantAddress,
      extra: { name: 'USD Coin', version: '2' },
      responseBody: {
        reportId: 'mev-depth-2026-12',
        poolsAnalyzed: 42,
        summary: 'Concentrated liquidity depth rose 14.2% on Base USDC/WETH.',
      },
    },
    {
      path: '/api/whale-feed',
      priceAtomic: '250000000', // $250.00 USDC
      description: 'High-cost enterprise whale alert firehose ($250.00 USDC)',
      network: 'base',
      chainId: 8453,
      asset: BASE_USDC_ADDRESS,
      assetSymbol: 'USDC',
      decimals: 6,
      maxTimeoutSeconds: 300,
      payTo: merchantAddress,
      extra: { name: 'USD Coin', version: '2' },
      responseBody: {
        tier: 'enterprise',
        alerts: [{ txType: 'rebalance', notionalUsd: 4_800_000 }],
      },
    },
    {
      path: '/api/exotic-token',
      priceAtomic: '1000000', // 1.00 EXOTIC
      description: 'Endpoint requesting an unwhitelisted token asset',
      network: 'base',
      chainId: 8453,
      asset: MOCK_EXOTIC_ASSET_ADDRESS,
      assetSymbol: 'EXOTIC',
      decimals: 6,
      maxTimeoutSeconds: 120,
      payTo: merchantAddress,
      extra: { name: 'Exotic Token', version: '1' },
      responseBody: { data: 'exotic-asset-response' },
    },
  ];
}

export async function startMockX402Server(
  options: MockX402ServerOptions = {},
): Promise<MockX402ServerHandle> {
  const host = options.host ?? '127.0.0.1';
  const merchantAddress = normalizeAddress(
    options.merchantAddress ?? createEphemeralAccount().address,
  );
  const routes = options.routes ?? createDefaultMockRoutes(merchantAddress);
  const routeMap = new Map<string, MockX402Route>();
  for (const r of routes) {
    routeMap.set(r.path, r);
  }

  const nonceRegistry = new NonceRegistry();
  const settlements: X402SettlementReceipt[] = [];
  let baseUrl = '';

  async function verifyAndSettle(
    payment: X402PaymentPayload,
    requirement: X402PaymentRequirement,
    consumeNonce: boolean,
  ): Promise<{
    valid: boolean;
    receipt?: X402SettlementReceipt;
    errors: Array<{ code: string; message: string }>;
  }> {
    const auth = payment.payload.authorization;
    const verification = await verifyTransferWithAuthorization(
      {
        domain: payment.payload.domain,
        authorization: {
          from: normalizeAddress(auth.from),
          to: normalizeAddress(auth.to),
          value: BigInt(auth.value),
          validAfter: BigInt(auth.validAfter),
          validBefore: BigInt(auth.validBefore),
          nonce: auth.nonce,
        },
        signature: payment.payload.signature,
      },
      {
        expectedTo: requirement.payTo,
        minValue: BigInt(requirement.maxAmountRequired),
        expectedChainId: requirement.chainId,
        expectedVerifyingContract: requirement.asset,
        nonceRegistry,
        consumeNonce,
      },
    );

    if (!verification.valid) {
      return { valid: false, errors: verification.errors };
    }

    const txHash = keccak256(
      stringToHex(`${verification.digest ?? '0x'}:${auth.nonce}:${Date.now()}`),
    ) as Hex;

    const receipt: X402SettlementReceipt = {
      success: true,
      transactionHash: txHash,
      network: requirement.network,
      chainId: requirement.chainId,
      payer: normalizeAddress(auth.from),
      payTo: requirement.payTo,
      amount: auth.value,
      asset: requirement.asset,
      nonce: auth.nonce,
      settledAt: new Date().toISOString(),
    };

    if (consumeNonce) {
      settlements.push(receipt);
    }
    return { valid: true, receipt, errors: [] };
  }

  function buildRequirement(route: MockX402Route): X402PaymentRequirement {
    return {
      scheme: 'exact',
      network: route.network ?? 'base',
      chainId: route.chainId ?? 8453,
      maxAmountRequired: route.priceAtomic,
      resource: `${baseUrl}${route.path}`,
      description: route.description,
      mimeType: 'application/json',
      payTo: normalizeAddress(route.payTo ?? merchantAddress),
      maxTimeoutSeconds: route.maxTimeoutSeconds ?? 120,
      asset: normalizeAddress(route.asset ?? BASE_USDC_ADDRESS),
      assetSymbol: route.assetSymbol ?? 'USDC',
      decimals: route.decimals ?? 6,
      extra: route.extra ?? { name: 'USD Coin', version: '2' },
    };
  }

  const server: Server = createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url ?? '/', baseUrl || 'http://127.0.0.1');
      const pathname = reqUrl.pathname;

      if (pathname === '/health' && req.method === 'GET') {
        sendJson(res, 200, {
          status: 'ok',
          merchantAddress,
          settledCount: settlements.length,
          routes: [...routeMap.keys()],
        });
        return;
      }

      if (
        (pathname === '/facilitator/verify' || pathname === '/facilitator/settle') &&
        req.method === 'POST'
      ) {
        const body = (await readJsonBody(req)) as {
          paymentPayload?: X402PaymentPayload;
          requirement?: X402PaymentRequirement;
        };
        if (!body.paymentPayload || !body.requirement) {
          sendJson(res, 400, {
            valid: false,
            error: 'Missing paymentPayload or requirement',
          });
          return;
        }
        const consume = pathname === '/facilitator/settle';
        const outcome = await verifyAndSettle(body.paymentPayload, body.requirement, consume);
        sendJson(res, outcome.valid ? 200 : 400, outcome);
        return;
      }

      const route = routeMap.get(pathname);
      if (!route) {
        sendJson(res, 404, { error: `Unknown route: ${pathname}` });
        return;
      }

      const requirement = buildRequirement(route);
      const challenge: X402Challenge = {
        x402Version: 1,
        accepts: [requirement],
      };

      const paymentHeader = req.headers['x-payment'];
      const headerStr = Array.isArray(paymentHeader) ? paymentHeader[0] : paymentHeader;

      if (!headerStr) {
        const encodedChallenge = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
        sendJson(res, 402, challenge, {
          'x-payment-required': encodedChallenge,
        });
        return;
      }

      let paymentPayload: X402PaymentPayload;
      try {
        paymentPayload = decodeX402PaymentHeader(headerStr);
      } catch (err) {
        sendJson(res, 402, {
          ...challenge,
          error: err instanceof Error ? err.message : 'Invalid X-PAYMENT header',
        });
        return;
      }

      const settled = await verifyAndSettle(paymentPayload, requirement, true);
      if (!settled.valid || !settled.receipt) {
        sendJson(res, 402, {
          ...challenge,
          error: settled.errors.map((e) => `${e.code}: ${e.message}`).join('; '),
          verificationErrors: settled.errors,
        });
        return;
      }

      sendJson(
        res,
        200,
        {
          ...route.responseBody,
          _txwardSettlement: {
            transactionHash: settled.receipt.transactionHash,
            payer: settled.receipt.payer,
            amountAtomic: settled.receipt.amount,
            asset: requirement.assetSymbol,
          },
        },
        {
          'x-payment-response': encodeX402ReceiptHeader(settled.receipt),
        },
      );
    } catch (err) {
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  baseUrl = `http://${host}:${addr.port}`;

  return {
    url: baseUrl,
    host,
    port: addr.port,
    merchantAddress,
    nonceRegistry,
    settlements,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
