import { randomBytes } from 'node:crypto';
import { hashTypedData, recoverTypedDataAddress } from 'viem';
import type { PrivateKeyAccount } from 'viem/accounts';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import type { Address, Hex } from '../types.js';
import { normalizeAddress, normalizeHex } from '../types.js';

export const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

export interface Eip712Domain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: Address;
}

export interface TransferWithAuthorizationMessage {
  from: Address;
  to: Address;
  value: bigint;
  validAfter: bigint;
  validBefore: bigint;
  nonce: Hex;
}

export interface SignedTransferAuthorization {
  domain: Eip712Domain;
  authorization: TransferWithAuthorizationMessage;
  signature: Hex;
  digest: Hex;
}

export interface EphemeralWallet {
  privateKey: Hex;
  account: PrivateKeyAccount;
  address: Address;
}

export interface SignTransferAuthorizationInput {
  account?: PrivateKeyAccount;
  privateKey?: Hex;
  domain: Eip712Domain;
  to: Address;
  value: bigint;
  validAfter?: bigint;
  validBefore: bigint;
  nonce?: Hex;
}

export interface VerificationError {
  code: string;
  message: string;
}

export interface VerifyTransferAuthorizationOptions {
  nowSeconds?: number | bigint;
  expectedTo?: Address;
  minValue?: bigint;
  exactValue?: bigint;
  expectedChainId?: number;
  expectedVerifyingContract?: Address;
  nonceRegistry?: NonceRegistry;
  consumeNonce?: boolean;
}

export interface VerifyTransferAuthorizationResult {
  valid: boolean;
  recoveredAddress?: Address;
  digest?: Hex;
  errors: VerificationError[];
}

export class NonceRegistry {
  private readonly used = new Set<string>();

  private keyFor(domain: Eip712Domain, from: Address, nonce: Hex): string {
    return `${domain.chainId}:${normalizeAddress(domain.verifyingContract)}:${normalizeAddress(from)}:${normalizeHex(nonce)}`;
  }

  has(domain: Eip712Domain, from: Address, nonce: Hex): boolean {
    return this.used.has(this.keyFor(domain, from, nonce));
  }

  consume(domain: Eip712Domain, from: Address, nonce: Hex): boolean {
    const key = this.keyFor(domain, from, nonce);
    if (this.used.has(key)) return false;
    this.used.add(key);
    return true;
  }

  get size(): number {
    return this.used.size;
  }
}

export function createEphemeralAccount(privateKey?: Hex): EphemeralWallet {
  const key = (privateKey ?? generatePrivateKey()) as Hex;
  const account = privateKeyToAccount(key);
  return {
    privateKey: key,
    account,
    address: normalizeAddress(account.address),
  };
}

export function generateAuthorizationNonce(): Hex {
  return `0x${randomBytes(32).toString('hex')}` as Hex;
}

export function hashTransferWithAuthorization(
  domain: Eip712Domain,
  authorization: TransferWithAuthorizationMessage,
): Hex {
  return hashTypedData({
    domain: {
      name: domain.name,
      version: domain.version,
      chainId: BigInt(domain.chainId),
      verifyingContract: normalizeAddress(domain.verifyingContract),
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: {
      from: normalizeAddress(authorization.from),
      to: normalizeAddress(authorization.to),
      value: authorization.value,
      validAfter: authorization.validAfter,
      validBefore: authorization.validBefore,
      nonce: normalizeHex(authorization.nonce),
    },
  });
}

export async function signTransferWithAuthorization(
  input: SignTransferAuthorizationInput,
): Promise<SignedTransferAuthorization> {
  const account =
    input.account ??
    (input.privateKey ? privateKeyToAccount(input.privateKey) : undefined);
  if (!account) {
    throw new Error('signTransferWithAuthorization requires either account or privateKey');
  }

  const domain: Eip712Domain = {
    name: input.domain.name,
    version: input.domain.version,
    chainId: input.domain.chainId,
    verifyingContract: normalizeAddress(input.domain.verifyingContract),
  };

  const authorization: TransferWithAuthorizationMessage = {
    from: normalizeAddress(account.address),
    to: normalizeAddress(input.to),
    value: input.value,
    validAfter: input.validAfter ?? 0n,
    validBefore: input.validBefore,
    nonce: normalizeHex(input.nonce ?? generateAuthorizationNonce()),
  };

  const signature = (await account.signTypedData({
    domain: {
      name: domain.name,
      version: domain.version,
      chainId: BigInt(domain.chainId),
      verifyingContract: domain.verifyingContract,
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: authorization,
  })) as Hex;

  const digest = hashTransferWithAuthorization(domain, authorization);

  return {
    domain,
    authorization,
    signature,
    digest,
  };
}

export async function verifyTransferWithAuthorization(
  signed: Pick<SignedTransferAuthorization, 'domain' | 'authorization' | 'signature'>,
  options: VerifyTransferAuthorizationOptions = {},
): Promise<VerifyTransferAuthorizationResult> {
  const errors: VerificationError[] = [];
  const nowSec =
    options.nowSeconds !== undefined
      ? BigInt(options.nowSeconds)
      : BigInt(Math.floor(Date.now() / 1000));

  const domain: Eip712Domain = {
    name: signed.domain.name,
    version: signed.domain.version,
    chainId: signed.domain.chainId,
    verifyingContract: normalizeAddress(signed.domain.verifyingContract),
  };

  const auth: TransferWithAuthorizationMessage = {
    from: normalizeAddress(signed.authorization.from),
    to: normalizeAddress(signed.authorization.to),
    value: BigInt(signed.authorization.value),
    validAfter: BigInt(signed.authorization.validAfter),
    validBefore: BigInt(signed.authorization.validBefore),
    nonce: normalizeHex(signed.authorization.nonce),
  };

  if (auth.nonce.length !== 66) {
    errors.push({
      code: 'EIP3009_INVALID_NONCE',
      message: `EIP-3009 nonce must be 32 bytes (66 hex chars), got ${auth.nonce.length}`,
    });
  }

  if (options.expectedChainId !== undefined && domain.chainId !== options.expectedChainId) {
    errors.push({
      code: 'EIP3009_DOMAIN_MISMATCH',
      message: `Domain chainId mismatch: expected ${options.expectedChainId}, got ${domain.chainId}`,
    });
  }

  if (
    options.expectedVerifyingContract &&
    normalizeAddress(options.expectedVerifyingContract) !== domain.verifyingContract
  ) {
    errors.push({
      code: 'EIP3009_DOMAIN_MISMATCH',
      message: `Verifying contract mismatch: expected ${normalizeAddress(options.expectedVerifyingContract)}, got ${domain.verifyingContract}`,
    });
  }

  if (options.expectedTo && normalizeAddress(options.expectedTo) !== auth.to) {
    errors.push({
      code: 'EIP3009_RECIPIENT_MISMATCH',
      message: `Recipient mismatch: expected ${normalizeAddress(options.expectedTo)}, got ${auth.to}`,
    });
  }

  if (options.exactValue !== undefined && auth.value !== options.exactValue) {
    errors.push({
      code: 'EIP3009_VALUE_MISMATCH',
      message: `Authorization value mismatch: expected ${options.exactValue.toString()}, got ${auth.value.toString()}`,
    });
  } else if (options.minValue !== undefined && auth.value < options.minValue) {
    errors.push({
      code: 'EIP3009_VALUE_TOO_LOW',
      message: `Authorization value ${auth.value.toString()} is below required minimum ${options.minValue.toString()}`,
    });
  }

  if (auth.validBefore <= auth.validAfter) {
    errors.push({
      code: 'EIP3009_EXPIRED',
      message: `Invalid validity window: validBefore (${auth.validBefore}) <= validAfter (${auth.validAfter})`,
    });
  } else {
    if (nowSec < auth.validAfter) {
      errors.push({
        code: 'EIP3009_NOT_YET_VALID',
        message: `Authorization is not valid until ${auth.validAfter.toString()} (now=${nowSec.toString()})`,
      });
    }
    if (nowSec >= auth.validBefore) {
      errors.push({
        code: 'EIP3009_EXPIRED',
        message: `Authorization expired at ${auth.validBefore.toString()} (now=${nowSec.toString()})`,
      });
    }
  }

  let recoveredAddress: Address | undefined;
  let digest: Hex | undefined;

  if (errors.every((e) => e.code !== 'EIP3009_INVALID_NONCE')) {
    try {
      digest = hashTransferWithAuthorization(domain, auth);
      const recovered = await recoverTypedDataAddress({
        domain: {
          name: domain.name,
          version: domain.version,
          chainId: BigInt(domain.chainId),
          verifyingContract: domain.verifyingContract,
        },
        types: EIP3009_TYPES,
        primaryType: 'TransferWithAuthorization',
        message: auth,
        signature: signed.signature,
      });
      recoveredAddress = normalizeAddress(recovered);
      if (recoveredAddress !== auth.from) {
        errors.push({
          code: 'EIP3009_SIGNER_MISMATCH',
          message: `Recovered signer ${recoveredAddress} does not match authorization.from ${auth.from}`,
        });
      }
    } catch (err) {
      errors.push({
        code: 'EIP3009_INVALID_SIGNATURE',
        message: `Signature recovery failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  if (options.nonceRegistry && options.nonceRegistry.has(domain, auth.from, auth.nonce)) {
    errors.push({
      code: 'EIP3009_NONCE_REPLAYED',
      message: `Authorization nonce ${auth.nonce} has already been consumed`,
    });
  }

  const valid = errors.length === 0;
  if (valid && options.nonceRegistry && options.consumeNonce) {
    options.nonceRegistry.consume(domain, auth.from, auth.nonce);
  }

  return {
    valid,
    ...(recoveredAddress ? { recoveredAddress } : {}),
    ...(digest ? { digest } : {}),
    errors,
  };
}
