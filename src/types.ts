export type Hex = `0x${string}`;
export type Address = `0x${string}`;

export type Verdict = 'ALLOW' | 'DENY' | 'ESCALATE';

export type ActionKind = 'evm_tx' | 'x402_payment' | 'mcp_tool';

export type RuleStatus = 'PASS' | 'DENY' | 'ESCALATE' | 'SKIP';

export interface RuleTrace {
  ruleId: string;
  category: 'chain' | 'limit' | 'evm' | 'x402' | 'erc8004' | 'escalation';
  status: RuleStatus;
  reasonCode: string;
  message: string;
  observed?: string | number | boolean;
  limit?: string | number | boolean;
}

export class TxwardError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'TxwardError';
    this.code = code;
  }
}

export function normalizeHex(value: string): Hex {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed.startsWith('0x') || !/^0x[0-9a-f]*$/.test(trimmed)) {
    throw new TxwardError('INVALID_HEX', `Invalid hex string: ${value}`);
  }
  return trimmed as Hex;
}

export function normalizeAddress(value: string): Address {
  const normalized = normalizeHex(value);
  if (normalized.length !== 42) {
    throw new TxwardError('INVALID_ADDRESS', `Invalid EVM address length: ${value}`);
  }
  return normalized as Address;
}

export function isValidAddress(value: unknown): value is Address {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value.trim());
}

export function isValidHex(value: unknown): value is Hex {
  return typeof value === 'string' && /^0x[0-9a-fA-F]*$/.test(value.trim());
}
