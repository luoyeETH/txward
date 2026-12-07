import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { PolicyAction } from '../policy/types.js';
import { isValidAddress, isValidHex, normalizeAddress, normalizeHex } from '../types.js';
import type {
  JsonRpcRequest,
  JsonRpcResponse,
  McpPolicyProxyOptions,
  RunStdioMcpProxyOptions,
} from './types.js';
import {
  MCP_ERROR_ESCALATION_REQUIRED,
  MCP_ERROR_POLICY_DENIED,
} from './types.js';

const DEFAULT_EVM_TOOL_NAMES = new Set([
  'send_transaction',
  'eth_sendtransaction',
  'evm_send_tx',
  'evm_call',
  'approve_token',
  'transfer_token',
  'swap_tokens',
  'sign_transaction',
]);

const DEFAULT_X402_TOOL_NAMES = new Set([
  'x402_fetch',
  'x402_pay',
  'pay_invoice',
  'send_payment',
  'micropay_fetch',
]);

function readNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function readString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}

export function defaultExtractToolAction(
  toolName: string,
  args: Record<string, unknown>,
  explicitGuardedTools?: ReadonlySet<string>,
): PolicyAction | null {
  const lowerTool = toolName.toLowerCase();
  const isExplicit = explicitGuardedTools?.has(lowerTool) ?? false;
  const hasEvmFields =
    isValidHex(args.data) ||
    isValidHex(args.calldata) ||
    (isValidAddress(args.to) && (args.valueWei !== undefined || args.value !== undefined || args.amountUsd !== undefined));
  const hasX402Fields =
    typeof args.merchant === 'string' ||
    typeof args.resourceUrl === 'string' ||
    (typeof args.url === 'string' && (args.amountUsd !== undefined || DEFAULT_X402_TOOL_NAMES.has(lowerTool)));

  const isEvmTool = DEFAULT_EVM_TOOL_NAMES.has(lowerTool) || hasEvmFields;
  const isX402Tool = DEFAULT_X402_TOOL_NAMES.has(lowerTool) || hasX402Fields;

  if (!isExplicit && !isEvmTool && !isX402Tool) {
    return null;
  }

  const amountUsd =
    readNumber(args.amountUsd) ??
    readNumber(args.usdAmount) ??
    readNumber(args.maxSpendUsd) ??
    readNumber(args.priceUsd) ??
    0;

  const chainId = readNumber(args.chainId);
  const toRaw = readString(args.to) ?? readString(args.contract);
  const dataRaw = readString(args.data) ?? readString(args.calldata);
  const payToRaw = readString(args.payTo) ?? readString(args.recipient);
  const valueWeiRaw = args.valueWei ?? args.value;
  const expectedAmountOutRaw = args.expectedAmountOut;
  const merchant = readString(args.merchant);
  const resourceUrl = readString(args.resourceUrl) ?? readString(args.url);
  const asset = readString(args.asset) ?? readString(args.token);
  const agentId = readString(args.agentId);
  const validitySeconds = readNumber(args.validitySeconds);

  const kind: PolicyAction['kind'] =
    isX402Tool && !isEvmTool
      ? 'x402_payment'
      : isEvmTool
        ? 'evm_tx'
        : 'mcp_tool';

  return {
    kind,
    toolName,
    toolArgs: args,
    amountUsd,
    ...(agentId ? { agentId } : {}),
    ...(chainId !== undefined ? { chainId } : {}),
    ...(asset ? { asset } : {}),
    ...(toRaw && isValidAddress(toRaw) ? { to: normalizeAddress(toRaw) } : {}),
    ...(dataRaw && isValidHex(dataRaw) ? { data: normalizeHex(dataRaw) } : {}),
    ...(payToRaw && isValidAddress(payToRaw) ? { payTo: normalizeAddress(payToRaw) } : {}),
    ...(valueWeiRaw !== undefined && /^[0-9]+$/.test(String(valueWeiRaw))
      ? { valueWei: String(valueWeiRaw) }
      : {}),
    ...(expectedAmountOutRaw !== undefined && /^[0-9]+$/.test(String(expectedAmountOutRaw))
      ? { expectedAmountOut: String(expectedAmountOutRaw) }
      : {}),
    ...(merchant ? { merchant } : {}),
    ...(resourceUrl ? { resourceUrl } : {}),
    ...(validitySeconds !== undefined ? { validitySeconds } : {}),
  };
}

export class McpPolicyProxy {
  private readonly options: McpPolicyProxyOptions;
  private readonly guardedSet?: Set<string>;

  constructor(options: McpPolicyProxyOptions) {
    this.options = options;
    if (options.guardedTools && options.guardedTools.length > 0) {
      this.guardedSet = new Set(options.guardedTools.map((t) => t.toLowerCase()));
    }
  }

  async inspectRequest(
    request: JsonRpcRequest,
  ): Promise<
    | { action: 'forward' }
    | { action: 'block'; response: JsonRpcResponse }
  > {
    if (request.method !== 'tools/call') {
      return { action: 'forward' };
    }

    const params = request.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args =
      typeof params.arguments === 'object' && params.arguments !== null
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (!toolName) {
      return { action: 'forward' };
    }

    const policyAction = this.options.extractAction
      ? this.options.extractAction(toolName, args)
      : defaultExtractToolAction(toolName, args, this.guardedSet);

    if (!policyAction) {
      return { action: 'forward' };
    }

    const { decision, ledgerEntry } = await this.options.firewall.evaluateAndRecord(
      policyAction,
      {
        commitOnAllow: true,
        metadata: {
          mcpTool: toolName,
          jsonRpcId: request.id ?? null,
        },
      },
    );

    this.options.onIntercept?.({
      toolName,
      ...(request.id !== undefined ? { requestId: request.id } : {}),
      decision,
      ledgerEntry,
    });

    if (decision.verdict === 'ALLOW') {
      return { action: 'forward' };
    }

    const code =
      decision.verdict === 'DENY'
        ? MCP_ERROR_POLICY_DENIED
        : MCP_ERROR_ESCALATION_REQUIRED;

    const response: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: request.id ?? null,
      error: {
        code,
        message: `txward ${decision.verdict}: tool '${toolName}' blocked (${decision.reasonCodes.join(', ')})`,
        data: {
          verdict: decision.verdict,
          toolName,
          reasonCodes: decision.reasonCodes,
          policyName: decision.policyName,
          policyHash: decision.policyHash,
          ledgerSeq: ledgerEntry.seq,
          ledgerEntryHash: ledgerEntry.entryHash,
          traces: decision.traces,
        },
      },
    };

    return { action: 'block', response };
  }
}

export interface StdioMcpProxyHandle {
  pid?: number;
  done: Promise<number>;
  close: () => void;
}

export function runStdioMcpProxy(options: RunStdioMcpProxyOptions): StdioMcpProxyHandle {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const proxy = new McpPolicyProxy(options);

  const child = spawn(options.upstreamCommand, options.upstreamArgs ?? [], {
    cwd: options.upstreamCwd,
    env: options.upstreamEnv ?? process.env,
    stdio: ['pipe', 'pipe', options.stderr ? 'pipe' : 'inherit'],
  });

  if (options.stderr && child.stderr) {
    child.stderr.pipe(options.stderr);
  }

  // Relay upstream stdout lines back to MCP client
  if (child.stdout) {
    const outRl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    outRl.on('line', (line) => {
      if (line.trim().length > 0) {
        output.write(`${line}\n`);
      }
    });
  }

  // Serialize processing of client stdin lines to maintain JSON-RPC ordering
  const inRl = createInterface({ input, crlfDelay: Infinity });
  let chain = Promise.resolve();

  inRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    chain = chain.then(async () => {
      let msg: JsonRpcRequest;
      try {
        msg = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        // Forward raw unparseable line to let upstream report JSON-RPC parse error
        child.stdin?.write(`${trimmed}\n`);
        return;
      }

      const result = await proxy.inspectRequest(msg);
      if (result.action === 'block') {
        if (msg.id !== undefined) {
          output.write(`${JSON.stringify(result.response)}\n`);
        }
        return;
      }

      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(`${JSON.stringify(msg)}\n`);
      }
    });
  });

  inRl.on('close', () => {
    void chain.finally(() => {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.end();
      }
    });
  });

  const done = new Promise<number>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => {
      inRl.close();
      resolve(code ?? 0);
    });
  });

  return {
    ...(child.pid !== undefined ? { pid: child.pid } : {}),
    done,
    close: () => {
      inRl.close();
      if (!child.killed) {
        child.kill('SIGTERM');
      }
    },
  };
}
