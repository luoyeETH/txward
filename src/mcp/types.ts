import type { Readable, Writable } from 'node:stream';
import type { LedgerEntry } from '../ledger/types.js';
import type { PolicyFirewall } from '../policy/evaluator.js';
import type { EvaluationDecision, PolicyAction } from '../policy/types.js';

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: JsonRpcError;
}

export const MCP_ERROR_POLICY_DENIED = -32042;
export const MCP_ERROR_ESCALATION_REQUIRED = -32043;

export type McpToolActionExtractor = (
  toolName: string,
  args: Record<string, unknown>,
) => PolicyAction | null;

export interface McpInterceptEvent {
  toolName: string;
  requestId?: JsonRpcId;
  decision: EvaluationDecision;
  ledgerEntry: LedgerEntry;
}

export interface McpPolicyProxyOptions {
  firewall: PolicyFirewall;
  guardedTools?: string[];
  extractAction?: McpToolActionExtractor;
  onIntercept?: (event: McpInterceptEvent) => void;
}

export interface RunStdioMcpProxyOptions extends McpPolicyProxyOptions {
  upstreamCommand: string;
  upstreamArgs?: string[];
  upstreamCwd?: string;
  upstreamEnv?: NodeJS.ProcessEnv;
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
}
