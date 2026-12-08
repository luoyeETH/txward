#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { loadAgentCardFile, signAgentCard } from '../erc8004/validator.js';
import type { Erc8004AgentCard } from '../erc8004/types.js';
import { createEphemeralAccount } from '../evm/eip3009.js';
import { SpendLedger, verifyLedgerFile } from '../ledger/store.js';
import type { LedgerEntry } from '../ledger/types.js';
import { runStdioMcpProxy } from '../mcp/proxy.js';
import { diffPolicies, isLedgerEntry, ledgerEntryToPolicyAction } from '../policy/diff.js';
import { PolicyFirewall } from '../policy/evaluator.js';
import { loadPolicyFile, parsePolicyYaml } from '../policy/parser.js';
import type { CompiledPolicy, PolicyAction } from '../policy/types.js';
import type { ActionKind, Address, Hex } from '../types.js';
import { normalizeAddress, normalizeHex } from '../types.js';
import { createProtectedFetch } from '../x402/client.js';
import { startMockX402Server } from '../x402/mock-server.js';
import { decodeX402ReceiptHeader } from '../x402/protocol.js';
import { TxwardBlockedError } from '../x402/types.js';
import {
  formatCheckDecision,
  formatDiffReport,
  formatLedgerVerification,
  formatVerdictTag,
  jsonStringifySafe,
  renderTable,
} from './format.js';

const VERSION = '0.1.0';

const DEFAULT_DEMO_POLICY_YAML = `
version: "1"
name: txward-demo-strict
description: Local x402 & ERC-8004 demo guardrail policy
defaultAction: deny
chains:
  allow: [8453]
limits:
  perTxUsd: 25
  hourlyUsd: 50
  dailyUsd: 100
  escalateAboveUsd: 10
x402:
  allowedMerchants:
    - "127.0.0.1"
    - "localhost"
  allowedAssets:
    - "USDC"
  maxPaymentUsd: 25
  maxValiditySeconds: 300
erc8004:
  required: true
  minTrustTier: verified
  minReputationScore: 80
  requiredCapabilities:
    - "x402-payer"
`;

interface ParsedCliArgs {
  flags: Record<string, string | boolean>;
  positionals: string[];
  passthrough: string[];
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const dashDashIdx = argv.indexOf('--');
  const mainArgs = dashDashIdx >= 0 ? argv.slice(0, dashDashIdx) : argv;
  const passthrough = dashDashIdx >= 0 ? argv.slice(dashDashIdx + 1) : [];

  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  const booleanFlags = new Set(['json', 'help', 'h', 'version', 'v', 'record']);
  const aliases: Record<string, string> = {
    p: 'policy',
    i: 'input',
    l: 'ledger',
    h: 'help',
    v: 'version',
  };

  for (let i = 0; i < mainArgs.length; i++) {
    const token = mainArgs[i]!;
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2) {
        const key = token.slice(2, eqIdx);
        flags[key] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        if (booleanFlags.has(key)) {
          flags[key] = true;
        } else {
          const next = mainArgs[i + 1];
          if (next === undefined || next.startsWith('-')) {
            flags[key] = true;
          } else {
            flags[key] = next;
            i += 1;
          }
        }
      }
    } else if (token.startsWith('-') && token.length === 2) {
      const shortKey = token.slice(1);
      const mapped = aliases[shortKey] ?? shortKey;
      if (booleanFlags.has(mapped)) {
        flags[mapped] = true;
      } else {
        const next = mainArgs[i + 1];
        if (next === undefined) {
          flags[mapped] = true;
        } else {
          flags[mapped] = next;
          i += 1;
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { flags, positionals, passthrough };
}

function flagString(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === 'string' ? val : undefined;
}

function flagBool(flags: Record<string, string | boolean>, key: string): boolean {
  return flags[key] === true || flags[key] === 'true';
}

function loadCorpusFile(filePath: string): Array<PolicyAction | LedgerEntry> {
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  if (raw.startsWith('[')) {
    return JSON.parse(raw) as Array<PolicyAction | LedgerEntry>;
  }
  if (raw.startsWith('{') && !raw.includes('\n')) {
    return [JSON.parse(raw) as PolicyAction | LedgerEntry];
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as PolicyAction | LedgerEntry);
}

function printHelp(): void {
  const text = `txward v${VERSION} — Deterministic x402, EVM Calldata & ERC-8004 Policy Firewall

Usage:
  txward <command> [options]

Commands:
  check          Evaluate a single EVM transaction or x402 payment against a YAML policy
  simulate       Replay a batch of actions (JSON/JSONL) with stateful rolling spend caps
  diff-policy    Compare verdicts of two policies over historical ledger or action corpus
  verify-ledger  Audit SHA-256 hash-chain integrity of a JSONL spend ledger
  demo-x402      Run a zero-key local HTTP 402 + EIP-3009 + ERC-8004 end-to-end demo
  mcp-proxy      Wrap a stdio MCP server with deterministic policy enforcement

Exit codes:
  0  ALLOW / VALID / OK
  2  DENY / TAMPERED LEDGER
  3  ESCALATE (human approval required)
  1  Usage or runtime error

Run "txward <command> --help" for command-specific flags.`;
  process.stdout.write(`${text}\n`);
}

function printCommandHelp(command: string): void {
  const map: Record<string, string> = {
    check: `Usage: txward check --policy <file> [options]
  --policy, -p <file>         YAML policy file (required)
  --tx <file-or-json>         PolicyAction JSON file path or inline JSON
  --kind <kind>               evm_tx | x402_payment | mcp_tool
  --to <address>              Target contract or native recipient address
  --data <hex>                EVM calldata hex
  --value <wei>               Native ETH value in wei
  --chain <id>                EVM chain ID (e.g. 8453)
  --amount-usd <num>          Action USD valuation (default: 0)
  --expected-out <bigint>     Expected swap output for slippage computation
  --expected-function <name>  Expected ABI function name (selector spoofing check)
  --expected-recipient <addr> Expected transfer/swap recipient address
  --merchant <host>           x402 merchant hostname or URL
  --asset <symbol-or-addr>    Payment asset symbol or contract address
  --pay-to <address>          x402 payTo recipient address
  --agent-card <file>         ERC-8004 agent card JSON file
  --ledger, -l <file>         Spend ledger JSONL file
  --record                    Append evaluated entry to --ledger
  --json                      Output machine-readable JSON`,
    simulate: `Usage: txward simulate --policy <file> --input <file> [options]
  --policy, -p <file>         YAML policy file (required)
  --input, -i <file>          JSON array or JSONL file of actions/ledger entries (required)
  --agent-card <file>         Default ERC-8004 agent card JSON file
  --ledger, -l <file>         Optional JSONL ledger path to record simulated entries
  --json                      Output machine-readable JSON`,
    'diff-policy': `Usage: txward diff-policy --base <file> --candidate <file> --input <file> [options]
  --base <file>               Base YAML policy file (required)
  --candidate <file>          Candidate YAML policy file (required)
  --input, -i <file>          JSON array or JSONL file of actions or ledger entries (required)
  --agent-card <file>         Default ERC-8004 agent card JSON file
  --json                      Output machine-readable JSON`,
    'verify-ledger': `Usage: txward verify-ledger --ledger <file> [--json]
  --ledger, -l <file>         JSONL spend ledger file to audit (required)
  --json                      Output machine-readable JSON`,
    'demo-x402': `Usage: txward demo-x402 [options]
  --policy, -p <file>         Optional custom YAML policy (uses built-in strict demo policy by default)
  --ledger, -l <file>         Optional JSONL ledger output path
  --json                      Output machine-readable JSON`,
    'mcp-proxy': `Usage: txward mcp-proxy --policy <file> [--ledger <file>] [--agent-card <file>] -- <cmd> [args...]
  --policy, -p <file>         YAML policy file (required)
  --ledger, -l <file>         Optional JSONL ledger file
  --agent-card <file>         Optional ERC-8004 agent card JSON file
  --guarded-tools <csv>       Additional comma-separated MCP tool names to enforce`,
  };
  process.stdout.write(`${map[command] ?? 'Unknown command'}\n`);
}

function verdictExitCode(verdict: 'ALLOW' | 'DENY' | 'ESCALATE'): number {
  if (verdict === 'ALLOW') return 0;
  if (verdict === 'ESCALATE') return 3;
  return 2;
}

async function cmdCheck(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('check');
    return 0;
  }
  const policyPath = flagString(parsed.flags, 'policy');
  if (!policyPath) {
    process.stderr.write('Error: --policy <file> is required\n');
    return 1;
  }
  const policy = loadPolicyFile(policyPath);
  const ledgerPath = flagString(parsed.flags, 'ledger');
  const ledger = new SpendLedger(ledgerPath ? { filePath: ledgerPath } : {});
  const agentCardPath = flagString(parsed.flags, 'agent-card');
  const agentCard = agentCardPath ? loadAgentCardFile(agentCardPath) : undefined;

  let action: PolicyAction;
  const txArg = flagString(parsed.flags, 'tx');
  if (txArg) {
    const rawJson = existsSync(txArg) ? readFileSync(txArg, 'utf8') : txArg;
    action = JSON.parse(rawJson) as PolicyAction;
  } else {
    const to = flagString(parsed.flags, 'to');
    const data = flagString(parsed.flags, 'data');
    const merchant = flagString(parsed.flags, 'merchant');
    const payTo = flagString(parsed.flags, 'pay-to');
    const explicitKind = flagString(parsed.flags, 'kind') as ActionKind | undefined;
    const kind: ActionKind =
      explicitKind ?? (merchant ? 'x402_payment' : 'evm_tx');

    const chainStr = flagString(parsed.flags, 'chain');
    const amountUsdStr = flagString(parsed.flags, 'amount-usd');
    const valueStr = flagString(parsed.flags, 'value');
    const expectedOutStr = flagString(parsed.flags, 'expected-out');
    const expectedFn = flagString(parsed.flags, 'expected-function');
    const expectedRecipient = flagString(parsed.flags, 'expected-recipient');
    const asset = flagString(parsed.flags, 'asset');
    const agentId = flagString(parsed.flags, 'agent-id');

    action = {
      kind,
      amountUsd: amountUsdStr !== undefined ? Number(amountUsdStr) : 0,
      ...(chainStr !== undefined ? { chainId: Number(chainStr) } : {}),
      ...(to ? { to: normalizeAddress(to) } : {}),
      ...(data ? { data: normalizeHex(data) } : {}),
      ...(valueStr ? { valueWei: valueStr } : {}),
      ...(expectedOutStr ? { expectedAmountOut: expectedOutStr } : {}),
      ...(expectedFn ? { expectedFunction: expectedFn } : {}),
      ...(expectedRecipient
        ? { expectedRecipient: normalizeAddress(expectedRecipient) }
        : {}),
      ...(merchant ? { merchant } : {}),
      ...(asset ? { asset } : {}),
      ...(payTo ? { payTo: normalizeAddress(payTo) } : {}),
      ...(agentId ? { agentId } : {}),
    };
  }

  const firewall = new PolicyFirewall({
    policy,
    ledger,
    ...(agentCard ? { defaultAgentCard: agentCard } : {}),
  });

  const record = flagBool(parsed.flags, 'record');
  const decision = record
    ? (await firewall.evaluateAndRecord(action, { commitOnAllow: true })).decision
    : await firewall.evaluate(action);

  if (flagBool(parsed.flags, 'json')) {
    process.stdout.write(`${jsonStringifySafe(decision)}\n`);
  } else {
    process.stdout.write(`${formatCheckDecision(decision)}\n`);
  }

  return verdictExitCode(decision.verdict);
}

async function cmdSimulate(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('simulate');
    return 0;
  }
  const policyPath = flagString(parsed.flags, 'policy');
  const inputPath = flagString(parsed.flags, 'input');
  if (!policyPath || !inputPath) {
    process.stderr.write('Error: --policy <file> and --input <file> are required\n');
    return 1;
  }

  const policy = loadPolicyFile(policyPath);
  const ledgerPath = flagString(parsed.flags, 'ledger');
  const ledger = new SpendLedger(ledgerPath ? { filePath: ledgerPath } : {});
  const agentCardPath = flagString(parsed.flags, 'agent-card');
  const agentCard = agentCardPath ? loadAgentCardFile(agentCardPath) : undefined;
  const corpus = loadCorpusFile(inputPath);

  const firewall = new PolicyFirewall({
    policy,
    ledger,
    ...(agentCard ? { defaultAgentCard: agentCard } : {}),
  });

  const results: Array<{
    index: number;
    kind: string;
    target: string;
    amountUsd: number;
    verdict: 'ALLOW' | 'DENY' | 'ESCALATE';
    reasonCodes: string[];
  }> = [];

  let denied = 0;
  let escalated = 0;
  let allowed = 0;

  for (let i = 0; i < corpus.length; i++) {
    const raw = corpus[i]!;
    const action = isLedgerEntry(raw) ? ledgerEntryToPolicyAction(raw) : raw;
    const { decision } = await firewall.evaluateAndRecord(action, { commitOnAllow: true });
    if (decision.verdict === 'ALLOW') allowed += 1;
    else if (decision.verdict === 'DENY') denied += 1;
    else escalated += 1;

    results.push({
      index: i,
      kind: action.kind,
      target: action.merchant ?? action.to ?? action.toolName ?? '-',
      amountUsd: action.amountUsd,
      verdict: decision.verdict,
      reasonCodes: decision.reasonCodes,
    });
  }

  const payload = {
    policyName: policy.config.name,
    policyHash: policy.policyHash,
    summary: { total: corpus.length, allowed, escalated, denied },
    results,
  };

  if (flagBool(parsed.flags, 'json')) {
    process.stdout.write(`${jsonStringifySafe(payload)}\n`);
  } else {
    process.stdout.write(
      `Simulation: ${policy.config.name} (${corpus.length} actions) | ALLOW=${allowed} ESCALATE=${escalated} DENY=${denied}\n\n`,
    );
    process.stdout.write(
      `${renderTable(
        ['#', 'Kind', 'Target', 'USD', 'Verdict', 'Reasons'],
        results.map((r) => [
          String(r.index),
          r.kind,
          r.target,
          `$${r.amountUsd}`,
          formatVerdictTag(r.verdict),
          r.reasonCodes.join(', ') || '-',
        ]),
      )}\n`,
    );
  }

  if (denied > 0) return 2;
  if (escalated > 0) return 3;
  return 0;
}

async function cmdDiffPolicy(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('diff-policy');
    return 0;
  }
  const basePath = flagString(parsed.flags, 'base');
  const candidatePath = flagString(parsed.flags, 'candidate');
  const inputPath = flagString(parsed.flags, 'input');
  if (!basePath || !candidatePath || !inputPath) {
    process.stderr.write(
      'Error: --base <file>, --candidate <file>, and --input <file> are required\n',
    );
    return 1;
  }

  const basePolicy = loadPolicyFile(basePath);
  const candidatePolicy = loadPolicyFile(candidatePath);
  const corpus = loadCorpusFile(inputPath);
  const agentCardPath = flagString(parsed.flags, 'agent-card');
  const agentCard = agentCardPath ? loadAgentCardFile(agentCardPath) : undefined;

  const report = await diffPolicies(basePolicy, candidatePolicy, corpus, {
    ...(agentCard ? { defaultAgentCard: agentCard } : {}),
  });

  if (flagBool(parsed.flags, 'json')) {
    process.stdout.write(`${jsonStringifySafe(report)}\n`);
  } else {
    process.stdout.write(`${formatDiffReport(report)}\n`);
  }
  return 0;
}

async function cmdVerifyLedger(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('verify-ledger');
    return 0;
  }
  const ledgerPath = flagString(parsed.flags, 'ledger') ?? parsed.positionals[0];
  if (!ledgerPath) {
    process.stderr.write('Error: --ledger <file> is required\n');
    return 1;
  }
  if (!existsSync(ledgerPath)) {
    process.stderr.write(`Error: ledger file not found: ${ledgerPath}\n`);
    return 1;
  }

  const result = verifyLedgerFile(ledgerPath);
  if (flagBool(parsed.flags, 'json')) {
    process.stdout.write(`${jsonStringifySafe({ ledgerPath, ...result })}\n`);
  } else {
    process.stdout.write(`${formatLedgerVerification(ledgerPath, result)}\n`);
  }
  return result.valid ? 0 : 2;
}

async function cmdDemoX402(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('demo-x402');
    return 0;
  }

  const policyPath = flagString(parsed.flags, 'policy');
  const policy: CompiledPolicy = policyPath
    ? loadPolicyFile(policyPath)
    : parsePolicyYaml(DEFAULT_DEMO_POLICY_YAML);
  const ledgerPath = flagString(parsed.flags, 'ledger');
  const ledger = new SpendLedger(ledgerPath ? { filePath: ledgerPath } : {});

  const server = await startMockX402Server();
  try {
    const wallet = createEphemeralAccount();
    const nowSec = Math.floor(Date.now() / 1000);
    const agentCard: Erc8004AgentCard = await signAgentCard(
      {
        erc8004Version: '1.0',
        agentId: 'eip155:8453:0x8004000000000000000000000000000000008004#42',
        name: 'txward-demo-agent',
        description: 'Ephemeral demo agent with signed ERC-8004 identity card',
        operatorAddress: wallet.address,
        endpoints: [
          {
            name: 'local-x402',
            endpoint: `${server.url}/api/market-data`,
            protocol: 'x402',
            version: '1.0',
          },
        ],
        capabilities: ['x402-payer'],
        trustTier: 'verified',
        reputationScore: 94,
        issuedAt: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
      { account: wallet.account, chainId: 8453 },
    );

    const firewall = new PolicyFirewall({
      policy,
      ledger,
      defaultAgentCard: agentCard,
    });

    const protectedFetch = createProtectedFetch({
      firewall,
      account: wallet.account,
      agentCard,
    });

    const endpoints = [
      { label: 'Market data ($0.25 USDC)', path: '/api/market-data' },
      { label: 'Whale firehose ($250.00 USDC)', path: '/api/whale-feed' },
      { label: 'Exotic token (1.00 EXOTIC)', path: '/api/exotic-token' },
      { label: 'Premium report ($15.00 USDC)', path: '/api/premium-report' },
    ];

    const outcomes: Array<{
      scenario: string;
      endpoint: string;
      verdict: string;
      httpStatus?: number;
      settlementTx?: Hex;
      reasonCodes: string[];
    }> = [];

    for (const ep of endpoints) {
      const targetUrl = `${server.url}${ep.path}`;
      try {
        const res = await protectedFetch(targetUrl);
        const receiptHdr = res.headers.get('x-payment-response');
        const receipt = receiptHdr ? decodeX402ReceiptHeader(receiptHdr) : undefined;
        outcomes.push({
          scenario: ep.label,
          endpoint: ep.path,
          verdict: 'ALLOW',
          httpStatus: res.status,
          ...(receipt?.transactionHash ? { settlementTx: receipt.transactionHash } : {}),
          reasonCodes: [],
        });
      } catch (err) {
        if (err instanceof TxwardBlockedError) {
          outcomes.push({
            scenario: ep.label,
            endpoint: ep.path,
            verdict: err.verdict,
            reasonCodes: err.decision.reasonCodes,
          });
        } else {
          throw err;
        }
      }
    }

    const ledgerAudit = ledger.verify();
    const summary = {
      serverUrl: server.url,
      merchantAddress: server.merchantAddress,
      ephemeralPayer: wallet.address as Address,
      agentId: agentCard.agentId,
      policyName: policy.config.name,
      settlementsExecuted: server.settlements.length,
      ledgerAudit,
      outcomes,
    };

    if (flagBool(parsed.flags, 'json')) {
      process.stdout.write(`${jsonStringifySafe(summary)}\n`);
    } else {
      process.stdout.write(`txward Local x402 + EIP-3009 + ERC-8004 Demo (zero RPC / zero mainnet keys)\n`);
      process.stdout.write(`Mock Merchant: ${server.url} (payTo=${server.merchantAddress})\n`);
      process.stdout.write(`Ephemeral Key: ${wallet.address}\n`);
      process.stdout.write(`ERC-8004 Card: ${agentCard.agentId} (tier=${agentCard.trustTier}, score=${agentCard.reputationScore})\n`);
      process.stdout.write(`Policy:        ${policy.config.name} (sha256:${policy.policyHash.slice(0, 12)})\n\n`);
      process.stdout.write(
        `${renderTable(
          ['Scenario', 'Endpoint', 'Verdict', 'Outcome / Reasons'],
          outcomes.map((o) => [
            o.scenario,
            o.endpoint,
            formatVerdictTag(o.verdict as 'ALLOW' | 'DENY' | 'ESCALATE'),
            o.verdict === 'ALLOW'
              ? `HTTP ${o.httpStatus} settled (tx=${o.settlementTx?.slice(0, 14) ?? 'n/a'}...)`
              : `blocked before signing (${o.reasonCodes.join(', ')})`,
          ]),
        )}\n\n`,
      );
      process.stdout.write(
        `Hash-Chained Ledger: ${ledgerAudit.valid ? 'VALID' : 'INVALID'} (${ledgerAudit.entryCount} entries, head=${ledgerAudit.headHash.slice(0, 16)}...)\n`,
      );
    }

    return ledgerAudit.valid ? 0 : 2;
  } finally {
    await server.close();
  }
}

async function cmdMcpProxy(parsed: ParsedCliArgs): Promise<number> {
  if (flagBool(parsed.flags, 'help')) {
    printCommandHelp('mcp-proxy');
    return 0;
  }
  const policyPath = flagString(parsed.flags, 'policy');
  if (!policyPath) {
    process.stderr.write('Error: --policy <file> is required\n');
    return 1;
  }
  const upstreamCmd = parsed.passthrough[0];
  if (!upstreamCmd) {
    process.stderr.write(
      'Error: upstream command is required after "--", e.g. txward mcp-proxy --policy p.yaml -- node server.js\n',
    );
    return 1;
  }
  const policy = loadPolicyFile(policyPath);
  const ledgerPath = flagString(parsed.flags, 'ledger');
  const ledger = new SpendLedger(ledgerPath ? { filePath: ledgerPath } : {});
  const agentCardPath = flagString(parsed.flags, 'agent-card');
  const agentCard = agentCardPath ? loadAgentCardFile(agentCardPath) : undefined;
  const guardedCsv = flagString(parsed.flags, 'guarded-tools');
  const guardedTools = guardedCsv
    ? guardedCsv.split(',').map((s) => s.trim()).filter(Boolean)
    : undefined;

  const firewall = new PolicyFirewall({
    policy,
    ledger,
    ...(agentCard ? { defaultAgentCard: agentCard } : {}),
  });

  const handle = runStdioMcpProxy({
    firewall,
    ...(guardedTools ? { guardedTools } : {}),
    upstreamCommand: upstreamCmd,
    upstreamArgs: parsed.passthrough.slice(1),
  });

  return handle.done;
}

export async function runCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    printHelp();
    return 0;
  }
  if (command === '--version' || command === '-v' || command === 'version') {
    process.stdout.write(`txward ${VERSION}\n`);
    return 0;
  }

  const parsed = parseCliArgs(rest);

  try {
    switch (command) {
      case 'check':
        return await cmdCheck(parsed);
      case 'simulate':
        return await cmdSimulate(parsed);
      case 'diff-policy':
        return await cmdDiffPolicy(parsed);
      case 'verify-ledger':
        return await cmdVerifyLedger(parsed);
      case 'demo-x402':
        return await cmdDemoX402(parsed);
      case 'mcp-proxy':
        return await cmdMcpProxy(parsed);
      default:
        process.stderr.write(`Unknown command: ${command}\nRun "txward --help" for usage.\n`);
        return 1;
    }
  } catch (err) {
    process.stderr.write(
      `Error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('/cli/index.js') ||
    process.argv[1].endsWith('\\cli\\index.js') ||
    process.argv[1].endsWith('/txward'));

if (isDirectExecution) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Fatal: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
