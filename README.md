# txward

[![CI](https://github.com/luoyeETH/txward/actions/workflows/ci.yml/badge.svg)](https://github.com/luoyeETH/txward/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-22%2B%20%7C%2024%20LTS-339933.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x%20Strict%20ESM-3178C6.svg)](https://www.typescriptlang.org/)

**Deterministic x402 Payment, EVM Calldata & ERC-8004 Policy Firewall for AI Agents.**

Foundry-style spending invariants, real EVM ABI calldata inspection, HTTP 402 (`x402`) EIP-3009 micropayment guardrails, ERC-8004 agent trust gates, a tamper-evident SHA-256 hash-chained ledger, and an MCP `stdio` policy proxy — all verifiable locally with **zero RPC endpoints and zero mainnet private keys required**.

---

## Why `txward`?

Autonomous agents that hold signing keys or pay HTTP 402 endpoints face concrete value-loss failure modes: prompt-injected infinite `ERC20.approve(uint256.max)` calls, spoofed swap recipients, unguarded zero-`minOut` DEX swaps, runaway micropayment loops, and unverified third-party agent identities.

`txward` enforces deterministic, pre-signing invariants in microseconds before a single EIP-3009 signature or onchain transaction leaves the agent process:

- **Real EVM ABI & Calldata Inspection (`viem`)** — Decodes ERC-20 (`approve`, `transfer`, `transferFrom`, `increaseAllowance`, `permit`), WETH (`deposit`, `withdraw`), Uniswap V2 & V3 swaps (`swapExactTokensForTokens`, `exactInputSingle`, `exactInput`), and custom ABIs; blocks infinite approvals, selector/recipient spoofing, truncated/padded calldata, and excessive DEX slippage.
- **Full HTTP 402 (`x402`) Client + Local Cryptographic Facilitator** — Parses `X-PAYMENT-REQUIRED` challenges, evaluates policy before signing real secp256k1 EIP-3009 `TransferWithAuthorization` payloads via `createProtectedFetch()`, and ships a built-in localhost mock merchant + cryptographic facilitator with nonce replay protection.
- **ERC-8004 Agent Identity & Trust Gates** — Cryptographically verifies EIP-712 attested Agent Registration Cards, trust-tier floors (`unverified` → `community` → `verified` → `audited`), reputation scores, capabilities, and revocations.
- **Declarative YAML Policy DSL & "What-If" Policy Diff** — Express per-tx caps, rolling 1h/24h/session USD ceilings, allow/deny lists, and human escalation rules (`ALLOW` | `DENY` | `ESCALATE`), and replay historical ledgers across policy revisions with `txward diff-policy`.
- **Tamper-Evident SHA-256 Spend Ledger** — Append-only JSONL ledger chaining every decision (`sha256(prevHash + canonicalJson(body))`) with `txward verify-ledger` auditing against edits, deletions, or reordering.
- **MCP `stdio` Policy Proxy** — Drop-in JSON-RPC 2.0 proxy wrapping any upstream MCP wallet/payment server, short-circuiting policy breaches (`-32042` / `-32043`) before the upstream tool ever sees the request.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] --> Entry{"Boundary Adapter"}
    Entry -->|"HTTP 402 fetch"| X402["x402 Protected Fetch"]
    Entry -->|"JSON-RPC 2.0 stdio"| MCP["MCP Policy Proxy"]
    Entry -->|"CLI / SDK"| FW["PolicyFirewall Evaluator"]
    X402 --> FW
    MCP --> FW

    FW --> EVM["EVM ABI Decoder (viem)"]
    FW --> ERC["ERC-8004 Trust Gate (EIP-712)"]
    FW --> YAML["YAML Policy Invariants"]
    FW <--> Ledger["SHA-256 Hash-Chained JSONL Ledger"]

    FW -->|"ALLOW"| Sign["EIP-3009 Signer / Upstream Forward"]
    FW -->|"DENY"| Block["Block Before Signing (Exit 2 / -32042)"]
    FW -->|"ESCALATE"| Escalate["Human Approval Hook (Exit 3 / -32043)"]
```

---

## Comparison

| Capability | `txward` | Ad-hoc Wallet Scripts | Single-Vendor Custodial Agent Wallets | Basic x402 Guards |
| --- | :---: | :---: | :---: | :---: |
| Real EVM ABI calldata decoding (`approve`, swaps, custom ABIs) | Yes | Partial | Vendor-locked | No |
| Infinite approval, selector/recipient spoofing & slippage ceilings | Yes | Manual | Partial | No |
| Full HTTP 402 (`x402`) + real EIP-3009 sign & verify | Yes | Manual | Vendor API | Partial |
| Zero-RPC localhost mock merchant + cryptographic facilitator | Yes | No | No | Rarely |
| ERC-8004 EIP-712 Agent Card & trust-tier gating | Yes | No | No | No |
| Tamper-evident SHA-256 hash-chained spend ledger + verifier | Yes | No | Hosted logs | No |
| Stateful "what-if" policy-diff replay (`diff-policy`) | Yes | No | No | No |
| Drop-in `stdio` MCP JSON-RPC 2.0 policy proxy | Yes | No | Separate server | No |
| Zero mandatory RPC URLs, API keys, or cloud dependencies | Yes | No | No | Partial |

---

## Quickstart

Requires **Node.js 22+** (tested on Node.js 24 LTS). No RPC endpoint, funded wallet, or API key is needed.

```bash
git clone https://github.com/luoyeETH/txward.git
cd txward
npm install
npm run build
```

### 1. Run the zero-key local `x402` + EIP-3009 + ERC-8004 demo

Spins up an ephemeral localhost x402 merchant & cryptographic facilitator, generates a local ephemeral wallet and signed ERC-8004 agent card, executes 4 live HTTP 402 scenarios, and verifies the resulting SHA-256 ledger:

```bash
node dist/cli/index.js demo-x402
```

Captured output:

```text
txward Local x402 + EIP-3009 + ERC-8004 Demo (zero RPC / zero mainnet keys)
Mock Merchant: http://127.0.0.1:40829 (payTo=0x18e18660cb86525140d4d25e7b43e5ff93460a0a)
Ephemeral Key: 0xddfceb97455f2b24cf4d062fd033114ce3339173
ERC-8004 Card: eip155:8453:0x8004000000000000000000000000000000008004#42 (tier=verified, score=94)
Policy:        txward-demo-strict (sha256:739cac74879c)

Scenario                      | Endpoint            | Verdict    | Outcome / Reasons
------------------------------+---------------------+------------+-------------------------------------------------------------------------------------------------------------------------------------------------
Market data ($0.25 USDC)      | /api/market-data    | [ALLOW]    | HTTP 200 settled (tx=0x25ed74a0bfbe...)
Whale firehose ($250.00 USDC) | /api/whale-feed     | [DENY]     | blocked before signing (LIMIT_PER_TX_EXCEEDED, LIMIT_HOURLY_EXCEEDED, LIMIT_DAILY_EXCEEDED, ESCALATE_AMOUNT_THRESHOLD, X402_PAYMENT_EXCEEDS_MAX)
Exotic token (1.00 EXOTIC)    | /api/exotic-token   | [DENY]     | blocked before signing (X402_ASSET_NOT_ALLOWED)
Premium report ($15.00 USDC)  | /api/premium-report | [ESCALATE] | blocked before signing (ESCALATE_AMOUNT_THRESHOLD)

Hash-Chained Ledger: VALID (4 entries, head=23e0d2af698759c8...)
```

### 2. Inspect EVM calldata (`ERC20.approve(uint256.max)` blocked with exit code `2`)

```bash
node dist/cli/index.js check \
  --policy policies/strict-agent.yaml \
  --chain 8453 \
  --to 0x833589fcd6edb6e08f4c7c32d4f71b54bda02913 \
  --data 0x095ea7b30000000000000000000000002626664c2603336e57b271c5c0b26f421741e481ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff \
  --amount-usd 1
```

Captured output (exit code `2`):

```text
Verdict:  [DENY]  (1587 us)
Policy:   strict-agent (sha256:99ec92b20881)
Reasons:  EVM_INFINITE_APPROVAL, EVM_APPROVAL_EXCEEDS_MAX
Calldata: status=decoded standard=ERC20 fn=approve selector=0x095ea7b3
Approval: spender=0x2626664c2603336e57b271c5c0b26f421741e481 amount=115792089237316195423570985008687907853269984665640564039457584007913129639935 infinite=true
Spend:    1h=$0 -> $1 | 24h=$0 -> $1 | session=$0 -> $1
```

### 3. Replay historical ledger traffic against a stricter policy (`diff-policy`)

```bash
node dist/cli/index.js diff-policy \
  --base policies/relaxed-agent.yaml \
  --candidate policies/strict-agent.yaml \
  --input examples/fixtures/sample-ledger.jsonl
```

Captured output:

```text
Policy Diff: relaxed-agent (a7cb5b866b) -> strict-agent (99ec92b208)
Replayed:    6 actions | unchanged=3 | newlyDenied=2 | newlyEscalated=1 | newlyAllowed=0
Base counts: ALLOW=5 ESCALATE=0 DENY=1
Cand counts: ALLOW=2 ESCALATE=1 DENY=3

# | Action                                                    | USD | Base -> Candidate | Candidate Reasons
--+-----------------------------------------------------------+-----+-------------------+--------------------------------------------------------------------------------------------------------------------------------------------------------
3 | x402:quotes.verified-data.io                              | $14 | ALLOW -> ESCALATE | ESCALATE_AMOUNT_THRESHOLD
4 | x402:unverified-feed.example.com                          | $45 | ALLOW -> DENY     | LIMIT_PER_TX_EXCEEDED, LIMIT_HOURLY_EXCEEDED, ESCALATE_AMOUNT_THRESHOLD, X402_MERCHANT_NOT_ALLOWED, X402_PAYMENT_EXCEEDS_MAX, EVM_RECIPIENT_NOT_ALLOWED
5 | evm:0x2626664c2603336e57b271c5c0b26f421741e481:0x414bf389 | $12 | ALLOW -> DENY     | ESCALATE_AMOUNT_THRESHOLD, EVM_EXCESSIVE_SLIPPAGE
```

### 4. Audit SHA-256 spend ledger integrity (`verify-ledger`)

```bash
node dist/cli/index.js verify-ledger --ledger examples/fixtures/sample-ledger.jsonl
```

Captured output:

```text
Ledger:   examples/fixtures/sample-ledger.jsonl
Status:   [VALID]
Entries:  6
HeadHash: 1383ace709b9622ded442213e0d1a8e8139a7ae74881fa37c544496eca91ab68
```

### 5. Wrap any `stdio` MCP server with `txward mcp-proxy`

```bash
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_transaction","arguments":{"chainId":8453,"to":"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913","data":"0x095ea7b30000000000000000000000002626664c2603336e57b271c5c0b26f421741e481ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","amountUsd":1}}}' \
  | node dist/cli/index.js mcp-proxy --policy policies/strict-agent.yaml -- node examples/fixtures/mock-mcp-server.mjs
```

Blocked tool calls receive a deterministic JSON-RPC 2.0 error (`code: -32042`) containing the full rule trace and ledger hash without ever forwarding to the upstream server.

---

## TypeScript SDK

### Policy-enforced `x402` `fetch` client

```ts
import {
  PolicyFirewall,
  SpendLedger,
  createEphemeralAccount,
  createProtectedFetch,
  loadPolicyFile,
} from 'txward';

const policy = loadPolicyFile('./policies/strict-agent.yaml');
const ledger = new SpendLedger({ filePath: './spend-ledger.jsonl' });
const firewall = new PolicyFirewall({ policy, ledger });
const wallet = createEphemeralAccount();

const protectedFetch = createProtectedFetch({
  firewall,
  account: wallet.account,
  onEscalate: async (decision, req) => {
    console.warn(`Escalation needed for $${req.maxAmountRequired}: ${decision.reasonCodes.join(', ')}`);
    return false;
  },
});

// Automatically parses HTTP 402, evaluates invariants, signs EIP-3009 if ALLOW,
// commits settled spend to the SHA-256 ledger, or throws TxwardBlockedError before signing.
const response = await protectedFetch('http://127.0.0.1:8402/api/market-data');
```

### Pre-signing EVM calldata invariant check

```ts
import { PolicyFirewall, loadPolicyFile } from 'txward';

const firewall = new PolicyFirewall({
  policy: loadPolicyFile('./policies/strict-agent.yaml'),
});

const { decision } = await firewall.evaluateAndRecord({
  kind: 'evm_tx',
  chainId: 8453,
  amountUsd: 12,
  to: '0x2626664c2603336e57b271c5c0b26f421741e481',
  data: swapCalldata,
  expectedAmountOut: 1_000_000n,
});

if (decision.verdict !== 'ALLOW') {
  throw new Error(`Blocked (${decision.verdict}): ${decision.reasonCodes.join(', ')}`);
}
```

---

## CLI Reference & Exit Codes

| Command | Description |
| --- | --- |
| `txward check --policy <file> [flags]` | Evaluate a single EVM transaction or x402 payment (`--json`, `--ledger`, `--record`, `--agent-card`) |
| `txward simulate --policy <file> --input <file>` | Stateful batch replay of JSON/JSONL actions with rolling spend windows |
| `txward diff-policy --base <file> --candidate <file> --input <file>` | Compare policy verdicts over historical ledger or action corpus |
| `txward verify-ledger --ledger <file>` | Verify SHA-256 hash-chain continuity, sequence integrity, and genesis hash |
| `txward demo-x402 [--policy <file>] [--ledger <file>]` | Run zero-key local HTTP 402 + EIP-3009 + ERC-8004 end-to-end demo |
| `txward mcp-proxy --policy <file> -- <cmd> [args...]` | Enforce policies over a `stdio` JSON-RPC 2.0 MCP server |

| Exit Code | Meaning |
| :---: | --- |
| `0` | `ALLOW` / valid ledger / command succeeded |
| `2` | `DENY` / tampered ledger / policy violation |
| `3` | `ESCALATE` (human approval required) |
| `1` | Usage, schema, or runtime error |

---

## Benchmarks

Measured locally with `npm run bench` on **Node.js v24.16.0 (`linux/x64`)**:

| Operation | Iterations | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| EVM calldata decode (`ERC-20 approve`) | 5,000 | 4.8 | 14.1 | 33.3 | 138,096 |
| EVM calldata decode (`Uniswap V3 swap`) | 5,000 | 9.3 | 26.1 | 54.9 | 77,949 |
| `PolicyFirewall.evaluate` (EVM swap + invariants) | 5,000 | 13.9 | 33.7 | 56.7 | 56,438 |
| `SpendLedger.append` (SHA-256 chain) | 1,000 | 5.2 | 14.7 | 57.1 | 127,275 |
| `SpendLedger.verify` (1,000-entry chain) | 50 | 3,382.8 | 6,200.6 | 8,933.8 | 272 |
| EIP-3009 sign + verify (`secp256k1`) | 100 | 2,460.9 | 3,658.4 | 8,443.1 | 373 |
| ERC-8004 card EIP-712 verify + trust gate | 100 | 1,876.8 | 2,866.4 | 3,867.6 | 509 |

Run examples and tests locally:

```bash
npm run typecheck
npm run build
npm test
npm run bench
npm run example:x402
npm run example:diff
```

---

## License

MIT © 2026 [luoyeETH](https://github.com/luoyeETH). See [LICENSE](./LICENSE).

---

### Verifiable Agent Stack

Part of the **Verifiable Agent Infrastructure & Agentic Web3** suite by [luoyeETH](https://github.com/luoyeETH):

| Boundary | Repository | Language | Focus |
| --- | --- | --- | --- |
| **Value & Web3** | [`txward`](https://github.com/luoyeETH/txward) | TypeScript | x402 payment, EVM calldata & ERC-8004 policy firewall |
| **Tool Contracts** | [`mcp-ratchet`](https://github.com/luoyeETH/mcp-ratchet) | TypeScript | Zero-LLM MCP contract lockfile, rug-pull scanner & context-tax CI gate |
| **Inference & Streaming** | [`routevcr`](https://github.com/luoyeETH/routevcr) | Go | Single-binary multi-model router, budget breaker & deterministic SSE VCR proxy |
| **State & Memory** | [`episodag`](https://github.com/luoyeETH/episodag) | Python | Local SQLite causal-episodic memory & deterministic token-budget context compiler |
| **Eval & Observability** | [`trajgauge`](https://github.com/luoyeETH/trajgauge) | Python | Deterministic agent trajectory assertions, structural divergence diff & profiler |
