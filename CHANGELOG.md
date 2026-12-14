# Changelog

All notable changes to `txward` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

### Added

- **EVM ABI & Calldata Inspector (`src/evm/`)**:
  - Built-in ABI registry for ERC-20 (`approve`, `transfer`, `transferFrom`, `increaseAllowance`, `permit`), WETH (`deposit`, `withdraw`), Uniswap V2 (`swapExactTokensForTokens`, `swapExactETHForTokens`), Uniswap V3 (`exactInputSingle`, `exactInput`), and custom ABI registration.
  - Detection of infinite approvals (`>= 2^255`), strict fixed-length calldata validation, selector spoofing, recipient spoofing, and basis-point DEX slippage calculation.
  - Real secp256k1 EIP-712 & EIP-3009 `TransferWithAuthorization` signer, verifier, and `NonceRegistry` replay guard using `viem`.
- **Declarative YAML Policy Engine & Policy-Diff Replay (`src/policy/`)**:
  - Strict YAML policy schema validator with deterministic SHA-256 `policyHash`.
  - Foundry-style invariant evaluator enforcing chain gates, per-tx/hourly/daily/session rolling USD limits, EVM allow/deny lists, approval & slippage ceilings, x402 merchant/asset/validity rules, ERC-8004 trust gates, and `ALLOW` | `DENY` | `ESCALATE` verdicts with ordered rule traces.
  - `diffPolicies()` historical replay engine for comparing policy revisions over ledgers or transaction corpora.
- **Tamper-Evident Spend Ledger (`src/ledger/`)**:
  - Append-only SHA-256 hash-chained JSONL spend & decision ledger with canonical JSON serialization, rolling-window spend aggregation, and `verifyLedgerFile()` integrity auditing.
- **ERC-8004 Agent Identity & Trust Gate (`src/erc8004/`)**:
  - Agent registration card schema validator, EIP-712 attestation signing/verification, trust-tier ranking, reputation thresholds, capability checks, and revocation enforcement.
- **HTTP 402 (`x402`) Payment Firewall & Local Mock Server (`src/x402/`)**:
  - Challenge parser, `X-PAYMENT` / `X-PAYMENT-RESPONSE` base64 codecs, and `createProtectedFetch()` middleware enforcing policy before signing.
  - Zero-key localhost mock x402 merchant and cryptographic EIP-3009 facilitator server for local end-to-end testing and demos.
- **MCP `stdio` Policy Proxy (`src/mcp/`)**:
  - JSON-RPC 2.0 `stdio` proxy intercepting financial/transaction `tools/call` requests, blocking policy violations (`-32042` / `-32043`) before upstream delivery, and logging every decision to the hash-chained ledger.
- **CLI, Examples, Benchmarks & CI (`src/cli/`, `examples/`, `benchmarks/`, `.github/workflows/ci.yml`)**:
  - `txward` CLI supporting `check`, `simulate`, `diff-policy`, `verify-ledger`, `demo-x402`, and `mcp-proxy` with human tables, `--json` output, and CI exit codes (`0`/`2`/`3`/`1`).
  - Reference `policies/strict-agent.yaml` and `policies/relaxed-agent.yaml`, verified ledger fixture, runnable SDK examples, latency benchmarks, and Node 24 CI workflow.
