# Changelog

All notable changes to `txward` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-15

### Added

- **Adversarial Security, Fuzzing & Invariant Suite (`test/security-adversarial.test.ts`)**:
  - 250-iteration seeded malformed/truncated/padded/unknown-selector calldata fuzzer verifying fail-closed `DENY` behavior.
  - 100-iteration DEX slippage monotonicity fuzzer, EIP-3009 signature bit-flip & cross-chain/cross-contract replay tests, 3-hour sliding-window saturation & roll-off invariants, hash-chain tamper matrix, and ERC-8004 attestation forgery/revocation checks.
- **Examples, Reference Policies & Verified Fixtures (`policies/`, `examples/`)**:
  - Production-style `policies/strict-agent.yaml` and staging `policies/relaxed-agent.yaml`.
  - Pre-verified SHA-256 hash-chained `examples/fixtures/sample-ledger.jsonl`, `sample-actions.json`, `mock-mcp-server.mjs`, and runnable SDK demos (`example:x402`, `example:diff`).
- **Benchmarks, CI & OSS Documentation (`benchmarks/`, `.github/workflows/ci.yml`, `README.md`)**:
  - Local latency & throughput benchmark harness (`npm run bench`) covering calldata decoding, policy evaluation, ledger chaining, EIP-3009 crypto, and ERC-8004 verification.
  - Node.js 24 GitHub Actions CI workflow running typecheck, build, tests, and CLI smoke checks, plus `CONTRIBUTING.md`, `SECURITY.md`, and complete `README.md`.

### Changed

- Bumped package and CLI version to `0.3.0` for public release.

## [0.2.0] - 2026-12-08

### Added

- **HTTP 402 (`x402`) Payment Firewall & Local Cryptographic Mock Server (`src/x402/`)**:
  - `X-PAYMENT-REQUIRED`, `X-PAYMENT`, and `X-PAYMENT-RESPONSE` base64 wire codecs and USD valuation helpers.
  - `createProtectedFetch()` middleware enforcing policy invariants and human-escalation callbacks prior to EIP-3009 signing, with automatic spend-ledger recording.
  - Zero-key localhost mock x402 merchant and cryptographic EIP-3009 facilitator server (`/facilitator/verify`, `/facilitator/settle`, multi-tier paid endpoints, and `NonceRegistry` replay protection).
- **MCP `stdio` Policy Proxy (`src/mcp/`)**:
  - JSON-RPC 2.0 `stdio` proxy wrapping upstream MCP servers, intercepting EVM and payment `tools/call` requests, short-circuiting policy violations (`-32042` / `-32043`) before upstream delivery, and logging every decision to the hash-chained ledger.
- **`txward` CLI (`src/cli/`)**:
  - Subcommands `check`, `simulate`, `diff-policy`, `verify-ledger`, `demo-x402`, and `mcp-proxy` with formatted terminal tables, `--json` output, and deterministic CI exit codes (`0`/`2`/`3`/`1`).

## [0.1.0] - 2026-12-01

### Added

- **EVM ABI & Calldata Inspector (`src/evm/`)**:
  - Built-in ABI registry for ERC-20 (`approve`, `transfer`, `transferFrom`, `increaseAllowance`, `permit`), WETH (`deposit`, `withdraw`), Uniswap V2 (`swapExactTokensForTokens`, `swapExactETHForTokens`), Uniswap V3 (`exactInputSingle`, `exactInput`), and custom ABI registration.
  - Detection of infinite approvals (`>= 2^255`), strict fixed-length calldata validation, selector spoofing, recipient spoofing, and basis-point DEX slippage calculation.
  - Real secp256k1 EIP-712 & EIP-3009 `TransferWithAuthorization` signer, verifier, and `NonceRegistry` replay guard using `viem`.
- **Tamper-Evident Spend Ledger (`src/ledger/`)**:
  - Append-only SHA-256 hash-chained JSONL spend & decision ledger with canonical JSON serialization, rolling-window spend aggregation, and `verifyLedgerFile()` integrity auditing.
- **ERC-8004 Agent Identity & Trust Gate (`src/erc8004/`)**:
  - Agent registration card schema validator, EIP-712 attestation signing/verification, trust-tier ranking, reputation thresholds, capability checks, and revocation enforcement.
- **Declarative YAML Policy Engine & Policy-Diff Replay (`src/policy/`)**:
  - Strict YAML policy schema validator with deterministic SHA-256 `policyHash`.
  - Foundry-style invariant evaluator enforcing chain gates, per-tx/hourly/daily/session rolling USD limits, EVM allow/deny lists, approval & slippage ceilings, x402 merchant/asset/validity rules, ERC-8004 trust gates, and `ALLOW` | `DENY` | `ESCALATE` verdicts with ordered rule traces.
  - `diffPolicies()` historical replay engine for comparing policy revisions over ledgers or transaction corpora.
