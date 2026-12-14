# Contributing to `txward`

Thank you for your interest in contributing to `txward`. This project enforces deterministic spending and transaction safety invariants for autonomous AI agents, so correctness, cryptographic fidelity, and clear audit trails are first-class priorities.

## Development Setup

Requirements:

- Node.js 22+ (Node.js 24 LTS recommended)
- npm 10+

Clone and verify locally:

```bash
git clone https://github.com/luoyeETH/txward.git
cd txward
npm install
npm run typecheck
npm run build
npm test
```

## Project Layout

- `src/evm/` — Real ABI/calldata decoding (`viem`) and EIP-712 / EIP-3009 cryptographic signing & verification
- `src/policy/` — YAML policy schema validator, deterministic invariant evaluator, and policy-diff replay engine
- `src/ledger/` — SHA-256 hash-chained JSONL spend ledger and integrity verifier
- `src/erc8004/` — ERC-8004 agent registration manifest validator and trust-tier gate
- `src/x402/` — HTTP 402 (`x402`) protocol codecs, `createProtectedFetch()` middleware, and localhost mock merchant + facilitator server
- `src/mcp/` — `stdio` JSON-RPC 2.0 MCP policy proxy wrapper
- `src/cli/` — CLI entry point (`check`, `simulate`, `diff-policy`, `verify-ledger`, `demo-x402`, `mcp-proxy`)
- `test/` — Unit, live localhost E2E, CLI, and adversarial security/fuzz tests
- `policies/` — Reference strict & relaxed YAML policy templates
- `examples/` — Runnable SDK demos and verified fixtures
- `benchmarks/` — Local latency and throughput benchmarks

## Pull Request Guidelines

1. **Conventional Commits**: Prefix commits with `feat:`, `fix:`, `test:`, `docs:`, `perf:`, `refactor:`, or `ci:`.
2. **Strict TypeScript**: Code must pass `npm run typecheck` with `strict` and `noUncheckedIndexedAccess` enabled.
3. **Adversarial Tests**: Any new policy rule, ABI decoder entry, or protocol parser should include both happy-path tests and adversarial/bypass test cases under `test/`.
4. **Zero Mandatory Secrets**: All tests, CLI demos, and examples must run completely offline/locally without RPC keys or mainnet private keys.
5. **Run Full Verification** before opening a PR:

```bash
npm run typecheck && npm run build && npm test && npm run bench
```
