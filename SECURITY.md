# Security Policy

## Scope

`txward` acts as a deterministic pre-signing policy firewall for EVM calldata, HTTP 402 (`x402`) EIP-3009 micropayments, ERC-8004 agent identity proofs, and MCP tool invocations.

Security-sensitive surfaces include:

- **EVM ABI decoding & selector inspection** (`src/evm/decoder.ts`): calldata padding/truncation bypasses, selector spoofing, recipient spoofing, infinite approval evasion, and DEX slippage miscalculation.
- **EIP-712 / EIP-3009 signing & verification** (`src/evm/eip3009.ts`): domain separation, nonce replay protection, expiration boundary enforcement, and signature malleability/recovery.
- **Policy evaluation & rolling limits** (`src/policy/evaluator.ts`): verdict precedence (`DENY > ESCALATE > ALLOW`), floating-point spend accumulation drift, and wildcard merchant matching edge cases.
- **Hash-chained ledger integrity** (`src/ledger/store.ts`): canonical serialization collisions and hash-chain verification bypasses.
- **ERC-8004 trust verification** (`src/erc8004/validator.ts`): attestation signature validation, attester allowlists, and revocation enforcement.
- **MCP policy proxy** (`src/mcp/proxy.ts`): argument extraction bypasses or unintended request forwarding on blocked tool calls.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.3.x   | Yes       |
| 0.2.x   | Security fixes |
| < 0.2   | No        |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities or policy bypasses.

Instead, report vulnerabilities privately via email to **dev@luoye.de** with:

- A clear description of the vulnerability and affected module(s)
- Minimal reproduction input (YAML policy + calldata/x402 challenge/JSON-RPC payload)
- Observed verdict vs. expected verdict

You can expect an initial acknowledgment within 72 hours and coordinated disclosure once a verified fix and regression test are prepared.

## Operational Guidance

- Never commit real mainnet private keys or `.env` files to source control.
- Use `txward` in defense-in-depth alongside smart-contract account spending limits or hardware/KMS signers for high-value treasuries.
- Periodically verify persisted spend ledgers with `txward verify-ledger --ledger <path>` against a pinned out-of-band `headHash`.
