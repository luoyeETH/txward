import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  GENESIS_HASH,
  SpendLedger,
  verifyLedgerEntries,
  verifyLedgerFile,
  verifyLedgerJsonl,
} from '../src/ledger/index.js';

describe('SHA-256 hash-chained spend ledger', () => {
  it('appends hash-chained entries, persists JSONL, and verifies cleanly', () => {
    const dir = mkdtempSync(join(tmpdir(), 'txward-ledger-'));
    try {
      const filePath = join(dir, 'spend.jsonl');
      const ledger = new SpendLedger({ filePath });

      const t0 = 1_760_000_000_000;
      const e0 = ledger.append({
        timestampMs: t0,
        actionType: 'x402_payment',
        verdict: 'ALLOW',
        committed: true,
        amountUsd: 1.5,
        asset: 'USDC',
        chainId: 8453,
        merchant: 'api.example.com',
        agentId: 'agent-1',
        policyHash: 'abc123',
        reasonCodes: [],
      });
      const e1 = ledger.append({
        timestampMs: t0 + 60_000,
        actionType: 'x402_payment',
        verdict: 'DENY',
        committed: false,
        amountUsd: 500,
        asset: 'USDC',
        chainId: 8453,
        merchant: 'api.example.com',
        agentId: 'agent-1',
        policyHash: 'abc123',
        reasonCodes: ['LIMIT_PER_TX_EXCEEDED'],
      });
      const e2 = ledger.append({
        timestampMs: t0 + 120_000,
        actionType: 'x402_payment',
        verdict: 'ALLOW',
        committed: true,
        amountUsd: 2.25,
        asset: 'USDC',
        chainId: 8453,
        merchant: 'api.example.com',
        agentId: 'agent-1',
        policyHash: 'abc123',
        reasonCodes: [],
      });

      assert.equal(e0.prevHash, GENESIS_HASH);
      assert.equal(e1.prevHash, e0.entryHash);
      assert.equal(e2.prevHash, e1.entryHash);

      const fileVerification = verifyLedgerFile(filePath);
      assert.equal(fileVerification.valid, true);
      assert.equal(fileVerification.entryCount, 3);
      assert.equal(fileVerification.headHash, e2.entryHash);

      // Reload from disk and verify rolling-window aggregation excludes DENY entries.
      const reloaded = new SpendLedger({ filePath });
      const rolling = reloaded.getRollingSpend(t0 + 180_000, {
        windowMs: 3_600_000,
        agentId: 'agent-1',
      });
      assert.equal(rolling.totalUsd, 3.75);
      assert.equal(rolling.count, 2);

      // Older entries fall outside a short window.
      const narrow = reloaded.getRollingSpend(t0 + 180_000, {
        windowMs: 90_000,
        agentId: 'agent-1',
      });
      assert.equal(narrow.totalUsd, 2.25);
      assert.equal(narrow.count, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('detects tampered fields, deleted entries, and reordered entries', () => {
    const dir = mkdtempSync(join(tmpdir(), 'txward-tamper-'));
    try {
      const filePath = join(dir, 'spend.jsonl');
      const ledger = new SpendLedger({ filePath });
      const baseTs = 1_760_000_000_000;
      for (let i = 0; i < 3; i++) {
        ledger.append({
          timestampMs: baseTs + i * 1000,
          actionType: 'evm_tx',
          verdict: 'ALLOW',
          committed: true,
          amountUsd: 10 + i,
          policyHash: 'hash-1',
          reasonCodes: [],
        });
      }

      const rawLines = readFileSync(filePath, 'utf8').trim().split('\n');

      // 1. Tamper amountUsd on entry 1
      const tampered = [...rawLines];
      tampered[1] = tampered[1]!.replace('"amountUsd":11', '"amountUsd":1');
      const resTamper = verifyLedgerJsonl(tampered.join('\n'));
      assert.equal(resTamper.valid, false);
      assert.ok(resTamper.anomalies.some((a) => a.code === 'TAMPERED_HASH' && a.line === 2));

      // 2. Delete middle entry
      const deleted = [rawLines[0]!, rawLines[2]!];
      const resDelete = verifyLedgerJsonl(deleted.join('\n'));
      assert.equal(resDelete.valid, false);
      assert.ok(resDelete.anomalies.some((a) => a.code === 'SEQUENCE_GAP'));
      assert.ok(resDelete.anomalies.some((a) => a.code === 'BROKEN_CHAIN'));

      // 3. Reorder entries 1 and 2
      const entries = [...ledger.getEntries()];
      const reordered = [entries[0]!, entries[2]!, entries[1]!];
      const resReorder = verifyLedgerEntries(reordered);
      assert.equal(resReorder.valid, false);
      assert.ok(resReorder.anomalies.some((a) => a.code === 'BROKEN_CHAIN'));

      // 4. Malformed JSON line
      writeFileSync(filePath, `${rawLines[0]}\n{not valid json\n`, 'utf8');
      const resMalformed = verifyLedgerFile(filePath);
      assert.equal(resMalformed.valid, false);
      assert.ok(resMalformed.anomalies.some((a) => a.code === 'MALFORMED_JSON'));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
