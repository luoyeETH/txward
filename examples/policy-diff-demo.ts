import { resolve } from 'node:path';
import {
  diffPolicies,
  loadLedgerEntries,
  loadPolicyFile,
} from '../src/index.js';

async function main() {
  const basePolicy = loadPolicyFile(resolve('policies/relaxed-agent.yaml'));
  const candidatePolicy = loadPolicyFile(resolve('policies/strict-agent.yaml'));
  const entries = loadLedgerEntries(resolve('examples/fixtures/sample-ledger.jsonl'));

  const report = await diffPolicies(basePolicy, candidatePolicy, entries);

  console.log(
    `Policy diff: ${report.basePolicy.name} -> ${report.candidatePolicy.name}`,
  );
  console.log(
    `Total=${report.summary.total} Unchanged=${report.summary.unchanged} NewlyDenied=${report.summary.newlyDenied} NewlyEscalated=${report.summary.newlyEscalated} NewlyAllowed=${report.summary.newlyAllowed}`,
  );
  for (const change of report.changes) {
    console.log(
      `  #${change.index} ${change.label} ($${change.amountUsd}): ${change.baseVerdict} -> ${change.candidateVerdict} [${change.candidateReasonCodes.join(', ')}]`,
    );
  }
}

void main();
