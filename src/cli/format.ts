import type { LedgerVerificationResult } from '../ledger/types.js';
import type { PolicyDiffReport } from '../policy/diff.js';
import type { EvaluationDecision } from '../policy/types.js';
import type { Verdict } from '../types.js';

export function jsonStringifySafe(value: unknown, pretty = true): string {
  return JSON.stringify(
    value,
    (_key, v) => (typeof v === 'bigint' ? v.toString() : v),
    pretty ? 2 : 0,
  );
}

export function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const pad = (val: string, width: number) => val.padEnd(width, ' ');
  const sep = widths.map((w) => '-'.repeat(w)).join('-+-');
  const head = headers.map((h, i) => pad(h, widths[i]!)).join(' | ');
  const body = rows.map((row) =>
    headers.map((_, i) => pad(row[i] ?? '', widths[i]!)).join(' | '),
  );
  return [head, sep, ...body].join('\n');
}

export function formatVerdictTag(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return '[ALLOW]';
    case 'DENY':
      return '[DENY]';
    case 'ESCALATE':
      return '[ESCALATE]';
  }
}

export function formatCheckDecision(decision: EvaluationDecision): string {
  const lines: string[] = [];
  lines.push(
    `Verdict:  ${formatVerdictTag(decision.verdict)}  (${decision.evaluationUs} us)`,
  );
  lines.push(
    `Policy:   ${decision.policyName} (sha256:${decision.policyHash.slice(0, 12)})`,
  );
  if (decision.reasonCodes.length > 0) {
    lines.push(`Reasons:  ${decision.reasonCodes.join(', ')}`);
  }

  if (decision.decodedCalldata) {
    const dc = decision.decodedCalldata;
    lines.push(
      `Calldata: status=${dc.status} standard=${dc.standard}` +
        (dc.functionName ? ` fn=${dc.functionName}` : '') +
        (dc.selector ? ` selector=${dc.selector}` : ''),
    );
    if (dc.approval) {
      lines.push(
        `Approval: spender=${dc.approval.spender} amount=${dc.approval.amount.toString()} infinite=${dc.approval.isInfinite}`,
      );
    }
    if (dc.swap) {
      lines.push(
        `Swap:     protocol=${dc.swap.protocol} recipient=${dc.swap.recipient}` +
          (dc.swap.computedSlippageBps !== undefined
            ? ` slippage=${dc.swap.computedSlippageBps}bps`
            : ''),
      );
    }
  }

  const sp = decision.spendSnapshot;
  lines.push(
    `Spend:    1h=$${sp.hourlyUsd} -> $${sp.projectedHourlyUsd} | 24h=$${sp.dailyUsd} -> $${sp.projectedDailyUsd} | session=$${sp.sessionUsd} -> $${sp.projectedSessionUsd}`,
  );

  if (decision.traces.length > 0) {
    lines.push('');
    lines.push(
      renderTable(
        ['Rule', 'Status', 'Code', 'Detail'],
        decision.traces.map((t) => [t.ruleId, t.status, t.reasonCode, t.message]),
      ),
    );
  }

  return lines.join('\n');
}

export function formatDiffReport(report: PolicyDiffReport): string {
  const lines: string[] = [];
  lines.push(
    `Policy Diff: ${report.basePolicy.name} (${report.basePolicy.policyHash.slice(0, 10)}) -> ${report.candidatePolicy.name} (${report.candidatePolicy.policyHash.slice(0, 10)})`,
  );
  lines.push(
    `Replayed:    ${report.summary.total} actions | unchanged=${report.summary.unchanged} | newlyDenied=${report.summary.newlyDenied} | newlyEscalated=${report.summary.newlyEscalated} | newlyAllowed=${report.summary.newlyAllowed}`,
  );
  lines.push(
    `Base counts: ALLOW=${report.summary.baseCounts.ALLOW} ESCALATE=${report.summary.baseCounts.ESCALATE} DENY=${report.summary.baseCounts.DENY}`,
  );
  lines.push(
    `Cand counts: ALLOW=${report.summary.candidateCounts.ALLOW} ESCALATE=${report.summary.candidateCounts.ESCALATE} DENY=${report.summary.candidateCounts.DENY}`,
  );

  if (report.changes.length > 0) {
    lines.push('');
    lines.push(
      renderTable(
        ['#', 'Action', 'USD', 'Base -> Candidate', 'Candidate Reasons'],
        report.changes.map((c) => [
          String(c.index),
          c.label,
          `$${c.amountUsd}`,
          `${c.baseVerdict} -> ${c.candidateVerdict}`,
          c.candidateReasonCodes.join(', ') || '-',
        ]),
      ),
    );
  }
  return lines.join('\n');
}

export function formatLedgerVerification(
  filePath: string,
  result: LedgerVerificationResult,
): string {
  const lines: string[] = [];
  lines.push(`Ledger:   ${filePath}`);
  lines.push(`Status:   ${result.valid ? '[VALID]' : '[TAMPERED / INVALID]'}`);
  lines.push(`Entries:  ${result.entryCount}`);
  lines.push(`HeadHash: ${result.headHash}`);
  if (result.anomalies.length > 0) {
    lines.push('');
    lines.push(
      renderTable(
        ['Line', 'Seq', 'Code', 'Message'],
        result.anomalies.map((a) => [
          String(a.line),
          a.seq !== undefined ? String(a.seq) : '-',
          a.code,
          a.message,
        ]),
      ),
    );
  }
  return lines.join('\n');
}
