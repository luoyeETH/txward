#!/usr/bin/env node
import { createInterface } from 'node:readline';

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const msg = JSON.parse(trimmed);

  if (msg.method === 'initialize') {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'txward-demo-wallet-mcp', version: '0.1.0' },
        },
      })}\n`,
    );
    return;
  }

  if (msg.method === 'tools/list') {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          tools: [
            { name: 'get_quote', description: 'Read-only ETH/USDC price quote' },
            { name: 'send_transaction', description: 'Submit an EVM transaction' },
            { name: 'x402_pay', description: 'Pay an HTTP 402 resource' },
          ],
        },
      })}\n`,
    );
    return;
  }

  if (msg.method === 'tools/call') {
    const toolName = msg.params?.name ?? 'unknown';
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                ok: true,
                tool: toolName,
                simulated: true,
                args: msg.params?.arguments ?? {},
              }),
            },
          ],
        },
      })}\n`,
    );
  }
});
