#!/usr/bin/env node
import { decodeSolanaTransaction } from './decoder.js';
import { auditDecodedTransaction } from './analyzer.js';
import {
  inspectSolanaProgram,
  inspectTokenMint,
  simulateAndAuditTransaction,
  type SolanaCluster,
} from './rpc.js';

function printUsage(): void {
  console.log(`solguard — Solana Transaction & Program Security Guard CLI

Usage:
  solguard audit-tx <base64-or-base58-tx> [--wallet <pubkey>]
  solguard simulate-tx <base64-tx> [--cluster mainnet-beta|devnet|testnet]
  solguard inspect-program <program-pubkey> [--cluster mainnet-beta|devnet|testnet]
  solguard inspect-mint <mint-pubkey> [--cluster mainnet-beta|devnet|testnet]
`);
}

async function main(): Promise<void> {
  const [, , cmd, target, ...rest] = process.argv;
  if (!cmd || cmd === '--help' || cmd === '-h' || !target) {
    printUsage();
    process.exit(cmd ? 0 : 1);
  }

  let cluster: SolanaCluster = 'mainnet-beta';
  let wallet: string | undefined;
  let rpcUrl: string | undefined;

  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--cluster' && rest[i + 1]) {
      cluster = rest[++i] as SolanaCluster;
    } else if (rest[i] === '--wallet' && rest[i + 1]) {
      wallet = rest[++i];
    } else if (rest[i] === '--rpc' && rest[i + 1]) {
      rpcUrl = rest[++i];
    }
  }

  if (cmd === 'audit-tx') {
    const decoded = decodeSolanaTransaction(target);
    const report = auditDecodedTransaction(decoded, { protectedWallet: wallet });
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict === 'BLOCK') process.exit(2);
  } else if (cmd === 'simulate-tx') {
    const report = await simulateAndAuditTransaction(target, cluster, rpcUrl);
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict === 'BLOCK') process.exit(2);
  } else if (cmd === 'inspect-program') {
    const report = await inspectSolanaProgram(target, cluster, rpcUrl);
    console.log(JSON.stringify(report, null, 2));
  } else if (cmd === 'inspect-mint') {
    const report = await inspectTokenMint(target, cluster, rpcUrl);
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.error(`Unknown command: ${cmd}`);
    printUsage();
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
