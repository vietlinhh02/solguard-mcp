#!/usr/bin/env node
/**
 * SolGuard MCP Server — Model Context Protocol (stdio JSON-RPC 2.0) server
 * enabling autonomous Solana AI agents & developer IDEs to audit serialized
 * transactions, verify program immutability, and scan Token-2022 mints before signing.
 */

import readline from 'node:readline';
import { decodeSolanaTransaction } from './decoder.js';
import { auditDecodedTransaction } from './analyzer.js';
import {
  inspectSolanaProgram,
  inspectTokenMint,
  simulateAndAuditTransaction,
  type SolanaCluster,
} from './rpc.js';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: 'audit_solana_transaction',
    description:
      'Statically decode a Base64/Base58 serialized Solana transaction (legacy or v0) and detect wallet drainers (System::Assign, SPL SetAuthority, unlimited Approve, Durable Nonce, Stake Authorize, BPF upgrades, unresolved ALTs).',
    inputSchema: {
      type: 'object',
      properties: {
        transaction: { type: 'string', description: 'Serialized Solana transaction in Base64 or Base58' },
        protectedWallet: { type: 'string', description: 'Optional wallet pubkey to protect (defaults to feePayer)' },
      },
      required: ['transaction'],
    },
  },
  {
    name: 'simulate_and_audit_transaction',
    description:
      'Run static wire-level drainer audit PLUS live Solana RPC simulateTransaction (without broadcasting) to check execution errors, compute units, and logs.',
    inputSchema: {
      type: 'object',
      properties: {
        transaction: { type: 'string', description: 'Base64 serialized Solana transaction' },
        cluster: { type: 'string', enum: ['mainnet-beta', 'devnet', 'testnet'], default: 'mainnet-beta' },
        rpcUrl: { type: 'string', description: 'Optional custom Solana RPC endpoint' },
      },
      required: ['transaction'],
    },
  },
  {
    name: 'inspect_solana_program',
    description:
      'Inspect a Solana program on Mainnet/Devnet to verify executability and check BPF Upgradeable Loader ProgramData (immutable vs active upgrade authority).',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'Base58 Solana program public key' },
        cluster: { type: 'string', enum: ['mainnet-beta', 'devnet', 'testnet'], default: 'mainnet-beta' },
        rpcUrl: { type: 'string', description: 'Optional custom Solana RPC endpoint' },
      },
      required: ['address'],
    },
  },
  {
    name: 'inspect_token_mint',
    description:
      'Inspect an SPL Token or Token-2022 mint on Mainnet/Devnet for MintAuthority, FreezeAuthority, and high-risk Token-2022 extensions (PermanentDelegate, TransferHook, TransferFeeConfig, DefaultAccountState).',
    inputSchema: {
      type: 'object',
      properties: {
        mint: { type: 'string', description: 'Base58 SPL Token or Token-2022 mint address' },
        cluster: { type: 'string', enum: ['mainnet-beta', 'devnet', 'testnet'], default: 'mainnet-beta' },
        rpcUrl: { type: 'string', description: 'Optional custom Solana RPC endpoint' },
      },
      required: ['mint'],
    },
  },
];

function send(msg: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

export async function handleRpcMessage(req: JsonRpcRequest): Promise<Record<string, unknown> | null> {
  const { id, method, params } = req;

  if (method === 'notifications/initialized') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'solguard-mcp', version: '0.1.0' },
      },
    };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const name = String(params?.name ?? '');
    const args = (params?.arguments ?? {}) as Record<string, unknown>;
    try {
      let data: unknown;
      if (name === 'audit_solana_transaction') {
        const tx = decodeSolanaTransaction(String(args.transaction ?? ''));
        data = auditDecodedTransaction(tx, {
          protectedWallet: args.protectedWallet ? String(args.protectedWallet) : undefined,
        });
      } else if (name === 'simulate_and_audit_transaction') {
        data = await simulateAndAuditTransaction(
          String(args.transaction ?? ''),
          (args.cluster as SolanaCluster) ?? 'mainnet-beta',
          args.rpcUrl ? String(args.rpcUrl) : undefined,
        );
      } else if (name === 'inspect_solana_program') {
        data = await inspectSolanaProgram(
          String(args.address ?? ''),
          (args.cluster as SolanaCluster) ?? 'mainnet-beta',
          args.rpcUrl ? String(args.rpcUrl) : undefined,
        );
      } else if (name === 'inspect_token_mint') {
        data = await inspectTokenMint(
          String(args.mint ?? ''),
          (args.cluster as SolanaCluster) ?? 'mainnet-beta',
          args.rpcUrl ? String(args.rpcUrl) : undefined,
        );
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${name}` },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

const isMain = process.argv[1]?.endsWith('mcp-server.js') || process.argv[1]?.endsWith('mcp-server.ts');
if (isMain) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = await handleRpcMessage(req);
      if (resp) send(resp);
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
      });
    }
  });
}
