import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { decodeBase58, encodeBase58, isValidSolanaPubkey } from '../base58.js';
import { decodeSolanaTransaction, encodeCompactU16 } from '../decoder.js';
import { PROGRAMS, auditDecodedTransaction } from '../analyzer.js';
import { parseMintBuffer } from '../rpc.js';
import { handleRpcMessage } from '../mcp-server.js';

const VICTIM = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';
const ATTACKER = 'Gmso1uvJnLbawvw7yezdfCDcPydwW2s2iqG3w6MDucLo';
const TOKEN_ACCOUNT = '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin';
const BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';

function buildWireTx(opts: {
  version?: 'legacy' | 0;
  keys: string[];
  numRequiredSignatures?: number;
  numReadonlySigned?: number;
  numReadonlyUnsigned?: number;
  instructions: Array<{ programIdIndex: number; accounts: number[]; data: Uint8Array }>;
  addressTableLookups?: Array<{ key: string; writable: number[]; readonly: number[] }>;
}): string {
  const bytes: number[] = [];
  const numSigs = opts.numRequiredSignatures ?? 1;
  bytes.push(...encodeCompactU16(numSigs));
  for (let i = 0; i < numSigs; i++) {
    bytes.push(...new Array<number>(64).fill(i + 1));
  }
  if (opts.version === 0) {
    bytes.push(0x80); // v0 prefix
  }
  bytes.push(numSigs, opts.numReadonlySigned ?? 0, opts.numReadonlyUnsigned ?? 1);
  bytes.push(...encodeCompactU16(opts.keys.length));
  for (const k of opts.keys) {
    const raw = decodeBase58(k);
    assert.equal(raw.length, 32, `Key ${k} must decode to 32 bytes`);
    bytes.push(...raw);
  }
  bytes.push(...decodeBase58(BLOCKHASH));
  bytes.push(...encodeCompactU16(opts.instructions.length));
  for (const ix of opts.instructions) {
    bytes.push(ix.programIdIndex);
    bytes.push(...encodeCompactU16(ix.accounts.length));
    bytes.push(...ix.accounts);
    bytes.push(...encodeCompactU16(ix.data.length));
    bytes.push(...ix.data);
  }
  if (opts.version === 0) {
    const atls = opts.addressTableLookups ?? [];
    bytes.push(...encodeCompactU16(atls.length));
    for (const atl of atls) {
      bytes.push(...decodeBase58(atl.key));
      bytes.push(...encodeCompactU16(atl.writable.length), ...atl.writable);
      bytes.push(...encodeCompactU16(atl.readonly.length), ...atl.readonly);
    }
  }
  return Buffer.from(bytes).toString('base64');
}

describe('Base58 codec', () => {
  it('round-trips known Solana program IDs and validates 32-byte keys', () => {
    for (const key of [PROGRAMS.SYSTEM, PROGRAMS.TOKEN, PROGRAMS.TOKEN_2022, VICTIM]) {
      assert.equal(isValidSolanaPubkey(key), true);
      const raw = decodeBase58(key);
      assert.equal(raw.length, 32);
      assert.equal(encodeBase58(raw), key);
    }
    assert.equal(isValidSolanaPubkey('not-a-valid-key-0OIl'), false);
  });
});

describe('Solana transaction decoder & drainer detector', () => {
  it('marks a small legitimate SOL transfer as SAFE', () => {
    const data = Buffer.alloc(12);
    data.writeUInt32LE(2, 0); // SystemInstruction::Transfer
    data.writeBigUInt64LE(100_000_000n, 4); // 0.1 SOL

    const txB64 = buildWireTx({
      keys: [VICTIM, ATTACKER, PROGRAMS.SYSTEM],
      instructions: [{ programIdIndex: 2, accounts: [0, 1], data }],
    });

    const report = auditDecodedTransaction(decodeSolanaTransaction(txB64));
    assert.equal(report.verdict, 'SAFE');
    assert.equal(report.riskScore, 0);
    assert.equal(report.instructions[0]?.action, 'Transfer');
    assert.equal(report.instructions[0]?.params.sol, '0.1');
  });

  it('BLOCKS System::Assign wallet ownership takeover drainer (CRITICAL)', () => {
    const data = Buffer.alloc(36);
    data.writeUInt32LE(1, 0); // SystemInstruction::Assign
    Buffer.from(decodeBase58(ATTACKER)).copy(data, 4);

    const txB64 = buildWireTx({
      keys: [VICTIM, PROGRAMS.SYSTEM],
      instructions: [{ programIdIndex: 1, accounts: [0], data }],
    });

    const report = auditDecodedTransaction(decodeSolanaTransaction(txB64));
    assert.equal(report.verdict, 'BLOCK');
    assert.ok(report.findings.some((f) => f.id === 'SOL-SYSTEM-ASSIGN' && f.severity === 'CRITICAL'));
  });

  it('BLOCKS SPL Token SetAuthority ownership takeover (CRITICAL)', () => {
    const data = Buffer.alloc(35);
    data[0] = 6; // SetAuthority
    data[1] = 2; // AccountOwner
    data[2] = 1; // Some(newAuthority)
    Buffer.from(decodeBase58(ATTACKER)).copy(data, 3);

    const txB64 = buildWireTx({
      keys: [VICTIM, TOKEN_ACCOUNT, PROGRAMS.TOKEN],
      instructions: [{ programIdIndex: 2, accounts: [1, 0], data }],
    });

    const report = auditDecodedTransaction(decodeSolanaTransaction(txB64));
    assert.equal(report.verdict, 'BLOCK');
    assert.ok(report.findings.some((f) => f.id === 'SOL-SPL-SET-AUTHORITY' && f.severity === 'CRITICAL'));
    assert.equal(report.instructions[0]?.params.newAuthority, ATTACKER);
  });

  it('BLOCKS unlimited u64::MAX SPL Approve drainer (CRITICAL)', () => {
    const data = Buffer.alloc(9);
    data[0] = 4; // Approve
    data.writeBigUInt64LE((1n << 64n) - 1n, 1);

    const txB64 = buildWireTx({
      keys: [VICTIM, TOKEN_ACCOUNT, ATTACKER, PROGRAMS.TOKEN],
      instructions: [{ programIdIndex: 3, accounts: [1, 2, 0], data }],
    });

    const report = auditDecodedTransaction(decodeSolanaTransaction(txB64));
    assert.equal(report.verdict, 'BLOCK');
    assert.ok(report.findings.some((f) => f.id === 'SOL-SPL-UNLIMITED-APPROVE' && f.severity === 'CRITICAL'));
  });

  it('flags Durable Nonce phishing + CloseAccount rent theft as BLOCK/CAUTION', () => {
    const nonceIx = Buffer.alloc(4);
    nonceIx.writeUInt32LE(4, 0); // AdvanceNonceAccount
    const closeIx = Buffer.from([9]); // CloseAccount

    const txB64 = buildWireTx({
      keys: [VICTIM, TOKEN_ACCOUNT, ATTACKER, PROGRAMS.SYSTEM, PROGRAMS.TOKEN],
      instructions: [
        { programIdIndex: 3, accounts: [1, 1, 0], data: nonceIx },
        { programIdIndex: 4, accounts: [1, 2, 0], data: closeIx },
      ],
    });

    const report = auditDecodedTransaction(decodeSolanaTransaction(txB64));
    assert.equal(report.verdict, 'BLOCK');
    assert.ok(report.findings.some((f) => f.id === 'SOL-DURABLE-NONCE' && f.severity === 'HIGH'));
    assert.ok(report.findings.some((f) => f.id === 'SOL-SPL-CLOSE-FOREIGN-DEST' && f.severity === 'HIGH'));
  });

  it('decodes Versioned v0 transactions and flags unresolved writable ALTs', () => {
    const data = Buffer.alloc(9);
    data[0] = 3; // ComputeBudget::SetComputeUnitPrice
    data.writeBigUInt64LE(10_000_000n, 1); // high priority fee

    const txB64 = buildWireTx({
      version: 0,
      keys: [VICTIM, PROGRAMS.COMPUTE_BUDGET],
      instructions: [{ programIdIndex: 1, accounts: [], data }],
      addressTableLookups: [{ key: ATTACKER, writable: [0, 1], readonly: [2] }],
    });

    const decoded = decodeSolanaTransaction(txB64);
    assert.equal(decoded.version, 0);
    assert.equal(decoded.addressTableLookups.length, 1);

    const report = auditDecodedTransaction(decoded);
    assert.equal(report.verdict, 'CAUTION');
    assert.ok(report.findings.some((f) => f.id === 'SOL-V0-UNRESOLVED-ALT'));
    assert.ok(report.findings.some((f) => f.id === 'SOL-HIGH-PRIORITY-FEE'));
  });
});

describe('Token-2022 Mint TLV security parser', () => {
  it('flags PermanentDelegate (CRITICAL) and TransferHook (HIGH) extensions', () => {
    const buf = Buffer.alloc(166 + 4 + 32 + 4 + 64);
    // MintAuthority = Some(ATTACKER)
    buf.writeUInt32LE(1, 0);
    Buffer.from(decodeBase58(ATTACKER)).copy(buf, 4);
    buf.writeBigUInt64LE(1_000_000_000n, 36);
    buf[44] = 6; // decimals
    buf[45] = 1; // is_initialized
    // AccountType = Mint (1)
    buf[165] = 1;
    // Extension 1: PermanentDelegate (type=12, len=32)
    buf.writeUInt16LE(12, 166);
    buf.writeUInt16LE(32, 168);
    // Extension 2: TransferHook (type=14, len=64)
    buf.writeUInt16LE(14, 166 + 36);
    buf.writeUInt16LE(64, 166 + 38);

    const report = parseMintBuffer(TOKEN_ACCOUNT, PROGRAMS.TOKEN_2022, buf, 'mainnet-beta');
    assert.equal(report.tokenProgram, 'SPL Token-2022');
    assert.equal(report.decimals, 6);
    assert.deepEqual(report.token2022Extensions, ['PermanentDelegate', 'TransferHook']);
    assert.ok(report.findings.some((f) => f.id === 'SOL-TOKEN2022-PERMANENTDELEGATE' && f.severity === 'CRITICAL'));
    assert.ok(report.findings.some((f) => f.id === 'SOL-TOKEN2022-TRANSFERHOOK' && f.severity === 'HIGH'));
  });

  it('recognizes ConfidentialTransferMint (4), ConfidentialTransferFeeConfig (16), and Pausable (26)', () => {
    const buf = Buffer.alloc(166 + (4 + 8) * 3);
    buf[44] = 6;
    buf[45] = 1;
    buf[165] = 1;
    let off = 166;
    for (const extType of [4, 16, 26]) {
      buf.writeUInt16LE(extType, off);
      buf.writeUInt16LE(8, off + 2);
      off += 12;
    }
    const report = parseMintBuffer(TOKEN_ACCOUNT, PROGRAMS.TOKEN_2022, buf, 'mainnet-beta');
    assert.deepEqual(report.token2022Extensions, [
      'ConfidentialTransferMint',
      'ConfidentialTransferFeeConfig',
      'Pausable',
    ]);
    assert.ok(report.findings.some((f) => f.id === 'SOL-TOKEN2022-PAUSABLE' && f.severity === 'HIGH'));
  });
});

describe('MCP JSON-RPC server protocol', () => {
  it('handles initialize, tools/list, and tools/call for audit_solana_transaction', async () => {
    const initResp = await handleRpcMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    assert.equal((initResp?.result as { serverInfo?: { name?: string } })?.serverInfo?.name, 'solguard-mcp');

    const listResp = await handleRpcMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = (listResp?.result as { tools?: Array<{ name: string }> })?.tools ?? [];
    assert.equal(tools.length, 4);

    const data = Buffer.alloc(36);
    data.writeUInt32LE(1, 0); // System::Assign
    Buffer.from(decodeBase58(ATTACKER)).copy(data, 4);
    const txB64 = buildWireTx({
      keys: [VICTIM, PROGRAMS.SYSTEM],
      instructions: [{ programIdIndex: 1, accounts: [0], data }],
    });

    const callResp = await handleRpcMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'audit_solana_transaction', arguments: { transaction: txB64 } },
    });
    const text = ((callResp?.result as { content: Array<{ text: string }> }).content[0]!).text;
    const parsed = JSON.parse(text) as { verdict: string; riskScore: number };
    assert.equal(parsed.verdict, 'BLOCK');
    assert.ok(parsed.riskScore >= 45);
  });
});
