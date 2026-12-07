import { decodeBase58, encodeBase58 } from './base58.js';

export interface MessageHeader {
  numRequiredSignatures: number;
  numReadonlySignedAccounts: number;
  numReadonlyUnsignedAccounts: number;
}

export interface CompiledInstruction {
  programIdIndex: number;
  programId: string;
  accountKeyIndexes: number[];
  accounts: string[];
  data: Uint8Array;
}

export interface AddressTableLookup {
  accountKey: string;
  writableIndexes: number[];
  readonlyIndexes: number[];
}

export interface DecodedTransaction {
  version: 'legacy' | 0;
  signatures: string[];
  header: MessageHeader;
  staticAccountKeys: string[];
  recentBlockhash: string;
  instructions: CompiledInstruction[];
  addressTableLookups: AddressTableLookup[];
  feePayer: string;
  signers: string[];
  writableStaticAccounts: string[];
}

class ByteReader {
  public offset = 0;
  constructor(private readonly buf: Uint8Array) {}

  get remaining(): number {
    return this.buf.length - this.offset;
  }

  readU8(): number {
    if (this.offset >= this.buf.length) {
      throw new Error(`Unexpected EOF reading u8 at offset ${this.offset}`);
    }
    return this.buf[this.offset++]!;
  }

  peekU8(): number {
    if (this.offset >= this.buf.length) {
      throw new Error(`Unexpected EOF peeking u8 at offset ${this.offset}`);
    }
    return this.buf[this.offset]!;
  }

  readBytes(len: number): Uint8Array {
    if (len < 0 || this.offset + len > this.buf.length) {
      throw new Error(`Unexpected EOF reading ${len} bytes at offset ${this.offset}`);
    }
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  /** Solana shortvec compact-u16 decoding (1 to 3 bytes). */
  readCompactU16(): number {
    let val = 0;
    let shift = 0;
    for (let i = 0; i < 3; i++) {
      const byte = this.readU8();
      val |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        if (val > 0xffff) {
          throw new Error(`compact-u16 overflow: ${val}`);
        }
        return val;
      }
      shift += 7;
    }
    throw new Error('Malformed compact-u16 (exceeded 3 bytes)');
  }
}

/**
 * Decode a serialized Solana wire transaction (legacy or v0) from Base64, Base58, or raw bytes.
 */
export function decodeSolanaTransaction(
  input: string | Uint8Array,
  encoding: 'auto' | 'base64' | 'base58' = 'auto',
): DecodedTransaction {
  let raw: Uint8Array;
  if (input instanceof Uint8Array) {
    raw = input;
  } else {
    const trimmed = input.trim();
    if (encoding === 'base64') {
      raw = new Uint8Array(Buffer.from(trimmed, 'base64'));
    } else if (encoding === 'base58') {
      raw = decodeBase58(trimmed);
    } else {
      // Auto-detect: Base64 has +, /, = or decodes cleanly when not pure Base58
      const looksBase64 = /[+/=]/.test(trimmed) || trimmed.length % 4 === 0;
      if (looksBase64) {
        const b64 = new Uint8Array(Buffer.from(trimmed, 'base64'));
        try {
          return parseWireBytes(b64);
        } catch {
          raw = decodeBase58(trimmed);
        }
      } else {
        raw = decodeBase58(trimmed);
      }
    }
  }
  return parseWireBytes(raw);
}

function parseWireBytes(raw: Uint8Array): DecodedTransaction {
  const reader = new ByteReader(raw);

  // 1. Signatures array
  const sigCount = reader.readCompactU16();
  const signatures: string[] = [];
  for (let i = 0; i < sigCount; i++) {
    signatures.push(encodeBase58(reader.readBytes(64)));
  }

  // 2. Version prefix check (high bit set => versioned message)
  const prefix = reader.peekU8();
  let version: 'legacy' | 0 = 'legacy';
  if ((prefix & 0x80) !== 0) {
    const v = reader.readU8() & 0x7f;
    if (v !== 0) {
      throw new Error(`Unsupported Solana transaction message version: ${v}`);
    }
    version = 0;
  }

  // 3. Header
  const header: MessageHeader = {
    numRequiredSignatures: reader.readU8(),
    numReadonlySignedAccounts: reader.readU8(),
    numReadonlyUnsignedAccounts: reader.readU8(),
  };

  // 4. Static account keys
  const keyCount = reader.readCompactU16();
  const staticAccountKeys: string[] = [];
  for (let i = 0; i < keyCount; i++) {
    staticAccountKeys.push(encodeBase58(reader.readBytes(32)));
  }

  // 5. Recent blockhash
  const recentBlockhash = encodeBase58(reader.readBytes(32));

  // 6. Compiled instructions
  const ixCount = reader.readCompactU16();
  const rawIxs: Array<{
    programIdIndex: number;
    accountKeyIndexes: number[];
    data: Uint8Array;
  }> = [];
  for (let i = 0; i < ixCount; i++) {
    const programIdIndex = reader.readU8();
    const acctLen = reader.readCompactU16();
    const accountKeyIndexes: number[] = [];
    for (let j = 0; j < acctLen; j++) {
      accountKeyIndexes.push(reader.readU8());
    }
    const dataLen = reader.readCompactU16();
    const data = new Uint8Array(reader.readBytes(dataLen));
    rawIxs.push({ programIdIndex, accountKeyIndexes, data });
  }

  // 7. Address Table Lookups (v0 only)
  const addressTableLookups: AddressTableLookup[] = [];
  if (version === 0) {
    const atlCount = reader.readCompactU16();
    for (let i = 0; i < atlCount; i++) {
      const accountKey = encodeBase58(reader.readBytes(32));
      const wLen = reader.readCompactU16();
      const writableIndexes: number[] = [];
      for (let j = 0; j < wLen; j++) writableIndexes.push(reader.readU8());
      const rLen = reader.readCompactU16();
      const readonlyIndexes: number[] = [];
      for (let j = 0; j < rLen; j++) readonlyIndexes.push(reader.readU8());
      addressTableLookups.push({ accountKey, writableIndexes, readonlyIndexes });
    }
  }

  if (reader.remaining !== 0) {
    throw new Error(`Trailing ${reader.remaining} unread bytes in serialized transaction`);
  }

  const resolveKey = (idx: number): string => {
    if (idx < staticAccountKeys.length) return staticAccountKeys[idx]!;
    return `<ALT-resolved-account#${idx - staticAccountKeys.length}>`;
  };

  const instructions: CompiledInstruction[] = rawIxs.map((ix) => ({
    programIdIndex: ix.programIdIndex,
    programId: resolveKey(ix.programIdIndex),
    accountKeyIndexes: ix.accountKeyIndexes,
    accounts: ix.accountKeyIndexes.map(resolveKey),
    data: ix.data,
  }));

  const signers = staticAccountKeys.slice(0, header.numRequiredSignatures);
  const writableSignedCount = Math.max(
    0,
    header.numRequiredSignatures - header.numReadonlySignedAccounts,
  );
  const unsignedCount = Math.max(0, staticAccountKeys.length - header.numRequiredSignatures);
  const writableUnsignedCount = Math.max(0, unsignedCount - header.numReadonlyUnsignedAccounts);

  const writableStaticAccounts = [
    ...staticAccountKeys.slice(0, writableSignedCount),
    ...staticAccountKeys.slice(
      header.numRequiredSignatures,
      header.numRequiredSignatures + writableUnsignedCount,
    ),
  ];

  return {
    version,
    signatures,
    header,
    staticAccountKeys,
    recentBlockhash,
    instructions,
    addressTableLookups,
    feePayer: staticAccountKeys[0] ?? '',
    signers,
    writableStaticAccounts,
  };
}

/** Utility for building valid legacy Solana wire bytes (used in tests and fixtures). */
export function encodeCompactU16(val: number): number[] {
  const out: number[] = [];
  let rem = val;
  while (true) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    elem |= 0x80;
    out.push(elem);
  }
  return out;
}
