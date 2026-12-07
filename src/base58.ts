const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const ALPHABET_MAP = new Map<string, number>();
for (let i = 0; i < ALPHABET.length; i++) {
  ALPHABET_MAP.set(ALPHABET[i]!, i);
}

/** Encode raw bytes into canonical Bitcoin/Solana Base58 string. */
export function encodeBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  if (zeros === bytes.length) return '1'.repeat(zeros);

  const digits: number[] = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i]!;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    out += ALPHABET[digits[i]!]!;
  }
  return out;
}

/** Decode a Base58 string into raw bytes. Throws on invalid Base58 characters. */
export function decodeBase58(input: string): Uint8Array {
  if (input.length === 0) return new Uint8Array(0);
  let zeros = 0;
  while (zeros < input.length && input[zeros] === '1') zeros++;

  const bytes: number[] = [0];
  for (let i = zeros; i < input.length; i++) {
    const ch = input[i]!;
    const val = ALPHABET_MAP.get(ch);
    if (val === undefined) {
      throw new Error(`Invalid Base58 character '${ch}' at index ${i}`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j]! * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  // Drop leading zero produced by initial [0] when non-zero digits exist
  while (bytes.length > 1 && bytes[bytes.length - 1] === 0) {
    bytes.pop();
  }
  const hasValue = !(bytes.length === 1 && bytes[0] === 0 && zeros === input.length);
  const result = new Uint8Array(zeros + (hasValue ? bytes.length : 0));
  if (hasValue) {
    for (let i = 0; i < bytes.length; i++) {
      result[zeros + i] = bytes[bytes.length - 1 - i]!;
    }
  }
  return result;
}

/** Validate a 32-byte Solana public key encoded in Base58. */
export function isValidSolanaPubkey(pubkey: string): boolean {
  if (pubkey.length < 32 || pubkey.length > 44) return false;
  try {
    return decodeBase58(pubkey).length === 32;
  } catch {
    return false;
  }
}
