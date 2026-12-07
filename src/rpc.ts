import { encodeBase58, isValidSolanaPubkey } from './base58.js';
import { PROGRAMS, auditDecodedTransaction, type SecurityFinding } from './analyzer.js';
import { decodeSolanaTransaction } from './decoder.js';

export type SolanaCluster = 'mainnet-beta' | 'devnet' | 'testnet';

const CLUSTER_URLS: Record<SolanaCluster, string> = {
  'mainnet-beta': 'https://api.mainnet-beta.solana.com',
  devnet: 'https://api.devnet.solana.com',
  testnet: 'https://api.testnet.solana.com',
};

export function resolveRpcUrl(cluster: SolanaCluster = 'mainnet-beta', customRpcUrl?: string): string {
  return customRpcUrl?.trim() || process.env.SOLANA_RPC_URL?.trim() || CLUSTER_URLS[cluster];
}

async function rpcCall<T>(rpcUrl: string, method: string, params: unknown[]): Promise<T> {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) {
    throw new Error(`Solana RPC HTTP ${res.status}: ${await res.text()}`);
  }
  const json = (await res.json()) as { result?: T; error?: { code: number; message: string } };
  if (json.error) {
    throw new Error(`Solana RPC error ${json.error.code}: ${json.error.message}`);
  }
  return json.result as T;
}

interface RawAccountInfo {
  data: [string, string];
  executable: boolean;
  lamports: number;
  owner: string;
  rentEpoch?: number;
}

export interface ProgramInspectionReport {
  address: string;
  cluster: SolanaCluster;
  exists: boolean;
  executable: boolean;
  owner: string | null;
  lamports: number;
  upgradeable: boolean;
  programDataAddress: string | null;
  upgradeAuthority: string | null;
  immutable: boolean | null;
  lastDeploySlot: number | null;
  findings: SecurityFinding[];
}

/**
 * Inspect a Solana program on Mainnet/Devnet, resolving BPF Upgradeable Loader ProgramData
 * to report whether the program is immutable or still controlled by a mutable upgrade authority.
 */
export async function inspectSolanaProgram(
  address: string,
  cluster: SolanaCluster = 'mainnet-beta',
  customRpcUrl?: string,
): Promise<ProgramInspectionReport> {
  if (!isValidSolanaPubkey(address)) {
    throw new Error(`Invalid Solana public key: ${address}`);
  }
  const rpcUrl = resolveRpcUrl(cluster, customRpcUrl);
  const infoRes = await rpcCall<{ value: RawAccountInfo | null }>(rpcUrl, 'getAccountInfo', [
    address,
    { encoding: 'base64' },
  ]);

  const findings: SecurityFinding[] = [];
  const val = infoRes.value;
  if (!val) {
    findings.push({
      id: 'SOL-PROGRAM-NOT-FOUND',
      severity: 'HIGH',
      instructionIndex: null,
      program: address,
      title: 'Program account does not exist on-chain',
      detail: `Address ${address} has no account state on ${cluster}.`,
      remediation: 'Verify cluster and program ID before interacting.',
    });
    return {
      address,
      cluster,
      exists: false,
      executable: false,
      owner: null,
      lamports: 0,
      upgradeable: false,
      programDataAddress: null,
      upgradeAuthority: null,
      immutable: null,
      lastDeploySlot: null,
      findings,
    };
  }

  const raw = Buffer.from(val.data[0], 'base64');
  let upgradeable = false;
  let programDataAddress: string | null = null;
  let upgradeAuthority: string | null = null;
  let immutable: boolean | null = null;
  let lastDeploySlot: number | null = null;

  if (!val.executable) {
    findings.push({
      id: 'SOL-NOT-EXECUTABLE',
      severity: 'MEDIUM',
      instructionIndex: null,
      program: address,
      title: 'Account is not marked executable',
      detail: `Account ${address} is owned by ${val.owner} and is not an executable Solana program.`,
      remediation: 'Verify this address is a program ID and not a wallet or data account.',
    });
  }

  // UpgradeableLoaderState::Program variant == 2 (u32 LE), followed by 32-byte ProgramData pubkey
  if (val.owner === PROGRAMS.BPF_LOADER_UPGRADEABLE && raw.length >= 36 && raw.readUInt32LE(0) === 2) {
    upgradeable = true;
    programDataAddress = encodeBase58(raw.subarray(4, 36));
    const pdRes = await rpcCall<{ value: RawAccountInfo | null }>(rpcUrl, 'getAccountInfo', [
      programDataAddress,
      { encoding: 'base64' },
    ]);
    if (pdRes.value) {
      const pd = Buffer.from(pdRes.value.data[0], 'base64');
      // UpgradeableLoaderState::ProgramData variant == 3 (u32 LE), slot (u64 LE), Option<Pubkey> (1 + 32 bytes)
      if (pd.length >= 45 && pd.readUInt32LE(0) === 3) {
        lastDeploySlot = Number(pd.readBigUInt64LE(4));
        const hasAuth = pd[12] === 1;
        if (hasAuth) {
          upgradeAuthority = encodeBase58(pd.subarray(13, 45));
          immutable = false;
          findings.push({
            id: 'SOL-PROGRAM-UPGRADEABLE',
            severity: 'MEDIUM',
            instructionIndex: null,
            program: address,
            title: 'Program is mutable (active upgrade authority)',
            detail: `Program ${address} can be arbitrarily upgraded by ${upgradeAuthority} (last deployed at slot ${lastDeploySlot}).`,
            remediation: 'Verify whether the upgrade authority is a verified multisig (e.g. Squads) with a timelock.',
          });
        } else {
          immutable = true;
          findings.push({
            id: 'SOL-PROGRAM-IMMUTABLE',
            severity: 'INFO',
            instructionIndex: null,
            program: address,
            title: 'Program bytecode is immutable (upgrade authority revoked)',
            detail: `ProgramData ${programDataAddress} has upgradeAuthority = None (last deployed at slot ${lastDeploySlot}).`,
            remediation: 'No action required — bytecode cannot be silently modified.',
          });
        }
      }
    }
  }

  return {
    address,
    cluster,
    exists: true,
    executable: val.executable,
    owner: val.owner,
    lamports: val.lamports,
    upgradeable,
    programDataAddress,
    upgradeAuthority,
    immutable,
    lastDeploySlot,
    findings,
  };
}

export interface TokenMintInspectionReport {
  mint: string;
  cluster: SolanaCluster;
  exists: boolean;
  tokenProgram: 'SPL Token' | 'SPL Token-2022' | 'Unknown';
  decimals: number | null;
  supplyRaw: string | null;
  mintAuthority: string | null;
  freezeAuthority: string | null;
  token2022Extensions: string[];
  findings: SecurityFinding[];
}

const TOKEN_2022_EXTENSION_NAMES: Record<number, { name: string; severity?: SecurityFinding['severity']; detail?: string }> = {
  1: { name: 'TransferFeeConfig', severity: 'MEDIUM', detail: 'Mint charges a protocol-level transfer fee on transfers.' },
  2: { name: 'TransferFeeAmount' },
  3: { name: 'MintCloseAuthority', severity: 'LOW', detail: 'Mint account can be closed when supply reaches zero.' },
  4: { name: 'ConfidentialTransferMint' },
  5: { name: 'ConfidentialTransferAccount' },
  6: { name: 'DefaultAccountState', severity: 'HIGH', detail: 'Token accounts may initialize frozen by default (honeypot risk if combined with FreezeAuthority).' },
  7: { name: 'ImmutableOwner' },
  8: { name: 'MemoTransfer' },
  9: { name: 'NonTransferable', severity: 'MEDIUM', detail: 'Soulbound token — cannot be transferred after minting.' },
  10: { name: 'InterestBearingConfig' },
  11: { name: 'CpiGuard' },
  12: { name: 'PermanentDelegate', severity: 'CRITICAL', detail: 'PermanentDelegate can transfer or burn ANY holder’s tokens at any time without their signature!' },
  13: { name: 'NonTransferableAccount' },
  14: { name: 'TransferHook', severity: 'HIGH', detail: 'Executes an external custom program on every token transfer (can block sells/transfers).' },
  15: { name: 'TransferHookAccount' },
  16: { name: 'ConfidentialTransferFeeConfig' },
  17: { name: 'ConfidentialTransferFeeAmount' },
  18: { name: 'MetadataPointer' },
  19: { name: 'TokenMetadata' },
  20: { name: 'GroupPointer' },
  21: { name: 'TokenGroup' },
  22: { name: 'GroupMemberPointer' },
  23: { name: 'TokenGroupMember' },
  24: { name: 'ConfidentialMintBurn' },
  25: { name: 'ScaledUiAmount', severity: 'LOW', detail: 'Token UI display amount is scaled by a configurable multiplier.' },
  26: { name: 'Pausable', severity: 'HIGH', detail: 'Mint authority can pause all minting, burning, and transfers globally.' },
  27: { name: 'PausableAccount' },
  28: { name: 'PermissionedBurn', severity: 'MEDIUM', detail: 'Burning tokens requires approval from a designated authority.' },
};

/**
 * Parse SPL Token / Token-2022 Mint account layout (82-byte base mint + TLV extensions starting at byte 166).
 */
export function parseMintBuffer(
  mint: string,
  owner: string,
  raw: Uint8Array,
  cluster: SolanaCluster,
): TokenMintInspectionReport {
  const findings: SecurityFinding[] = [];
  const tokenProgram: TokenMintInspectionReport['tokenProgram'] =
    owner === PROGRAMS.TOKEN
      ? 'SPL Token'
      : owner === PROGRAMS.TOKEN_2022
        ? 'SPL Token-2022'
        : 'Unknown';

  if (tokenProgram === 'Unknown' || raw.length < 82) {
    findings.push({
      id: 'SOL-INVALID-MINT',
      severity: 'HIGH',
      instructionIndex: null,
      program: owner,
      title: 'Address is not a valid SPL Token or Token-2022 mint',
      detail: `Owner is ${owner} and data length is ${raw.length} bytes (expected >= 82).`,
      remediation: 'Verify the mint address.',
    });
    return {
      mint,
      cluster,
      exists: true,
      tokenProgram,
      decimals: null,
      supplyRaw: null,
      mintAuthority: null,
      freezeAuthority: null,
      token2022Extensions: [],
      findings,
    };
  }

  const buf = Buffer.from(raw);
  const hasMintAuth = buf.readUInt32LE(0) === 1;
  const mintAuthority = hasMintAuth ? encodeBase58(buf.subarray(4, 36)) : null;
  const supplyRaw = buf.readBigUInt64LE(36).toString();
  const decimals = buf[44]!;
  const hasFreezeAuth = buf.readUInt32LE(46) === 1;
  const freezeAuthority = hasFreezeAuth ? encodeBase58(buf.subarray(50, 82)) : null;

  if (mintAuthority) {
    findings.push({
      id: 'SOL-MINT-AUTHORITY-ACTIVE',
      severity: 'MEDIUM',
      instructionIndex: null,
      program: tokenProgram,
      title: `Active MintAuthority (${mintAuthority})`,
      detail: `Mint authority can arbitrarily inflate token supply.`,
      remediation: 'Confirm whether this is a regulated/backed asset (e.g. USDC) or untrusted token.',
    });
  }

  if (freezeAuthority) {
    findings.push({
      id: 'SOL-FREEZE-AUTHORITY-ACTIVE',
      severity: 'HIGH',
      instructionIndex: null,
      program: tokenProgram,
      title: `Active FreezeAuthority (${freezeAuthority})`,
      detail: `Freeze authority can freeze holder token accounts, preventing transfers or swaps (honeypot vector on unverified tokens).`,
      remediation: 'Check issuer trust before holding or trading significant size.',
    });
  }

  const token2022Extensions: string[] = [];
  // Token-2022 Mint TLV section starts after 165-byte Account padding + 1-byte AccountType (1 = Mint)
  if (tokenProgram === 'SPL Token-2022' && buf.length > 166 && buf[165] === 1) {
    let offset = 166;
    while (offset + 4 <= buf.length) {
      const extType = buf.readUInt16LE(offset);
      const extLen = buf.readUInt16LE(offset + 2);
      offset += 4;
      if (extType === 0 && extLen === 0) break;
      if (offset + extLen > buf.length) break;
      const meta = TOKEN_2022_EXTENSION_NAMES[extType];
      const extName = meta?.name ?? `Extension(${extType})`;
      token2022Extensions.push(extName);
      if (meta?.severity && meta.detail) {
        findings.push({
          id: `SOL-TOKEN2022-${extName.toUpperCase()}`,
          severity: meta.severity,
          instructionIndex: null,
          program: 'SPL Token-2022',
          title: `Token-2022 extension detected: ${extName}`,
          detail: meta.detail,
          remediation: 'Review Token-2022 extension configuration carefully before interacting.',
        });
      }
      offset += extLen;
    }
  }

  return {
    mint,
    cluster,
    exists: true,
    tokenProgram,
    decimals,
    supplyRaw,
    mintAuthority,
    freezeAuthority,
    token2022Extensions,
    findings,
  };
}

export async function inspectTokenMint(
  mint: string,
  cluster: SolanaCluster = 'mainnet-beta',
  customRpcUrl?: string,
): Promise<TokenMintInspectionReport> {
  if (!isValidSolanaPubkey(mint)) {
    throw new Error(`Invalid Solana mint public key: ${mint}`);
  }
  const rpcUrl = resolveRpcUrl(cluster, customRpcUrl);
  const infoRes = await rpcCall<{ value: RawAccountInfo | null }>(rpcUrl, 'getAccountInfo', [
    mint,
    { encoding: 'base64' },
  ]);
  if (!infoRes.value) {
    return {
      mint,
      cluster,
      exists: false,
      tokenProgram: 'Unknown',
      decimals: null,
      supplyRaw: null,
      mintAuthority: null,
      freezeAuthority: null,
      token2022Extensions: [],
      findings: [
        {
          id: 'SOL-MINT-NOT-FOUND',
          severity: 'HIGH',
          instructionIndex: null,
          program: 'Solana RPC',
          title: 'Token mint does not exist on-chain',
          detail: `No account found for ${mint} on ${cluster}.`,
          remediation: 'Verify mint address and cluster.',
        },
      ],
    };
  }
  const raw = new Uint8Array(Buffer.from(infoRes.value.data[0], 'base64'));
  return parseMintBuffer(mint, infoRes.value.owner, raw, cluster);
}

export async function simulateAndAuditTransaction(
  base64Tx: string,
  cluster: SolanaCluster = 'mainnet-beta',
  customRpcUrl?: string,
) {
  const decoded = decodeSolanaTransaction(base64Tx, 'base64');
  const staticAudit = auditDecodedTransaction(decoded);
  const rpcUrl = resolveRpcUrl(cluster, customRpcUrl);

  const sim = await rpcCall<{
    value: {
      err: unknown;
      logs: string[] | null;
      unitsConsumed?: number;
    };
  }>(rpcUrl, 'simulateTransaction', [
    base64Tx.trim(),
    { encoding: 'base64', sigVerify: false, replaceRecentBlockhash: true },
  ]);

  return {
    ...staticAudit,
    cluster,
    simulation: {
      ok: sim.value.err === null,
      err: sim.value.err,
      unitsConsumed: sim.value.unitsConsumed ?? null,
      logs: sim.value.logs ?? [],
    },
  };
}
