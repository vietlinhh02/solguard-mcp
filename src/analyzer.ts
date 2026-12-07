import { encodeBase58 } from './base58.js';
import type { CompiledInstruction, DecodedTransaction } from './decoder.js';

export const PROGRAMS = {
  SYSTEM: '11111111111111111111111111111111',
  TOKEN: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  TOKEN_2022: 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb',
  ASSOCIATED_TOKEN: 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL',
  COMPUTE_BUDGET: 'ComputeBudget111111111111111111111111111111',
  STAKE: 'Stake11111111111111111111111111111111111111',
  BPF_LOADER_UPGRADEABLE: 'BPFLoaderUpgradeab1e11111111111111111111111',
  MEMO_V1: 'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo',
  MEMO_V2: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
} as const;

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface SecurityFinding {
  id: string;
  severity: Severity;
  instructionIndex: number | null;
  program: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface DecodedInstructionSummary {
  index: number;
  programId: string;
  programName: string;
  action: string;
  params: Record<string, string | number | boolean | null>;
  accounts: string[];
}

export interface TransactionAuditReport {
  verdict: 'SAFE' | 'CAUTION' | 'BLOCK';
  riskScore: number;
  version: 'legacy' | 0;
  feePayer: string;
  signers: string[];
  recentBlockhash: string;
  instructionCount: number;
  addressTableLookupCount: number;
  instructions: DecodedInstructionSummary[];
  findings: SecurityFinding[];
}

export interface AuditOptions {
  /** Flag SOL transfers above this threshold in lamports (default: 5 SOL). */
  largeSolTransferLamports?: bigint;
  /** Flag ComputeBudget priority fees above this micro-lamports/CU threshold (default: 5_000_000). */
  highPriorityFeeMicroLamports?: bigint;
  /** Expected wallet address of the signer being protected (defaults to feePayer). */
  protectedWallet?: string;
}

const U64_MAX = (1n << 64n) - 1n;
const LARGE_APPROVAL_THRESHOLD = 1n << 50n;

function readU32LE(data: Uint8Array, offset: number): number {
  if (offset + 4 > data.length) throw new Error('Insufficient bytes for u32');
  return (
    (data[offset]! |
      (data[offset + 1]! << 8) |
      (data[offset + 2]! << 16) |
      (data[offset + 3]! << 24)) >>>
    0
  );
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  if (offset + 8 > data.length) throw new Error('Insufficient bytes for u64');
  let val = 0n;
  for (let i = 7; i >= 0; i--) {
    val = (val << 8n) | BigInt(data[offset + i]!);
  }
  return val;
}

function lamportsToSol(lamports: bigint): string {
  const whole = lamports / 1_000_000_000n;
  const frac = (lamports % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

function programNameOf(programId: string): string {
  switch (programId) {
    case PROGRAMS.SYSTEM:
      return 'System Program';
    case PROGRAMS.TOKEN:
      return 'SPL Token';
    case PROGRAMS.TOKEN_2022:
      return 'SPL Token-2022';
    case PROGRAMS.ASSOCIATED_TOKEN:
      return 'Associated Token Program';
    case PROGRAMS.COMPUTE_BUDGET:
      return 'Compute Budget';
    case PROGRAMS.STAKE:
      return 'Stake Program';
    case PROGRAMS.BPF_LOADER_UPGRADEABLE:
      return 'BPF Upgradeable Loader';
    case PROGRAMS.MEMO_V1:
    case PROGRAMS.MEMO_V2:
      return 'SPL Memo';
    default:
      return 'Custom / Unknown Program';
  }
}

const AUTHORITY_TYPES: Record<number, string> = {
  0: 'MintTokens',
  1: 'FreezeAccount',
  2: 'AccountOwner',
  3: 'CloseAccount',
  4: 'TransferFeeConfig',
  5: 'WithheldWithdraw',
  6: 'CloseMint',
  7: 'InterestRate',
  8: 'PermanentDelegate',
  9: 'ConfidentialTransferMint',
  10: 'TransferHookProgramId',
  11: 'MetadataPointer',
  12: 'GroupPointer',
  13: 'GroupMemberPointer',
};

function severityWeight(s: Severity): number {
  switch (s) {
    case 'CRITICAL':
      return 45;
    case 'HIGH':
      return 25;
    case 'MEDIUM':
      return 12;
    case 'LOW':
      return 5;
    case 'INFO':
      return 0;
  }
}

function analyzeSystemInstruction(
  ix: CompiledInstruction,
  index: number,
  protectedWallet: string,
  largeSolLamports: bigint,
  findings: SecurityFinding[],
): DecodedInstructionSummary {
  const data = ix.data;
  const kind = data.length >= 4 ? readU32LE(data, 0) : -1;
  const params: Record<string, string | number | boolean | null> = {};
  let action = `UnknownSystem(${kind})`;

  if (kind === 1 && data.length >= 36) {
    // SystemInstruction::Assign
    const newOwner = encodeBase58(data.subarray(4, 36));
    const target = ix.accounts[0] ?? 'unknown';
    action = 'Assign';
    params.account = target;
    params.newOwner = newOwner;
    findings.push({
      id: 'SOL-SYSTEM-ASSIGN',
      severity: 'CRITICAL',
      instructionIndex: index,
      program: 'System Program',
      title: 'Account ownership reassignment (System::Assign wallet drainer pattern)',
      detail: `Reassigns ownership of ${target} to program ${newOwner}. Reassigning a user's system wallet transfers permanent control of all SOL inside it to the target program.`,
      remediation: 'Block this transaction unless you are intentionally initializing a program-owned data account (never sign Assign on your main wallet).',
    });
  } else if (kind === 2 && data.length >= 12) {
    // SystemInstruction::Transfer
    const lamports = readU64LE(data, 4);
    const from = ix.accounts[0] ?? 'unknown';
    const to = ix.accounts[1] ?? 'unknown';
    action = 'Transfer';
    params.from = from;
    params.to = to;
    params.lamports = lamports.toString();
    params.sol = lamportsToSol(lamports);
    if (from === protectedWallet && to !== protectedWallet && lamports >= largeSolLamports) {
      findings.push({
        id: 'SOL-LARGE-TRANSFER',
        severity: 'MEDIUM',
        instructionIndex: index,
        program: 'System Program',
        title: `Large native SOL outflow (${lamportsToSol(lamports)} SOL)`,
        detail: `Transfers ${lamportsToSol(lamports)} SOL from ${from} to ${to}.`,
        remediation: 'Verify the recipient address and exact SOL amount before signing.',
      });
    }
  } else if (kind === 0 && data.length >= 52) {
    const lamports = readU64LE(data, 4);
    const space = readU64LE(data, 12);
    const owner = encodeBase58(data.subarray(20, 52));
    action = 'CreateAccount';
    params.fundingAccount = ix.accounts[0] ?? 'unknown';
    params.newAccount = ix.accounts[1] ?? 'unknown';
    params.lamports = lamports.toString();
    params.space = space.toString();
    params.owner = owner;
  } else if (kind === 4) {
    // AdvanceNonceAccount
    action = 'AdvanceNonceAccount';
    params.nonceAccount = ix.accounts[0] ?? 'unknown';
    params.nonceAuthority = ix.accounts[2] ?? 'unknown';
    findings.push({
      id: 'SOL-DURABLE-NONCE',
      severity: 'HIGH',
      instructionIndex: index,
      program: 'System Program',
      title: 'Durable Nonce transaction detected (never expires)',
      detail: `Uses AdvanceNonceAccount on ${params.nonceAccount}. Unlike normal Solana transactions (~60s expiry), durable-nonce signatures stay valid indefinitely and are commonly used in delayed phishing drainers.`,
      remediation: 'Only sign durable-nonce transactions for deliberate offline/multisig workflows.',
    });
  } else if (kind === 11 && data.length >= 12) {
    // TransferWithSeed
    const lamports = readU64LE(data, 4);
    action = 'TransferWithSeed';
    params.from = ix.accounts[0] ?? 'unknown';
    params.to = ix.accounts[2] ?? 'unknown';
    params.lamports = lamports.toString();
  }

  return {
    index,
    programId: ix.programId,
    programName: 'System Program',
    action,
    params,
    accounts: ix.accounts,
  };
}

function analyzeTokenInstruction(
  ix: CompiledInstruction,
  index: number,
  protectedWallet: string,
  findings: SecurityFinding[],
): DecodedInstructionSummary {
  const is2022 = ix.programId === PROGRAMS.TOKEN_2022;
  const programName = is2022 ? 'SPL Token-2022' : 'SPL Token';
  const data = ix.data;
  const tag = data.length >= 1 ? data[0]! : -1;
  const params: Record<string, string | number | boolean | null> = {};
  let action = `UnknownTokenIx(${tag})`;

  if (tag === 3 && data.length >= 9) {
    const amount = readU64LE(data, 1);
    action = 'Transfer';
    params.source = ix.accounts[0] ?? 'unknown';
    params.destination = ix.accounts[1] ?? 'unknown';
    params.authority = ix.accounts[2] ?? 'unknown';
    params.amountRaw = amount.toString();
  } else if (tag === 12 && data.length >= 10) {
    const amount = readU64LE(data, 1);
    const decimals = data[9]!;
    action = 'TransferChecked';
    params.source = ix.accounts[0] ?? 'unknown';
    params.mint = ix.accounts[1] ?? 'unknown';
    params.destination = ix.accounts[2] ?? 'unknown';
    params.authority = ix.accounts[3] ?? 'unknown';
    params.amountRaw = amount.toString();
    params.decimals = decimals;
  } else if ((tag === 4 && data.length >= 9) || (tag === 13 && data.length >= 10)) {
    // Approve (4) / ApproveChecked (13)
    const isChecked = tag === 13;
    const amount = readU64LE(data, 1);
    const source = ix.accounts[0] ?? 'unknown';
    const delegate = isChecked ? (ix.accounts[2] ?? 'unknown') : (ix.accounts[1] ?? 'unknown');
    action = isChecked ? 'ApproveChecked' : 'Approve';
    params.source = source;
    params.delegate = delegate;
    params.amountRaw = amount.toString();
    if (isChecked) {
      params.mint = ix.accounts[1] ?? 'unknown';
      params.decimals = data[9]!;
    }
    const isMax = amount === U64_MAX;
    const isHuge = amount >= LARGE_APPROVAL_THRESHOLD;
    findings.push({
      id: isMax ? 'SOL-SPL-UNLIMITED-APPROVE' : 'SOL-SPL-APPROVE',
      severity: isMax || isHuge ? 'CRITICAL' : 'HIGH',
      instructionIndex: index,
      program: programName,
      title: isMax
        ? `Unlimited SPL token delegate approval (u64::MAX) to ${delegate}`
        : `SPL token delegate approval (${amount.toString()} raw units) to ${delegate}`,
      detail: `Grants delegate ${delegate} spending authority over token account ${source}. A malicious delegate can drain up to the approved allowance in a subsequent transaction without another signature.`,
      remediation: 'Verify the delegate is a known audited protocol PDA and revoke unnecessary allowances immediately.',
    });
  } else if (tag === 6 && data.length >= 3) {
    // SetAuthority
    const authType = data[1]!;
    const hasNewAuth = data[2]! === 1;
    const newAuth = hasNewAuth && data.length >= 35 ? encodeBase58(data.subarray(3, 35)) : null;
    const account = ix.accounts[0] ?? 'unknown';
    const currentAuth = ix.accounts[1] ?? 'unknown';
    const authLabel = AUTHORITY_TYPES[authType] ?? `Type(${authType})`;
    action = 'SetAuthority';
    params.account = account;
    params.currentAuthority = currentAuth;
    params.authorityType = authLabel;
    params.newAuthority = newAuth;

    const isTakeover = hasNewAuth && newAuth !== protectedWallet;
    findings.push({
      id: 'SOL-SPL-SET-AUTHORITY',
      severity: isTakeover ? 'CRITICAL' : 'MEDIUM',
      instructionIndex: index,
      program: programName,
      title: isTakeover
        ? `SPL SetAuthority (${authLabel}) transfers control of ${account} to ${newAuth}`
        : `SPL SetAuthority (${authLabel}) revokes authority on ${account}`,
      detail: isTakeover
        ? `Permanently transfers ${authLabel} authority of ${account} from ${currentAuth} to ${newAuth}. This is one of the most common Solana wallet-drainer techniques because it bypasses balance-change previews in simple simulators.`
        : `Revokes ${authLabel} authority on ${account} (sets new authority to None).`,
      remediation: isTakeover
        ? 'BLOCK unless you explicitly intend to surrender permanent ownership of this token account or mint.'
        : 'Confirm revoking this authority is intentional (irreversible).',
    });
  } else if (tag === 9) {
    // CloseAccount
    const account = ix.accounts[0] ?? 'unknown';
    const destination = ix.accounts[1] ?? 'unknown';
    const owner = ix.accounts[2] ?? 'unknown';
    action = 'CloseAccount';
    params.account = account;
    params.destination = destination;
    params.owner = owner;
    if (destination !== protectedWallet) {
      findings.push({
        id: 'SOL-SPL-CLOSE-FOREIGN-DEST',
        severity: 'HIGH',
        instructionIndex: index,
        program: programName,
        title: `CloseAccount sends rent lamports to external address ${destination}`,
        detail: `Closes token account ${account} owned by ${owner} and sweeps its rent SOL to ${destination} instead of the protected wallet (${protectedWallet}).`,
        remediation: 'Verify whether rent should return to your own wallet.',
      });
    }
  } else if ((tag === 8 && data.length >= 9) || (tag === 15 && data.length >= 10)) {
    const amount = readU64LE(data, 1);
    action = tag === 15 ? 'BurnChecked' : 'Burn';
    params.account = ix.accounts[0] ?? 'unknown';
    params.mint = ix.accounts[1] ?? 'unknown';
    params.amountRaw = amount.toString();
    findings.push({
      id: 'SOL-SPL-BURN',
      severity: 'MEDIUM',
      instructionIndex: index,
      program: programName,
      title: `Irreversible token burn (${amount.toString()} raw units)`,
      detail: `Permanently destroys tokens from ${params.account} (mint ${params.mint}).`,
      remediation: 'Confirm burning these tokens is intentional.',
    });
  }

  return {
    index,
    programId: ix.programId,
    programName,
    action,
    params,
    accounts: ix.accounts,
  };
}

function analyzeComputeBudget(
  ix: CompiledInstruction,
  index: number,
  highPriorityThreshold: bigint,
  findings: SecurityFinding[],
): DecodedInstructionSummary {
  const data = ix.data;
  const tag = data.length >= 1 ? data[0]! : -1;
  const params: Record<string, string | number | boolean | null> = {};
  let action = `ComputeBudget(${tag})`;

  if (tag === 2 && data.length >= 5) {
    action = 'SetComputeUnitLimit';
    params.units = readU32LE(data, 1);
  } else if (tag === 3 && data.length >= 9) {
    const microLamports = readU64LE(data, 1);
    action = 'SetComputeUnitPrice';
    params.microLamportsPerCU = microLamports.toString();
    if (microLamports >= highPriorityThreshold) {
      findings.push({
        id: 'SOL-HIGH-PRIORITY-FEE',
        severity: 'MEDIUM',
        instructionIndex: index,
        program: 'Compute Budget',
        title: `Excessive priority fee (${microLamports.toString()} micro-lamports/CU)`,
        detail: `High compute unit price can quietly burn significant SOL on transaction fees.`,
        remediation: 'Verify expected total priority fee before signing.',
      });
    }
  }

  return {
    index,
    programId: ix.programId,
    programName: 'Compute Budget',
    action,
    params,
    accounts: ix.accounts,
  };
}

function analyzeStakeInstruction(
  ix: CompiledInstruction,
  index: number,
  protectedWallet: string,
  findings: SecurityFinding[],
): DecodedInstructionSummary {
  const data = ix.data;
  const kind = data.length >= 4 ? readU32LE(data, 0) : -1;
  const params: Record<string, string | number | boolean | null> = {};
  let action = `StakeIx(${kind})`;

  if (kind === 1 && data.length >= 40) {
    // StakeInstruction::Authorize
    const newAuthority = encodeBase58(data.subarray(4, 36));
    const stakeAuthorize = readU32LE(data, 36) === 0 ? 'Staker' : 'Withdrawer';
    action = 'Authorize';
    params.stakeAccount = ix.accounts[0] ?? 'unknown';
    params.newAuthority = newAuthority;
    params.authorityType = stakeAuthorize;
    if (newAuthority !== protectedWallet) {
      findings.push({
        id: 'SOL-STAKE-AUTHORIZE',
        severity: 'CRITICAL',
        instructionIndex: index,
        program: 'Stake Program',
        title: `Stake ${stakeAuthorize} authority transfer to ${newAuthority}`,
        detail: `Transfers ${stakeAuthorize} authority of stake account ${params.stakeAccount} to ${newAuthority}, enabling stake hijacking or withdrawal theft.`,
        remediation: 'BLOCK unless you are explicitly migrating stake authority to a wallet you control.',
      });
    }
  } else if (kind === 4 && data.length >= 12) {
    const lamports = readU64LE(data, 4);
    action = 'Withdraw';
    params.stakeAccount = ix.accounts[0] ?? 'unknown';
    params.recipient = ix.accounts[1] ?? 'unknown';
    params.sol = lamportsToSol(lamports);
  }

  return {
    index,
    programId: ix.programId,
    programName: 'Stake Program',
    action,
    params,
    accounts: ix.accounts,
  };
}

function analyzeBpfUpgradeable(
  ix: CompiledInstruction,
  index: number,
  findings: SecurityFinding[],
): DecodedInstructionSummary {
  const data = ix.data;
  const kind = data.length >= 4 ? readU32LE(data, 0) : -1;
  const names: Record<number, string> = {
    0: 'InitializeBuffer',
    1: 'Write',
    2: 'DeployWithMaxDataLen',
    3: 'Upgrade',
    4: 'SetAuthority',
    5: 'Close',
    6: 'ExtendProgram',
    7: 'SetAuthorityChecked',
  };
  const action = names[kind] ?? `BpfUpgradeable(${kind})`;
  if (kind === 3 || kind === 4 || kind === 5 || kind === 7) {
    findings.push({
      id: 'SOL-BPF-UPGRADEABLE-MUTATION',
      severity: 'CRITICAL',
      instructionIndex: index,
      program: 'BPF Upgradeable Loader',
      title: `Executable program mutation: ${action}`,
      detail: `Invokes BPF Upgradeable Loader ${action} on program/buffer ${ix.accounts[0] ?? 'unknown'}. Compromising upgrade authority gives full code-execution control over the program.`,
      remediation: 'Verify exact bytecode hash and multisig governance approval before signing.',
    });
  }
  return {
    index,
    programId: ix.programId,
    programName: 'BPF Upgradeable Loader',
    action,
    params: { target: ix.accounts[0] ?? 'unknown' },
    accounts: ix.accounts,
  };
}

/**
 * Perform deterministic wire-level security analysis on a decoded Solana transaction.
 */
export function auditDecodedTransaction(
  tx: DecodedTransaction,
  opts: AuditOptions = {},
): TransactionAuditReport {
  const protectedWallet = opts.protectedWallet ?? tx.feePayer;
  const largeSolLamports = opts.largeSolTransferLamports ?? 5_000_000_000n;
  const highPriorityThreshold = opts.highPriorityFeeMicroLamports ?? 5_000_000n;

  const findings: SecurityFinding[] = [];
  const instructions: DecodedInstructionSummary[] = [];

  if (tx.addressTableLookups.length > 0) {
    const totalWritableAlt = tx.addressTableLookups.reduce(
      (sum, atl) => sum + atl.writableIndexes.length,
      0,
    );
    findings.push({
      id: 'SOL-V0-UNRESOLVED-ALT',
      severity: totalWritableAlt > 0 ? 'MEDIUM' : 'LOW',
      instructionIndex: null,
      program: 'Message v0',
      title: `Versioned v0 transaction references ${tx.addressTableLookups.length} Address Lookup Table(s) (${totalWritableAlt} writable)`,
      detail: `Static offline decoding cannot see addresses hidden inside on-chain Address Lookup Tables (${tx.addressTableLookups.map((a) => a.accountKey).join(', ')}).`,
      remediation: 'Run simulate_and_audit_transaction against live Solana RPC to resolve ALT accounts and inspect actual balance deltas.',
    });
  }

  for (let i = 0; i < tx.instructions.length; i++) {
    const ix = tx.instructions[i]!;
    if (ix.programId === PROGRAMS.SYSTEM) {
      instructions.push(
        analyzeSystemInstruction(ix, i, protectedWallet, largeSolLamports, findings),
      );
    } else if (ix.programId === PROGRAMS.TOKEN || ix.programId === PROGRAMS.TOKEN_2022) {
      instructions.push(analyzeTokenInstruction(ix, i, protectedWallet, findings));
    } else if (ix.programId === PROGRAMS.COMPUTE_BUDGET) {
      instructions.push(analyzeComputeBudget(ix, i, highPriorityThreshold, findings));
    } else if (ix.programId === PROGRAMS.STAKE) {
      instructions.push(analyzeStakeInstruction(ix, i, protectedWallet, findings));
    } else if (ix.programId === PROGRAMS.BPF_LOADER_UPGRADEABLE) {
      instructions.push(analyzeBpfUpgradeable(ix, i, findings));
    } else {
      const pName = programNameOf(ix.programId);
      const discHex = Buffer.from(ix.data.subarray(0, 8)).toString('hex');
      instructions.push({
        index: i,
        programId: ix.programId,
        programName: pName,
        action: pName === 'Custom / Unknown Program' ? `Invoke(0x${discHex || 'empty'})` : 'Invoke',
        params: { dataLen: ix.data.length, discriminatorHex: discHex },
        accounts: ix.accounts,
      });
      if (
        ix.programId !== PROGRAMS.ASSOCIATED_TOKEN &&
        ix.programId !== PROGRAMS.MEMO_V1 &&
        ix.programId !== PROGRAMS.MEMO_V2
      ) {
        findings.push({
          id: 'SOL-UNKNOWN-PROGRAM',
          severity: 'LOW',
          instructionIndex: i,
          program: ix.programId,
          title: `Calls unverified/custom program ${ix.programId}`,
          detail: `Instruction #${i} invokes custom program ${ix.programId} (${ix.data.length} bytes calldata, ${ix.accounts.length} accounts).`,
          remediation: 'Inspect the program with inspect_solana_program and verify simulation balance changes.',
        });
      }
    }
  }

  const rawScore = findings.reduce((sum, f) => sum + severityWeight(f.severity), 0);
  const riskScore = Math.min(100, rawScore);
  const hasCritical = findings.some((f) => f.severity === 'CRITICAL');
  const hasHigh = findings.some((f) => f.severity === 'HIGH');

  const verdict: 'SAFE' | 'CAUTION' | 'BLOCK' =
    hasCritical || riskScore >= 45
      ? 'BLOCK'
      : hasHigh || riskScore >= 15
        ? 'CAUTION'
        : 'SAFE';

  return {
    verdict,
    riskScore,
    version: tx.version,
    feePayer: tx.feePayer,
    signers: tx.signers,
    recentBlockhash: tx.recentBlockhash,
    instructionCount: tx.instructions.length,
    addressTableLookupCount: tx.addressTableLookups.length,
    instructions,
    findings,
  };
}
