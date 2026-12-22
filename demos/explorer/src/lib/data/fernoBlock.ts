import type { BlockSummary, TxDetails } from "$lib/mock/types";
import { MAINNET_EPOCH_SCHEDULE, getEpochPosition, type EpochSchedule } from "$lib/data/solanaRpc";

export const FERNO_BLOCK_ORIGIN = "https://archive.blockzilla.dev";
export const DEFAULT_BLOCK_SLOT = 400_895_999;

export type FernoInstruction = {
  programIdIndex: number;
  accounts: number[];
  data: string;
  stackHeight?: number | null;
};

export type FernoMessageHeader = {
  numRequiredSignatures: number;
  numReadonlySignedAccounts: number;
  numReadonlyUnsignedAccounts: number;
};

export type FernoMessage = {
  accountKeys: string[];
  instructions: FernoInstruction[];
  recentBlockhash: string;
  header: FernoMessageHeader;
  addressTableLookups: unknown[] | null;
};

export type FernoLoadedAddresses = {
  writable?: string[] | null;
  readonly?: string[] | null;
};

export type FernoInnerInstructionGroup = {
  index: number;
  instructions: FernoInstruction[];
};

export type FernoTransactionEntry = {
  transaction: {
    signatures: string[];
    message: FernoMessage;
  };
  meta: {
    err: unknown | null;
    fee: number;
    preBalances: number[];
    postBalances: number[];
    preTokenBalances: unknown[] | null;
    postTokenBalances: unknown[] | null;
    logMessages: string[] | null;
    computeUnitsConsumed?: number | null;
    innerInstructions: FernoInnerInstructionGroup[] | null;
    loadedAddresses: FernoLoadedAddresses | null;
  } | null;
};

export type FernoBlock = {
  blockhash: string;
  previousBlockhash: string;
  parentSlot: number;
  blockTime: number | null;
  blockHeight: number | null;
  rewards: unknown[] | null;
  transactionCount?: number | null;
  transactions: Array<FernoTransactionEntry | null>;
};

type AccountMeta = {
  pubkey: string;
  writable: boolean;
  signer: boolean;
};

const PROGRAM_LABELS: Record<string, string> = {
  "11111111111111111111111111111111": "System",
  ComputeBudget111111111111111111111111111111: "ComputeBudget",
  Vote111111111111111111111111111111111111111: "Vote",
  TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA: "Token",
  TokenzQdBNbLqP5VEhdkAS6EPFqD9rRMrY9NoP4U9A: "Token2022",
  ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL: "AssociatedToken"
};

export function slotToEpoch(slot: number, schedule: EpochSchedule = MAINNET_EPOCH_SCHEDULE) {
  const position = getEpochPosition(slot, schedule);

  return {
    epoch: position.epoch,
    slotInEpoch: position.slotIndex,
    slotIndex: position.slotIndex,
    slotsInEpoch: position.slotsInEpoch,
    epochStartSlot: position.epochStartSlot
  };
}

export function programLabel(programId: string) {
  return PROGRAM_LABELS[programId] ?? `${programId.slice(0, 6)}...${programId.slice(-4)}`;
}

export function blockSummaryFromFerno(
  slot: number,
  block: FernoBlock,
  maxCuPerBlock: number,
  schedule: EpochSchedule = MAINNET_EPOCH_SCHEDULE
): BlockSummary {
  const position = getEpochPosition(slot, schedule);
  const transactions = validFernoTransactions(block);
  const txCuUsed = transactions.map((entry) => entry.meta?.computeUnitsConsumed ?? 0);
  const totalCuUsed = txCuUsed.reduce((total, cu) => total + cu, 0);
  const txCount = block.transactionCount ?? transactions.length;

  return {
    slot,
    epoch: position.epoch,
    slotIndex: position.slotIndex,
    slotsInEpoch: position.slotsInEpoch,
    epochStartSlot: position.epochStartSlot,
    blockTime: block.blockTime ?? 0,
    blockHeight: block.blockHeight ?? undefined,
    blockhash: block.blockhash,
    parentSlot: block.parentSlot,
    previousBlockhash: block.previousBlockhash,
    txCount,
    totalCuUsed: Math.min(totalCuUsed, maxCuPerBlock),
    leader: "not provided",
    signatures: transactions.map((entry) => entry.transaction.signatures[0] ?? ""),
    txCuUsed
  };
}

export function validFernoTransactions(block: FernoBlock) {
  return block.transactions.filter((entry): entry is FernoTransactionEntry => Boolean(entry?.transaction));
}

export function txDetailsFromFerno(entry: FernoTransactionEntry, slot: number, index: number): TxDetails {
  const accounts = buildAccountMetas(entry);
  const meta = entry.meta;
  const cuUsed = meta?.computeUnitsConsumed ?? 0;
  const signature = entry.transaction.signatures[0] ?? `tx-${slot}-${index}`;

  return {
    signature,
    status: meta == null ? "unknown" : meta.err == null ? "success" : "fail",
    feeLamports: meta?.fee ?? null,
    cuUsed,
    cuRequested: meta?.computeUnitsConsumed ?? null,
    accounts,
    instructions: entry.transaction.message.instructions.map((instruction, instructionIndex) =>
      instructionDetails(instruction, accounts, instructionIndex)
    ),
    innerInstructions: flattenInnerInstructions(entry, accounts),
    logs: meta?.logMessages ?? []
  };
}

function buildAccountMetas(entry: FernoTransactionEntry): AccountMeta[] {
  const { accountKeys, header } = entry.transaction.message;
  const signedWritableUntil = header.numRequiredSignatures - header.numReadonlySignedAccounts;
  const unsignedReadonlyFrom = accountKeys.length - header.numReadonlyUnsignedAccounts;

  const staticAccounts = accountKeys.map((pubkey, index) => {
    const signer = index < header.numRequiredSignatures;
    const writable = signer ? index < signedWritableUntil : index < unsignedReadonlyFrom;
    return { pubkey, signer, writable };
  });

  const loaded = entry.meta?.loadedAddresses;
  const loadedWritable = loaded?.writable?.map((pubkey) => ({ pubkey, signer: false, writable: true })) ?? [];
  const loadedReadonly = loaded?.readonly?.map((pubkey) => ({ pubkey, signer: false, writable: false })) ?? [];

  return [...staticAccounts, ...loadedWritable, ...loadedReadonly];
}

function instructionDetails(instruction: FernoInstruction, accounts: AccountMeta[], index: number) {
  const program = accounts[instruction.programIdIndex]?.pubkey ?? `account-${instruction.programIdIndex}`;

  return {
    program: programLabel(program),
    name: `Instruction ${index + 1}`,
    accounts: instruction.accounts.map((accountIndex) => accounts[accountIndex]?.pubkey ?? `account-${accountIndex}`),
    data: instruction.data
  };
}

function flattenInnerInstructions(entry: FernoTransactionEntry, accounts: AccountMeta[]) {
  return (
    entry.meta?.innerInstructions?.flatMap((group) =>
      group.instructions.map((instruction, index) => {
        const program = accounts[instruction.programIdIndex]?.pubkey ?? `account-${instruction.programIdIndex}`;
        return {
          depth: instruction.stackHeight ?? 1,
          program: programLabel(program),
          name: `Inner ${group.index}.${index + 1}`
        };
      })
    ) ?? []
  );
}
