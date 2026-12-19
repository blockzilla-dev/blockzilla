export type EpochSummary = { epoch: number; activity: number };

export type BlockSummary = {
  slot: number;
  epoch: number;
  slotIndex: number;
  slotsInEpoch: number;
  epochStartSlot: number;
  blockTime: number;
  blockHeight?: number;
  blockhash?: string;
  previousBlockhash?: string;
  parentSlot?: number;
  txCount: number;
  totalCuUsed: number;
  leader: string;
  signatures: string[];
  txCuUsed: number[];
};

export type TxDetails = {
  signature: string;
  status: "success" | "fail" | "unknown";
  feeLamports: number | null;
  cuUsed: number;
  cuRequested: number | null;
  accounts: { pubkey: string; writable: boolean; signer: boolean }[];
  instructions: { program: string; name: string; accounts: string[]; data: string }[];
  innerInstructions: { depth: number; program: string; name: string }[];
  logs: string[];
};
