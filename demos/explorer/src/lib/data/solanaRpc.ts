export const SOLANA_RPC_ORIGIN = "https://api.mainnet-beta.solana.com";

export type SolanaRpcResponse<T> = {
  jsonrpc: "2.0";
  result?: T;
  error?: { code: number; message: string };
  id: number | string | null;
};

export type EpochSchedule = {
  firstNormalEpoch: number;
  firstNormalSlot: number;
  leaderScheduleSlotOffset: number;
  slotsPerEpoch: number;
  warmup: boolean;
};

export type EpochInfo = {
  absoluteSlot: number;
  blockHeight: number;
  epoch: number;
  slotIndex: number;
  slotsInEpoch: number;
  transactionCount: number | null;
};

export type EpochPosition = {
  absoluteSlot: number;
  epoch: number;
  slotIndex: number;
  slotsInEpoch: number;
  epochStartSlot: number;
};

export const MAINNET_EPOCH_SCHEDULE: EpochSchedule = {
  firstNormalEpoch: 0,
  firstNormalSlot: 0,
  leaderScheduleSlotOffset: 432_000,
  slotsPerEpoch: 432_000,
  warmup: false
};

const MINIMUM_SLOTS_PER_EPOCH = 32;

export function getSlotsInEpoch(epoch: number, schedule = MAINNET_EPOCH_SCHEDULE) {
  const safeEpoch = Math.max(0, Math.floor(epoch));
  if (safeEpoch < schedule.firstNormalEpoch) {
    return MINIMUM_SLOTS_PER_EPOCH * 2 ** safeEpoch;
  }

  return schedule.slotsPerEpoch;
}

export function getFirstSlotInEpoch(epoch: number, schedule = MAINNET_EPOCH_SCHEDULE) {
  const safeEpoch = Math.max(0, Math.floor(epoch));

  if (safeEpoch <= schedule.firstNormalEpoch) {
    return (2 ** safeEpoch - 1) * MINIMUM_SLOTS_PER_EPOCH;
  }

  return schedule.firstNormalSlot + (safeEpoch - schedule.firstNormalEpoch) * schedule.slotsPerEpoch;
}

export function getEpochPosition(slot: number, schedule = MAINNET_EPOCH_SCHEDULE): EpochPosition {
  const absoluteSlot = Math.max(0, Math.floor(slot));

  if (schedule.warmup && absoluteSlot < schedule.firstNormalSlot) {
    const epoch =
      Math.ceil(Math.log2((absoluteSlot + MINIMUM_SLOTS_PER_EPOCH + 1) / MINIMUM_SLOTS_PER_EPOCH)) - 1;
    const safeEpoch = Math.max(0, epoch);
    const epochStartSlot = getFirstSlotInEpoch(safeEpoch, schedule);
    const slotsInEpoch = getSlotsInEpoch(safeEpoch, schedule);

    return {
      absoluteSlot,
      epoch: safeEpoch,
      slotIndex: absoluteSlot - epochStartSlot,
      slotsInEpoch,
      epochStartSlot
    };
  }

  const normalSlotIndex = absoluteSlot - schedule.firstNormalSlot;
  const normalEpochIndex = Math.floor(normalSlotIndex / schedule.slotsPerEpoch);
  const epoch = schedule.firstNormalEpoch + normalEpochIndex;
  const slotIndex = normalSlotIndex % schedule.slotsPerEpoch;

  return {
    absoluteSlot,
    epoch,
    slotIndex,
    slotsInEpoch: schedule.slotsPerEpoch,
    epochStartSlot: schedule.firstNormalSlot + normalEpochIndex * schedule.slotsPerEpoch
  };
}

export function getAbsoluteSlot(epoch: number, slotIndex: number, schedule = MAINNET_EPOCH_SCHEDULE) {
  const safeEpoch = Math.max(0, Math.floor(epoch));
  const slotsInEpoch = getSlotsInEpoch(safeEpoch, schedule);
  const safeSlotIndex = Math.max(0, Math.min(slotsInEpoch - 1, Math.floor(slotIndex)));

  return getFirstSlotInEpoch(safeEpoch, schedule) + safeSlotIndex;
}
