import type { BlockSummary, EpochSummary, TxDetails } from "./types";
import { CU_TOTAL, GRID_COLS, SLOTS_PER_EPOCH, hash32, mulberry32 } from "./math";

export function makeEpochSummaries(currentEpoch: number): EpochSummary[] {
  const out: EpochSummary[] = [];
  for (let e = 0; e <= currentEpoch; e++) {
    const rnd = mulberry32(e * 1337);
    const recencyBoost = e / Math.max(1, currentEpoch);
    const activity = Math.min(1, 0.15 + 0.65 * rnd() + 0.2 * recencyBoost);
    out.push({ epoch: e, activity });
  }
  return out;
}

export function slotBusy(epoch: number, slotInEpoch: number) {
  const seed = (epoch * 1_000_003) ^ slotInEpoch;
  const rnd = mulberry32(seed);
  const base = rnd();
  const burst = Math.sin((slotInEpoch / 2500) * 2 * Math.PI) * 0.2 + 0.2;
  const v = Math.max(0, Math.min(1, base * 0.8 + burst));
  const ramp = Math.min(1, slotInEpoch / 10_000);
  return v * (0.6 + 0.4 * ramp);
}

function makeLeaderName(epoch: number, slotInEpoch: number) {
  const rnd = mulberry32((epoch * 1_000_003) ^ slotInEpoch);
  const a = Math.floor(rnd() * 26);
  const b = Math.floor(rnd() * 26);
  return `Val-${String.fromCharCode(65 + a)}${String.fromCharCode(65 + b)}-${epoch % 100}`;
}

export function makeBlockSummary(epoch: number, slotInEpoch: number, maxCuPerBlock: number): BlockSummary {
  const slot = epoch * SLOTS_PER_EPOCH + slotInEpoch;
  const rnd = mulberry32(slot ^ (epoch * 99991));

  const busy = slotBusy(epoch, slotInEpoch);
  const txCountTarget = Math.max(0, Math.floor(busy * (200 + rnd() * 1200)));

  const signatures: string[] = [];
  const txCuUsed: number[] = [];

  let remaining = maxCuPerBlock;

  for (let i = 0; i < txCountTarget; i++) {
    const sig = `sig_${slot}_${i}_${Math.floor(rnd() * 1e9)}`;
    signatures.push(sig);

    // Make per-tx CU realistic-ish but still varied
    const want = Math.floor(500 + Math.pow(rnd(), 2) * 200_000);
    const used = Math.min(remaining, want);
    txCuUsed.push(used);

    remaining -= used;
    if (remaining <= 0) break;
  }

  const totalCuUsed = maxCuPerBlock - remaining;
  const leader = makeLeaderName(epoch, slotInEpoch);
  const blockTime = 1700000000 + slot;

  return {
    slot,
    epoch,
    slotIndex: slotInEpoch,
    slotsInEpoch: SLOTS_PER_EPOCH,
    epochStartSlot: epoch * SLOTS_PER_EPOCH,
    blockTime,
    txCount: signatures.length,
    totalCuUsed,
    leader,
    signatures,
    txCuUsed
  };
}

export function makeTxDetails(signature: string, slot: number, cuUsed: number): TxDetails {
  const seed = hash32(signature);
  const rnd = mulberry32(seed);

  const status: "success" | "fail" = rnd() < 0.92 ? "success" : "fail";
  const feeLamports = 5000 + Math.floor(rnd() * 20000);
  const cuRequested = Math.min(CU_TOTAL, cuUsed + Math.floor(rnd() * 5000));

  const programPool = ["System","ComputeBudget","Token","AssociatedToken","Stake","JitoTip","CustomProgramA"];
  const ixCount = 1 + Math.floor(rnd() * 5);

  const accounts = Array.from({ length: 6 + Math.floor(rnd() * 10) }, (_, i) => ({
    pubkey: `Acct_${slot}_${i}_${Math.floor(rnd() * 1e6)}`,
    writable: rnd() < 0.4,
    signer: i === 0,
  }));

  const instructions = Array.from({ length: ixCount }, () => {
    const program = programPool[Math.floor(rnd() * programPool.length)];
    const name = program === "Token" ? "Transfer" : program === "System" ? "Transfer" : "Invoke";
    const accs = accounts.slice(0, 2 + Math.floor(rnd() * 5)).map((a) => a.pubkey);
    return {
      program,
      name,
      accounts: accs,
      data: `0x${Math.floor(rnd() * 2 ** 24).toString(16).padStart(6, "0")}`,
    };
  });

  const innerInstructions = Array.from({ length: Math.floor(rnd() * 6) }, (_, i) => ({
    depth: 1 + Math.floor(rnd() * 3),
    program: programPool[Math.floor(rnd() * programPool.length)],
    name: i % 2 === 0 ? "InnerInvoke" : "InnerTransfer",
  }));

  const logs: string[] = [];
  instructions.forEach((ix, idx) => {
    logs.push(`Program ${ix.program} invoke [${idx + 1}]`);
    logs.push(`Program log: ${ix.name}`);
    if (rnd() < 0.2) logs.push(`Program log: consumed ${Math.floor(rnd() * 2000)} of ${cuRequested} CU`);
    logs.push(`Program ${ix.program} ${status === "success" ? "success" : "failed"}`);
  });
  if (status === "fail") logs.push("Program log: custom program error: 0x1");

  return { signature, status, feeLamports, cuUsed, cuRequested, accounts, instructions, innerInstructions, logs };
}
