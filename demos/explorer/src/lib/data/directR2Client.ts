import { base } from "$app/paths";
import type { BlockSummary, TxDetails } from "$lib/mock/types";
import { getEpochPosition, MAINNET_EPOCH_SCHEDULE } from "$lib/data/solanaRpc";
import { programLabel } from "$lib/data/fernoBlock";

export const DIRECT_R2_ORIGIN = "https://data.blockzilla.dev";
export const DIRECT_R2_PREFIX = "compact-v2/blockzilla-20261004";
export const DIRECT_R2_BASE = `${DIRECT_R2_ORIGIN}/${DIRECT_R2_PREFIX}`;

export const DIRECT_R2_EPOCHS = new Set([
  0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100,
  200, 300, 400, 500, 600, 700, 800, 900, 1000, 1100
]);

export const SKIPPED_ROW = 0xffffffff;

export type EpochAtlasSummary = {
  epoch: number;
  landedBlocks: number;
  skippedSlots: number;
  totalTxs: number;
  avgTxs: number;
  p50Txs: number;
  p99Txs: number;
  maxTxs: number;
  archiveBytes: number;
  heatmapGzBytes: number;
};

export type EpochHeatmapData = {
  epoch: number;
  landedBlocks: number;
  skippedSlots: number;
  p50Txs: number;
  p99Txs: number;
  maxTxs: number;
  slotsInEpoch: number;
  /** 0 = skipped slot; 1..15 = landed slot quantized smoothly against p99Txs */
  levels: Uint8Array;
  /** Exact 0-based row index inside archive-v2-blocks.index, or SKIPPED_ROW (0xFFFFFFFF) if skipped */
  rowIndexBySlot: Uint32Array;
  fetchMs: number;
  wireBytes: number;
};

export type HotBlockSummary = {
  slot: number;
  parentSlot: number;
  blockTime: number | null;
  blockHeight: number | null;
  txCount: number;
  signatureCount: number;
  rewardCount: number;
  uncompressedBytes: number;
  txCu: number[];
  txFee: number[];
  txErr: number[];
  txSigCounts: number[];
  txSigs?: string[];
};

export type HotTxMeta = {
  txIndex: number;
  version: "legacy" | 0 | 1 | null;
  signatures: string[];
  message: {
    header: {
      numRequiredSignatures: number;
      numReadonlySignedAccounts: number;
      numReadonlyUnsignedAccounts: number;
    };
    accountKeys: string[];
    instructions: Array<{
      programIdIndex: number;
      accounts: number[];
      data: string;
    }>;
  } | null;
  meta: {
    err: unknown | null;
    fee: number;
    computeUnitsConsumed: number | null;
    preBalances: number[];
    postBalances: number[];
    loadedAddresses: {
      writable: string[];
      readonly: string[];
    };
    innerInstructions: Array<{
      index: number;
      instructions: Array<{
        programIdIndex: number;
        accounts: number[];
        data: string;
        stackHeight: number | null;
      }>;
    }> | null;
    logMessages: string[] | null;
  } | null;
};

export type HotBlockHandle = {
  slot: number;
  summary(): HotBlockSummary;
  txMeta(txIndex: number): HotTxMeta;
  close(): void;
};

type HotBlockDecoder = {
  openHotBlock(
    hotBytes: Uint8Array,
    options?: { slot?: number | bigint; compressed?: boolean; signatures?: Uint8Array }
  ): HotBlockHandle;
};

let hotDecoderPromise: Promise<{ decoder: HotBlockDecoder; loadMs: number }> | null = null;
let epochsAtlasPromise: Promise<Map<number, EpochAtlasSummary>> | null = null;
const heatmapCache = new Map<number, Promise<EpochHeatmapData>>();

export function isDirectR2Epoch(epoch: number): boolean {
  return DIRECT_R2_EPOCHS.has(epoch);
}

export async function getHotDecoder(): Promise<{ decoder: HotBlockDecoder; loadMs: number }> {
  if (!hotDecoderPromise) {
    hotDecoderPromise = (async () => {
      const t0 = performance.now();
      const modUrl = `${base}/client/hot.mjs`;
      const wasmUrl = `${base}/client/dist/hot_block_decoder.wasm`;
      const mod = await import(/* @vite-ignore */ modUrl);
      const decoder = (await mod.loadHotDecoder(wasmUrl)) as HotBlockDecoder;
      return { decoder, loadMs: performance.now() - t0 };
    })();
  }
  return hotDecoderPromise;
}

export async function fetchEpochsAtlas(): Promise<Map<number, EpochAtlasSummary>> {
  if (!epochsAtlasPromise) {
    epochsAtlasPromise = (async () => {
      const res = await fetch(`${DIRECT_R2_BASE}/epochs-summary.json`);
      if (!res.ok) throw new Error(`epochs-summary.json HTTP ${res.status}`);
      const json = (await res.json()) as { epochs?: EpochAtlasSummary[] } | EpochAtlasSummary[];
      const list = Array.isArray(json) ? json : (json.epochs ?? []);
      const map = new Map<number, EpochAtlasSummary>();
      for (const item of list) {
        map.set(item.epoch, item);
      }
      return map;
    })().catch((err) => {
      epochsAtlasPromise = null;
      throw err;
    });
  }
  return epochsAtlasPromise;
}

export function fetchEpochHeatmap(epoch: number): Promise<EpochHeatmapData> {
  const existing = heatmapCache.get(epoch);
  if (existing) return existing;

  const p = (async (): Promise<EpochHeatmapData> => {
    const url = `${DIRECT_R2_BASE}/epoch-${epoch}/heatmap.bin`;
    const t0 = performance.now();
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`heatmap.bin for epoch ${epoch} failed: HTTP ${res.status}`);
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    const fetchMs = performance.now() - t0;

    if (buf.byteLength < 32) {
      throw new Error(`Invalid heatmap.bin (${buf.byteLength} bytes)`);
    }
    if (buf[0] !== 0x42 || buf[1] !== 0x48 || buf[2] !== 0x4d || buf[3] !== 0x32) {
      throw new Error("Invalid heatmap.bin magic (expected BHM2)");
    }

    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const parsedEpoch = dv.getUint32(4, true);
    const landedBlocks = dv.getUint32(8, true);
    const skippedSlots = dv.getUint32(12, true);
    const p50Txs = dv.getUint32(16, true);
    const p99Txs = dv.getUint32(20, true);
    const maxTxs = dv.getUint32(24, true);
    const slotsInEpoch = dv.getUint32(28, true);

    const levels = new Uint8Array(slotsInEpoch);
    const rowIndexBySlot = new Uint32Array(slotsInEpoch);
    let rowCursor = 0;
    for (let i = 0; i < slotsInEpoch; i++) {
      const b = buf[32 + (i >> 1)] ?? 0;
      const nib = (i & 1) === 0 ? (b & 0x0f) : (b >> 4);
      levels[i] = nib;
      if (nib !== 0) {
        rowIndexBySlot[i] = rowCursor++;
      } else {
        rowIndexBySlot[i] = SKIPPED_ROW;
      }
    }

    let wireBytes = buf.byteLength;
    try {
      const entries = performance.getEntriesByName(url) as PerformanceResourceTiming[];
      const last = entries[entries.length - 1];
      if (last && last.encodedBodySize > 0) {
        wireBytes = last.encodedBodySize;
      }
    } catch {
      // ignore
    }

    return {
      epoch: parsedEpoch,
      landedBlocks,
      skippedSlots,
      p50Txs,
      p99Txs,
      maxTxs,
      slotsInEpoch,
      levels,
      rowIndexBySlot,
      fetchMs,
      wireBytes
    };
  })().catch((err) => {
    heatmapCache.delete(epoch);
    throw err;
  });

  heatmapCache.set(epoch, p);
  return p;
}

export function findNearestLandedSlotInEpoch(hm: EpochHeatmapData, preferredSlotInEpoch: number): number {
  const clamped = Math.max(0, Math.min(hm.slotsInEpoch - 1, Math.floor(preferredSlotInEpoch)));
  if (hm.rowIndexBySlot[clamped] !== SKIPPED_ROW) return clamped;
  for (let delta = 1; delta < hm.slotsInEpoch; delta++) {
    if (clamped + delta < hm.slotsInEpoch && hm.rowIndexBySlot[clamped + delta] !== SKIPPED_ROW) {
      return clamped + delta;
    }
    if (clamped - delta >= 0 && hm.rowIndexBySlot[clamped - delta] !== SKIPPED_ROW) {
      return clamped - delta;
    }
  }
  return clamped;
}

export function estimateTxFromHeatmapLevel(level: number, p99Txs: number): number {
  if (level <= 0) return 0;
  if (p99Txs <= 0) return 0;
  return Math.round(((level - 0.5) / 14.5) * p99Txs);
}

async function fetchRangeTimed(
  url: string,
  start: number,
  endInclusive: number,
  signal?: AbortSignal
): Promise<{ bytes: Uint8Array; ttfbMs: number; downloadMs: number; status: number }> {
  const t0 = performance.now();
  const res = await fetch(url, {
    cache: "no-store",
    headers: { Range: `bytes=${start}-${endInclusive}` },
    signal
  });
  const ttfbMs = performance.now() - t0;
  if (res.status !== 206 && res.status !== 200) {
    throw new Error(`Direct R2 Range GET failed (HTTP ${res.status})`);
  }
  const tDl0 = performance.now();
  const bytes = new Uint8Array(await res.arrayBuffer());
  const downloadMs = performance.now() - tDl0;
  return { bytes, ttfbMs, downloadMs, status: res.status };
}

export type DirectR2BlockResult = {
  slot: number;
  summary: BlockSummary;
  hotHandle: HotBlockHandle;
  heatmap: EpochHeatmapData;
  telemetry: {
    mode: "direct-r2";
    slot: number;
    origin: string;
    ttfbMs: number;
    downloadMs: number;
    decodeMs: number;
    totalMs: number;
    wireBytes: number;
    rawBytes: number;
    cacheBadge: string;
    txCount: number;
    indexBytes: number;
    hotBytes: number;
    sigsBytes: number;
    indexMs: number;
  };
};

const INDEX_HEADER_BYTES = 36;
const INDEX_ROW_BYTES = 52;
const INDEX_WINDOW_ROWS = 1024; // ~53 KB per window (~5 Zoom grids cached per Range GET!)

type IndexRowParsed = {
  slot: number;
  compOff: number;
  compLen: number;
  firstSigOrd: number;
  sigCount: number;
};

const indexWindowCache = new Map<string, Promise<Uint8Array>>();

async function getIndexRow(
  epoch: number,
  rowIdx: number,
  totalRows: number,
  options: { bypassCache?: boolean; signal?: AbortSignal } = {}
): Promise<{ row: IndexRowParsed; wireBytes: number; ttfbMs: number; indexMs: number; cacheHit: boolean }> {
  const epochBase = `${DIRECT_R2_BASE}/epoch-${epoch}`;
  const url = `${epochBase}/archive-v2-blocks.index`;

  if (options.bypassCache) {
    const t0 = performance.now();
    const rowOff = INDEX_HEADER_BYTES + rowIdx * INDEX_ROW_BYTES;
    const fetched = await fetchRangeTimed(url, rowOff, rowOff + INDEX_ROW_BYTES - 1, options.signal);
    if (fetched.bytes.byteLength < INDEX_ROW_BYTES) {
      throw new Error(`Short index row (${fetched.bytes.byteLength} bytes)`);
    }
    const dv = new DataView(fetched.bytes.buffer, fetched.bytes.byteOffset, fetched.bytes.byteLength);
    return {
      row: {
        slot: Number(dv.getBigUint64(4, true)),
        compOff: Number(dv.getBigUint64(12, true)),
        compLen: dv.getUint32(20, true),
        firstSigOrd: Number(dv.getBigUint64(40, true)),
        sigCount: dv.getUint32(48, true)
      },
      wireBytes: fetched.bytes.byteLength,
      ttfbMs: fetched.ttfbMs,
      indexMs: performance.now() - t0,
      cacheHit: false
    };
  }

  const winIdx = Math.floor(rowIdx / INDEX_WINDOW_ROWS);
  const winStartRow = winIdx * INDEX_WINDOW_ROWS;
  const winRowCount = Math.min(INDEX_WINDOW_ROWS, Math.max(1, totalRows - winStartRow));
  const key = `${epoch}:${winIdx}`;
  const existing = indexWindowCache.get(key);
  let wireBytes = 0;
  let ttfbMs = 0;
  let cacheHit = true;
  const t0 = performance.now();

  let buf: Uint8Array;
  if (existing) {
    buf = await existing;
  } else {
    cacheHit = false;
    const startByte = INDEX_HEADER_BYTES + winStartRow * INDEX_ROW_BYTES;
    const endByte = startByte + winRowCount * INDEX_ROW_BYTES - 1;
    const p = fetchRangeTimed(url, startByte, endByte, options.signal).then((r) => {
      wireBytes = r.bytes.byteLength;
      ttfbMs = r.ttfbMs;
      return r.bytes;
    });
    indexWindowCache.set(key, p);
    try {
      buf = await p;
    } catch (err) {
      indexWindowCache.delete(key);
      throw err;
    }
  }

  const localOff = (rowIdx - winStartRow) * INDEX_ROW_BYTES;
  if (localOff + INDEX_ROW_BYTES > buf.byteLength) {
    throw new Error(`Short index window (${buf.byteLength} bytes)`);
  }
  const dv = new DataView(buf.buffer, buf.byteOffset + localOff, INDEX_ROW_BYTES);
  return {
    row: {
      slot: Number(dv.getBigUint64(4, true)),
      compOff: Number(dv.getBigUint64(12, true)),
      compLen: dv.getUint32(20, true),
      firstSigOrd: Number(dv.getBigUint64(40, true)),
      sigCount: dv.getUint32(48, true)
    },
    wireBytes,
    ttfbMs,
    indexMs: performance.now() - t0,
    cacheHit
  };
}

/**
 * Pure 0-Worker, 0-VM direct browser → Cloudflare R2 block load:
 *  1. Zero-binary-search exact row lookup in cached `heatmap.bin` (0 ms!)
 *  2. Cached 1,024-row (53 KB) index window (0 RTT on nearby slots!) or 1-shot 52-byte Range GET
 *  3. Parallel HTTP Range GETs on `archive-v2-blocks.zstd` + `signatures.bin`
 *  4. Local SIMD128 WASM decode (`hot_block_decoder.wasm`) with 0 `registry.bin` / 0 `block_access`
 */
export async function loadBlockDirectR2(
  slot: number,
  maxCuPerBlock: number,
  options: { signal?: AbortSignal; bypassIndexCache?: boolean } = {}
): Promise<DirectR2BlockResult> {
  const pos = getEpochPosition(slot, MAINNET_EPOCH_SCHEDULE);
  const epoch = pos.epoch;
  if (!DIRECT_R2_EPOCHS.has(epoch)) {
    throw new Error(`Epoch ${epoch} is outside the 21-epoch public R2 sample`);
  }

  const [{ decoder }, heatmap] = await Promise.all([
    getHotDecoder(),
    fetchEpochHeatmap(epoch)
  ]);

  const rowIdx = heatmap.rowIndexBySlot[pos.slotIndex];
  if (rowIdx === undefined || rowIdx === SKIPPED_ROW) {
    throw new Error(`Slot ${slot} was skipped (verified in 0 ms from epoch-${epoch}/heatmap.bin — 0 network calls)`);
  }

  const epochBase = `${DIRECT_R2_BASE}/epoch-${epoch}`;

  // Step 1: Index row (0 RTT from 1,024-row neighborhood window cache when browsing, or 52B Range GET)
  const idxRes = await getIndexRow(epoch, rowIdx, heatmap.landedBlocks, {
    bypassCache: options.bypassIndexCache === true,
    signal: options.signal
  });
  const { slot: rowSlot, compOff, compLen, firstSigOrd, sigCount } = idxRes.row;
  if (rowSlot !== slot) {
    throw new Error(`Index row slot mismatch: expected ${slot}, got ${rowSlot}`);
  }
  const indexMs = idxRes.indexMs;

  // Step 2: Parallel direct R2 Range GETs for hot zstd block + raw signatures.bin
  const tPar0 = performance.now();
  const [hotFetch, sigFetch] = await Promise.all([
    fetchRangeTimed(
      `${epochBase}/archive-v2-blocks.zstd`,
      compOff,
      compOff + compLen - 1,
      options.signal
    ),
    sigCount > 0
      ? fetchRangeTimed(
          `${epochBase}/signatures.bin`,
          firstSigOrd * 64,
          (firstSigOrd + sigCount) * 64 - 1,
          options.signal
        )
      : Promise.resolve({ bytes: new Uint8Array(0), ttfbMs: 0, downloadMs: 0, status: 206 })
  ]);
  const parTotalMs = performance.now() - tPar0;

  // Step 3: Local WASM decode (ruzstd + Compact V2 hot_block + SIMD Base58 signatures)
  const tDec0 = performance.now();
  const handle = decoder.openHotBlock(hotFetch.bytes, {
    slot,
    compressed: true,
    signatures: sigFetch.bytes
  });
  let hotSum: HotBlockSummary;
  try {
    hotSum = handle.summary();
  } catch (err) {
    handle.close();
    throw err;
  }
  const decodeMs = performance.now() - tDec0;

  let totalCu = 0;
  for (let i = 0; i < hotSum.txCu.length; i++) {
    totalCu += hotSum.txCu[i] ?? 0;
  }
  const signatures =
    hotSum.txSigs && hotSum.txSigs.length === hotSum.txCount
      ? hotSum.txSigs
      : Array.from({ length: hotSum.txCount }, (_, i) => `tx-${slot}-${i}`);

  const summary: BlockSummary = {
    slot,
    epoch: pos.epoch,
    slotIndex: pos.slotIndex,
    slotsInEpoch: pos.slotsInEpoch,
    epochStartSlot: pos.epochStartSlot,
    blockTime: hotSum.blockTime ?? 0,
    blockHeight: hotSum.blockHeight ?? undefined,
    parentSlot: hotSum.parentSlot,
    txCount: hotSum.txCount,
    totalCuUsed: Math.min(totalCu, maxCuPerBlock),
    leader: "0-Worker Direct R2",
    signatures,
    txCuUsed: hotSum.txCu
  };

  const wireBytes = idxRes.wireBytes + hotFetch.bytes.byteLength + sigFetch.bytes.byteLength;
  const rawBytes = hotSum.uncompressedBytes + sigFetch.bytes.byteLength;
  const ttfbMs = idxRes.ttfbMs + Math.max(hotFetch.ttfbMs, sigFetch.ttfbMs);
  const downloadMs = Math.max(0, indexMs + parTotalMs - ttfbMs);
  const totalMs = indexMs + parTotalMs + decodeMs;

  return {
    slot,
    summary,
    hotHandle: handle,
    heatmap,
    telemetry: {
      mode: "direct-r2",
      slot,
      origin: DIRECT_R2_ORIGIN,
      ttfbMs,
      downloadMs,
      decodeMs,
      totalMs,
      wireBytes,
      rawBytes,
      cacheBadge: idxRes.cacheHit ? "0-WORKER · 1-RTT R2" : "0-WORKER · R2 206",
      txCount: hotSum.txCount,
      indexBytes: idxRes.wireBytes,
      hotBytes: hotFetch.bytes.byteLength,
      sigsBytes: sigFetch.bytes.byteLength,
      indexMs
    }
  };
}

export function txDetailsFromHotMeta(
  entry: HotTxMeta,
  slot: number,
  index: number,
  fallbackSig?: string
): TxDetails {
  const msg = entry.message;
  const meta = entry.meta;

  const accounts: Array<{ pubkey: string; signer: boolean; writable: boolean }> = [];
  if (msg) {
    const { header, accountKeys } = msg;
    const signedWritableUntil = header.numRequiredSignatures - header.numReadonlySignedAccounts;
    const unsignedReadonlyFrom = accountKeys.length - header.numReadonlyUnsignedAccounts;
    for (let i = 0; i < accountKeys.length; i++) {
      const signer = i < header.numRequiredSignatures;
      const writable = signer ? i < signedWritableUntil : i < unsignedReadonlyFrom;
      accounts.push({ pubkey: accountKeys[i], signer, writable });
    }
  }
  if (meta?.loadedAddresses) {
    for (const pk of meta.loadedAddresses.writable ?? []) {
      accounts.push({ pubkey: pk, signer: false, writable: true });
    }
    for (const pk of meta.loadedAddresses.readonly ?? []) {
      accounts.push({ pubkey: pk, signer: false, writable: false });
    }
  }

  const labelAccount = (pk: string) =>
    pk.startsWith("reg#") ? pk : programLabel(pk);

  const instructions =
    msg?.instructions.map((ix, i) => {
      const prog = accounts[ix.programIdIndex]?.pubkey ?? `account-${ix.programIdIndex}`;
      return {
        program: labelAccount(prog),
        name: `Instruction ${i + 1}`,
        accounts: ix.accounts.map((ai) => accounts[ai]?.pubkey ?? `account-${ai}`),
        data: ix.data
      };
    }) ?? [];

  const innerInstructions =
    meta?.innerInstructions?.flatMap((group) =>
      group.instructions.map((ix, i) => {
        const prog = accounts[ix.programIdIndex]?.pubkey ?? `account-${ix.programIdIndex}`;
        return {
          depth: ix.stackHeight ?? 1,
          program: labelAccount(prog),
          name: `Inner ${group.index}.${i + 1}`
        };
      })
    ) ?? [];

  const cuUsed = meta?.computeUnitsConsumed ?? 0;
  const signature = entry.signatures[0] ?? fallbackSig ?? `tx-${slot}-${index}`;

  return {
    signature,
    status: meta == null ? "unknown" : meta.err == null ? "success" : "fail",
    feeLamports: meta?.fee ?? null,
    cuUsed,
    cuRequested: meta?.computeUnitsConsumed ?? null,
    accounts,
    instructions,
    innerInstructions,
    logs: meta?.logMessages ?? []
  };
}
