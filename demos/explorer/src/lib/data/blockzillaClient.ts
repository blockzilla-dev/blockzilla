import { base } from "$app/paths";
import type { BlockSummary, TxDetails } from "$lib/mock/types";
import { getEpochPosition, MAINNET_EPOCH_SCHEDULE } from "$lib/data/solanaRpc";
import { txDetailsFromFerno, type FernoTransactionEntry } from "$lib/data/fernoBlock";

export const ARCHIVE_ORIGIN = "https://archive.blockzilla.dev";
export const R2_ORIGIN = "https://r2.blockzilla.dev";
export const DEFAULT_EXPLORER_SLOT = 475_416_098;

export const R2_SAMPLE_EPOCHS = new Set([
  0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100,
  200, 300, 400, 500, 600, 700, 800, 900, 1000, 1100
]);

export const QUICK_PRESET_SLOTS = [
  { label: "e1100 p50 (1.9 MB)", slot: 475_416_098, tag: "R2" },
  { label: "e1100 p99 (4.8 MB)", slot: 475_416_058, tag: "R2" },
  { label: "e1000 p50 (4.5 MB)", slot: 432_216_211, tag: "R2" },
  { label: "e1000 p99 (9.4 MB)", slot: 432_216_067, tag: "R2" },
  { label: "e800 (3.1 MB)", slot: 345_601_234, tag: "R2" },
  { label: "e0 Genesis (2020)", slot: 1_003, tag: "R2" }
];

export type TransportMode = "direct-r2" | "wasm-bin" | "json-rpc";

export type LoadTelemetry = {
  mode: TransportMode | "custom-rpc";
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
  wasmToJsonMs?: number;
  indexBytes?: number;
  hotBytes?: number;
  sigsBytes?: number;
  indexMs?: number;
};

export type RaceComparison = {
  slot: number;
  fastLabel: string;
  bin: LoadTelemetry;
  json: LoadTelemetry;
  speedup: number;
  wireReduction: number;
  rawReduction: number;
  shaMatch: boolean | null;
  shaPrefix: string | null;
};

export type LoadedBlockPayload = {
  slot: number;
  summary: BlockSummary;
  telemetry: LoadTelemetry;
  wasmHandle: WasmBlockHandle | null;
  jsonEntries: Array<FernoTransactionEntry | null> | null;
  origin: string;
  rawRpcJsonText?: string;
};

export type WasmBlockHandle = {
  header(): {
    slot: number;
    parentSlot: number;
    blockhash: string;
    previousBlockhash: string;
    blockTime: number | null;
    blockHeight: number | null;
    transactionCount: number;
    signatureCount: number;
    rewardCount: number;
    uncompressedBytes: number;
  };
  toRpcJson(opts?: { rewards?: boolean; rpcEnvelope?: boolean }): string;
  toRpcBlock(opts?: { rewards?: boolean; rpcEnvelope?: boolean }): {
    blockhash: string;
    previousBlockhash: string;
    parentSlot: number;
    blockTime: number | null;
    blockHeight: number | null;
    transactions: Array<{
      transaction: [string, string] | { signatures: string[]; message: unknown };
      meta: { computeUnitsConsumed?: number | null; fee?: number; err?: unknown } | null;
    }>;
  };
  tx(index: number, opts?: { encoding?: "json" | "base64"; rewards?: boolean }): FernoTransactionEntry;
  close(): void;
};

type WasmDecoder = {
  openBlock(bytes: Uint8Array): WasmBlockHandle;
};

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

let decoderPromise: Promise<{ decoder: WasmDecoder; loadMs: number }> | null = null;

export function originForSlot(slot: number, preferR2 = true): string {
  const epoch = Math.floor(slot / 432_000);
  if (preferR2 && R2_SAMPLE_EPOCHS.has(epoch)) {
    return R2_ORIGIN;
  }
  return ARCHIVE_ORIGIN;
}

export function isR2SampleEpoch(epoch: number): boolean {
  return R2_SAMPLE_EPOCHS.has(epoch);
}

export async function getWasmDecoder(): Promise<{ decoder: WasmDecoder; loadMs: number }> {
  if (!decoderPromise) {
    decoderPromise = (async () => {
      const t0 = performance.now();
      const clientUrl = `${base}/client/index.mjs`;
      const wasmUrl = `${base}/client/dist/get_block_client.wasm`;
      const mod = await import(/* @vite-ignore */ clientUrl);
      const decoder = (await mod.loadDecoder(wasmUrl)) as WasmDecoder;
      return { decoder, loadMs: performance.now() - t0 };
    })();
  }
  return decoderPromise;
}

function encodeBase58(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;

  const digits = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    out += B58_ALPHABET[digits[i]];
  }
  return out;
}

/**
 * Fast extraction of the first 64-byte Ed25519 signature from a Solana base64-encoded transaction
 * (supports legacy, v0, and SIMD-0385 v1 trailing-signature wire formats) without decoding the full message.
 */
export function extractFirstSigFromBase64Tx(b64: string, fallback: string): string {
  try {
    // Check first byte quickly to detect v1 (0x81) vs legacy/v0
    const head = atob(b64.length > 8 ? b64.slice(0, 8) : b64);
    if (head.length < 2) return fallback;
    const b0 = head.charCodeAt(0);
    if (b0 === 0x81) {
      // Solana v1 wire format: byte 0 = 0x81, byte 1 = num_required_signatures,
      // and the `n * 64` signature bytes sit at the very end of the transaction.
      const nSigs = head.charCodeAt(1);
      if (nSigs === 0) return fallback;
      const bin = atob(b64);
      const start = bin.length - nSigs * 64;
      if (start < 2 || start + 64 > bin.length) return fallback;
      const sig = new Uint8Array(64);
      for (let i = 0; i < 64; i++) {
        sig[i] = bin.charCodeAt(start + i);
      }
      return encodeBase58(sig);
    }

    // Legacy & v0 wire format: compact-u16 signature count followed immediately by sig[0]
    const slice = b64.length > 92 ? b64.slice(0, 92) : b64;
    const bin = atob(slice);
    if (bin.length < 65) return fallback;
    let offset = 1;
    if (b0 === 0) return fallback;
    if ((b0 & 0x80) !== 0) {
      const b1 = bin.charCodeAt(offset++);
      if ((b1 & 0x80) !== 0) offset++;
    }
    if (bin.length < offset + 64) return fallback;
    const sig = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      sig[i] = bin.charCodeAt(offset + i);
    }
    return encodeBase58(sig);
  } catch {
    return fallback;
  }
}

async function gzipByteLength(bytes: Uint8Array): Promise<number | null> {
  if (typeof CompressionStream !== "function") return null;
  try {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    writer.write(bytes as unknown as BufferSource);
    writer.close();
    const out = await new Response(cs.readable).arrayBuffer();
    return out.byteLength;
  } catch {
    return null;
  }
}

export async function sha256Hex(strOrBytes: string | Uint8Array): Promise<string> {
  const bytes = typeof strOrBytes === "string" ? textEncoder.encode(strOrBytes) : strOrBytes;
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function fetchTimed(
  url: string,
  init: RequestInit = {},
  signal?: AbortSignal
): Promise<{
  bytes: Uint8Array;
  ttfbMs: number;
  downloadMs: number;
  encodedWireBytes: number;
  headers: Headers;
}> {
  const t0 = performance.now();
  // Bypass browser disk cache so real network / DevTools 4G throttling is always measured honestly,
  // while still hitting Cloudflare edge CDN (`CF HIT`).
  const res = await fetch(url, { cache: "no-store", ...init, signal });
  const ttfbMs = performance.now() - t0;
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`HTTP ${res.status}${errText ? `: ${errText.slice(0, 120)}` : ""}`);
  }

  let bytes: Uint8Array;
  const tDl0 = performance.now();
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      bytes.set(c, offset);
      offset += c.byteLength;
    }
  } else {
    bytes = new Uint8Array(await res.arrayBuffer());
  }
  const downloadMs = performance.now() - tDl0;

  let encodedWireBytes = 0;
  try {
    const entries = performance.getEntriesByName(url) as PerformanceResourceTiming[];
    const last = entries[entries.length - 1];
    if (last && last.encodedBodySize > 0) {
      encodedWireBytes = last.encodedBodySize;
    }
  } catch {
    // ignore
  }

  return { bytes, ttfbMs, downloadMs, encodedWireBytes, headers: res.headers };
}

function makeSummaryFromRpcBlock(
  slot: number,
  rpcBlock: {
    blockhash: string;
    previousBlockhash: string;
    parentSlot: number;
    blockTime: number | null;
    blockHeight: number | null;
    transactions: Array<{
      transaction: [string, string] | { signatures: string[]; message: unknown };
      meta: { computeUnitsConsumed?: number | null } | null;
    } | null>;
  },
  maxCuPerBlock: number
): BlockSummary {
  const pos = getEpochPosition(slot, MAINNET_EPOCH_SCHEDULE);
  const txs = rpcBlock.transactions ?? [];
  const signatures: string[] = new Array(txs.length);
  const txCuUsed: number[] = new Array(txs.length);
  let totalCu = 0;

  for (let i = 0; i < txs.length; i++) {
    const entry = txs[i];
    const cu = entry?.meta?.computeUnitsConsumed ?? 0;
    txCuUsed[i] = cu;
    totalCu += cu;

    if (!entry?.transaction) {
      signatures[i] = `tx-${slot}-${i}`;
    } else if (Array.isArray(entry.transaction)) {
      signatures[i] = extractFirstSigFromBase64Tx(entry.transaction[0], `tx-${slot}-${i}`);
    } else {
      signatures[i] = entry.transaction.signatures?.[0] ?? `tx-${slot}-${i}`;
    }
  }

  return {
    slot,
    epoch: pos.epoch,
    slotIndex: pos.slotIndex,
    slotsInEpoch: pos.slotsInEpoch,
    epochStartSlot: pos.epochStartSlot,
    blockTime: rpcBlock.blockTime ?? 0,
    blockHeight: rpcBlock.blockHeight ?? undefined,
    blockhash: rpcBlock.blockhash,
    parentSlot: rpcBlock.parentSlot,
    previousBlockhash: rpcBlock.previousBlockhash,
    txCount: txs.length,
    totalCuUsed: Math.min(totalCu, maxCuPerBlock),
    leader: "archive",
    signatures,
    txCuUsed
  };
}

export async function loadBlockViaWasmBin(
  slot: number,
  maxCuPerBlock: number,
  options: { preferR2?: boolean; captureRpcEnvelope?: boolean; signal?: AbortSignal } = {}
): Promise<LoadedBlockPayload> {
  const origin = originForSlot(slot, options.preferR2 !== false);
  const [{ decoder }, fetched] = await Promise.all([
    getWasmDecoder(),
    fetchTimed(`${origin}/v1/block/${slot}.bin`, {}, options.signal)
  ]);

  const tDec0 = performance.now();
  const handle = decoder.openBlock(fetched.bytes);
  let rawRpcJsonText: string | undefined;
  let wasmToJsonMs: number | undefined;
  let summary: BlockSummary;

  try {
    if (options.captureRpcEnvelope) {
      rawRpcJsonText = handle.toRpcJson({ rewards: true, rpcEnvelope: true });
      wasmToJsonMs = performance.now() - tDec0;
      const env = JSON.parse(rawRpcJsonText);
      summary = makeSummaryFromRpcBlock(slot, env.result, maxCuPerBlock);
    } else {
      const rpcBlock = handle.toRpcBlock({ rewards: false });
      wasmToJsonMs = performance.now() - tDec0;
      summary = makeSummaryFromRpcBlock(slot, rpcBlock, maxCuPerBlock);
    }
  } catch (err) {
    handle.close();
    throw err;
  }

  const decodeMs = performance.now() - tDec0;
  const cfStatus = fetched.headers.get("cf-cache-status");
  const bzStatus = fetched.headers.get("x-blockzilla-cache");
  const cacheBadge = cfStatus ? `CF ${cfStatus}` : bzStatus ? `PoP ${bzStatus}` : "LIVE";

  return {
    slot,
    summary,
    wasmHandle: handle,
    jsonEntries: null,
    origin,
    rawRpcJsonText,
    telemetry: {
      mode: "wasm-bin",
      slot,
      origin,
      ttfbMs: fetched.ttfbMs,
      downloadMs: fetched.downloadMs,
      decodeMs,
      totalMs: fetched.ttfbMs + fetched.downloadMs + decodeMs,
      wireBytes: fetched.bytes.byteLength,
      rawBytes: fetched.bytes.byteLength,
      cacheBadge,
      txCount: summary.txCount,
      wasmToJsonMs
    }
  };
}

export async function loadBlockViaJsonRpc(
  slot: number,
  maxCuPerBlock: number,
  options: { customRpcUrl?: string; preferR2?: boolean; signal?: AbortSignal } = {}
): Promise<LoadedBlockPayload> {
  const customUrl = options.customRpcUrl?.trim();
  const isCustom = Boolean(customUrl);
  const origin = isCustom ? customUrl! : originForSlot(slot, options.preferR2 !== false);
  const endpoint = isCustom ? customUrl! : `${origin}/`;

  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "getBlock",
    params: [
      slot,
      {
        encoding: isCustom ? "json" : "base64",
        transactionDetails: "full",
        rewards: true,
        maxSupportedTransactionVersion: 2
      }
    ]
  });

  let fetched;
  try {
    fetched = await fetchTimed(
      endpoint,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body
      },
      options.signal
    );
  } catch (err) {
    if (isCustom && err instanceof TypeError) {
      throw new Error("Custom RPC blocked by browser CORS (use a CORS-enabled RPC like Helius/Quicknode/Alchemy)");
    }
    throw err;
  }

  const tDec0 = performance.now();
  const rawText = textDecoder.decode(fetched.bytes);
  const parsed = JSON.parse(rawText);
  if (parsed.error) {
    throw new Error(parsed.error.message ?? `RPC error ${parsed.error.code}`);
  }
  if (parsed.result == null) {
    throw new Error(`Slot ${slot} was skipped (no block)`);
  }
  const summary = makeSummaryFromRpcBlock(slot, parsed.result, maxCuPerBlock);
  const decodeMs = performance.now() - tDec0;

  const wireBytes =
    fetched.encodedWireBytes > 0
      ? fetched.encodedWireBytes
      : (await gzipByteLength(fetched.bytes)) ?? fetched.bytes.byteLength;

  const jsonEntries: Array<FernoTransactionEntry | null> | null = isCustom
    ? (parsed.result.transactions as Array<FernoTransactionEntry | null>)
    : null;

  const bzCache = fetched.headers.get("x-blockzilla-cache");
  const cacheBadge = isCustom ? "CUSTOM RPC" : bzCache ? `PoP ${bzCache}` : "POST JSON";

  return {
    slot,
    summary,
    wasmHandle: null,
    jsonEntries,
    origin,
    rawRpcJsonText: rawText,
    telemetry: {
      mode: isCustom ? "custom-rpc" : "json-rpc",
      slot,
      origin,
      ttfbMs: fetched.ttfbMs,
      downloadMs: fetched.downloadMs,
      decodeMs,
      totalMs: fetched.ttfbMs + fetched.downloadMs + decodeMs,
      wireBytes,
      rawBytes: fetched.bytes.byteLength,
      cacheBadge,
      txCount: summary.txCount
    }
  };
}

export async function fetchSingleTxDetailsFallback(
  slot: number,
  txIndex: number,
  origin: string
): Promise<TxDetails | null> {
  const baseOrigin = origin.startsWith("https://") && origin.includes("blockzilla.dev") ? origin : ARCHIVE_ORIGIN;
  const res = await fetch(
    `${baseOrigin}/v1/block/${slot}/${txIndex}.json?encoding=json&maxSupportedTransactionVersion=2`
  );
  if (!res.ok) return null;
  const entry = (await res.json()) as FernoTransactionEntry;
  return txDetailsFromFerno(entry, slot, txIndex);
}

export async function fetchLatestTipSlot(): Promise<number | null> {
  try {
    const res = await fetch(`${ARCHIVE_ORIGIN}/v1/recent-blockhashes.json`);
    if (!res.ok) return null;
    const data = (await res.json()) as { tipSlot?: number };
    return typeof data.tipSlot === "number" && data.tipSlot > 0 ? data.tipSlot : null;
  } catch {
    return null;
  }
}
