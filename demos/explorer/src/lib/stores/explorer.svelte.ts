import { makeEpochSummaries, makeTxDetails } from "$lib/mock/mockData";
import { SLOTS_PER_EPOCH, clamp } from "$lib/mock/math";
import type { BlockSummary, TxDetails } from "$lib/mock/types";
import type { EpochInfo, EpochSchedule } from "$lib/data/solanaRpc";
import { MAINNET_EPOCH_SCHEDULE, getEpochPosition } from "$lib/data/solanaRpc";
import {
  slotToEpoch,
  txDetailsFromFerno,
  type FernoTransactionEntry
} from "$lib/data/fernoBlock";
import {
  DEFAULT_EXPLORER_SLOT,
  R2_ORIGIN,
  fetchLatestTipSlot,
  fetchSingleTxDetailsFallback,
  getWasmDecoder,
  loadBlockViaJsonRpc,
  loadBlockViaWasmBin,
  originForSlot,
  sha256Hex,
  type LoadTelemetry,
  type RaceComparison,
  type TransportMode,
  type WasmBlockHandle
} from "$lib/data/blockzillaClient";
import {
  DIRECT_R2_ORIGIN,
  fetchEpochHeatmap,
  fetchEpochsAtlas,
  findNearestLandedSlotInEpoch,
  getHotDecoder,
  isDirectR2Epoch,
  loadBlockDirectR2,
  txDetailsFromHotMeta,
  type EpochAtlasSummary,
  type EpochHeatmapData,
  type HotBlockHandle
} from "$lib/data/directR2Client";

export type BlockLimits = {
  maxCuPerBlock: number;
  maxVoteCu: number;
  maxWritableAccountCu: number;
  maxAccountDataDeltaBytes: number;
};

type BlockLoadState = "idle" | "loading" | "ready" | "error";
type ChainLoadState = "idle" | "loading" | "ready" | "error";

const DEFAULT_LIMITS: BlockLimits = {
  maxCuPerBlock: 60_000_000,
  maxWritableAccountCu: 12_000_000,
  maxVoteCu: 36_000_000,
  maxAccountDataDeltaBytes: 100 * 1024 * 1024
};

const initialSlot = slotToEpoch(DEFAULT_EXPLORER_SLOT);

class ExplorerState {
  currentEpoch = $state(Math.max(initialSlot.epoch, 1119));
  selectedEpoch = $state(initialSlot.epoch);
  selectedSlotInEpoch = $state(initialSlot.slotInEpoch);
  selectedTxIndex = $state<number | null>(null);
  limits = $state<BlockLimits>({ ...DEFAULT_LIMITS });

  // Transport & benchmark telemetry state (defaults to 0-Worker Direct R2!)
  transportMode = $state<TransportMode>("direct-r2");
  customRpcUrl = $state("");
  preferR2 = $state(true);
  wasmReady = $state(false);
  wasmLoadMs = $state<number | null>(null);
  lastLoad = $state.raw<LoadTelemetry | null>(null);
  lastRace = $state.raw<RaceComparison | null>(null);
  racing = $state(false);
  raceError = $state<string | null>(null);

  // Real precomputed 21-epoch R2 heatmaps & atlas summaries
  epochsAtlas = $state.raw<Map<number, EpochAtlasSummary>>(new Map());
  epochHeatmap = $state.raw<EpochHeatmapData | null>(null);
  heatmapLoading = $state(false);
  heatmapError = $state<string | null>(null);

  loadedSummary = $state.raw<BlockSummary | null>(null);
  loadedSlot = $state<number | null>(null);
  loadedOrigin = $state<string>(DIRECT_R2_ORIGIN);
  requestedBlockSlot = $state<number | null>(null);
  loadState = $state<BlockLoadState>("idle");
  loadError = $state<string | null>(null);
  epochInfo = $state.raw<EpochInfo | null>(null);
  epochSchedule = $state.raw<EpochSchedule | null>(MAINNET_EPOCH_SCHEDULE);
  chainLoadState = $state<ChainLoadState>("idle");
  chainLoadError = $state<string | null>(null);

  // Lazy per-tx details cache (instant via Hot/Full WASM handle, or optional full-pubkey resolve)
  txDetailsRevision = $state(0);
  resolvingTxPubkeys = $state(false);
  #txCache = new Map<number, { details: TxDetails; decodeMs: number | null; hotOnly: boolean }>();
  #txInFlight = new Set<number>();
  #hotHandle: HotBlockHandle | null = null;
  #wasmHandle: WasmBlockHandle | null = null;
  #jsonEntries: Array<FernoTransactionEntry | null> | null = null;
  #loadSequence = 0;
  #heatmapSequence = 0;
  #blockAbortController: AbortController | null = null;

  selectedAbsoluteSlot = $derived(this.selectedEpoch * SLOTS_PER_EPOCH + this.selectedSlotInEpoch);

  epochSummaries = $derived.by(() => {
    const base = makeEpochSummaries(this.currentEpoch);
    const atlas = this.epochsAtlas;
    if (atlas.size === 0) return base;
    let maxAvg = 1;
    for (const item of atlas.values()) {
      if (item.avgTxs > maxAvg) maxAvg = item.avgTxs;
    }
    return base.map((entry) => {
      const real = atlas.get(entry.epoch);
      if (!real) {
        return { ...entry, activity: 0 };
      }
      return {
        ...entry,
        activity: clamp(Math.pow(real.avgTxs / maxAvg, 0.55), 0.12, 1)
      };
    });
  });

  hasRealHeatmapForEpoch = $derived(
    this.epochHeatmap !== null && this.epochHeatmap.epoch === this.selectedEpoch
  );

  hasRealBlockForSelection = $derived(
    this.loadedSummary !== null && this.loadedSlot === this.selectedAbsoluteSlot
  );
  isLoadingSelection = $derived(
    this.requestedBlockSlot === this.selectedAbsoluteSlot && this.loadState === "loading"
  );
  isUnavailableSelection = $derived(
    this.requestedBlockSlot === this.selectedAbsoluteSlot && this.loadState === "error"
  );
  hasDataForSelection = $derived(
    this.hasRealBlockForSelection || this.selectedEpoch <= this.currentEpoch
  );

  source = $derived.by(() => {
    if (this.hasRealBlockForSelection && this.lastLoad) {
      const host = this.lastLoad.origin.replace(/^https?:\/\//, "").split("/")[0];
      const tag =
        this.lastLoad.mode === "direct-r2"
          ? "0-Worker R2"
          : this.lastLoad.mode === "wasm-bin"
            ? "Worker .bin"
            : this.lastLoad.mode === "custom-rpc"
              ? "Custom RPC"
              : "POST JSON";
      return `${host} (${tag})`;
    }
    if (this.isLoadingSelection) return "loading block…";
    if (this.isUnavailableSelection) return "skipped / unavailable";
    return "preview";
  });

  chainSource = $derived(this.epochInfo ? "Blockzilla Live Tip" : "local schedule");

  block = $derived.by<BlockSummary>(() => {
    if (this.hasRealBlockForSelection && this.loadedSummary) {
      return this.loadedSummary;
    }
    return this.placeholderBlock();
  });

  activeTxIndex = $derived.by<number | null>(() => {
    if (!this.hasRealBlockForSelection || this.block.signatures.length === 0) return null;
    if (this.selectedTxIndex == null) return 0;
    if (this.selectedTxIndex >= this.block.signatures.length) return 0;
    return this.selectedTxIndex;
  });

  selectedTxSig = $derived.by<string | null>(() => {
    if (this.activeTxIndex == null) return null;
    return this.block.signatures[this.activeTxIndex] ?? null;
  });

  txDetailsResolved = $derived.by<{
    details: TxDetails | null;
    decodeMs: number | null;
    hotOnly: boolean;
  }>(() => {
    void this.txDetailsRevision;
    const txIndex = this.activeTxIndex;
    if (txIndex == null || !this.selectedTxSig) {
      return { details: null, decodeMs: null, hotOnly: false };
    }

    if (this.hasRealBlockForSelection) {
      const cached = this.#txCache.get(txIndex);
      if (cached) return cached;

      // 1. Instant 0-Worker local WASM hot-block decode (< 0.3 ms, 0 network calls!)
      if (this.#hotHandle) {
        try {
          const t0 = performance.now();
          const raw = this.#hotHandle.txMeta(txIndex);
          const details = txDetailsFromHotMeta(
            raw,
            this.selectedAbsoluteSlot,
            txIndex,
            this.selectedTxSig
          );
          const decodeMs = performance.now() - t0;
          const hotOnly = details.accounts.some((a) => a.pubkey.startsWith("reg#"));
          const res = { details, decodeMs, hotOnly };
          this.#txCache.set(txIndex, res);
          return res;
        } catch {
          return { details: null, decodeMs: null, hotOnly: false };
        }
      }

      // 2. Instant Worker .bin local WASM decode (< 0.3 ms, full pubkeys)
      if (this.#wasmHandle) {
        try {
          const t0 = performance.now();
          const entry = this.#wasmHandle.tx(txIndex, { encoding: "json" });
          const details = txDetailsFromFerno(entry, this.selectedAbsoluteSlot, txIndex);
          const decodeMs = performance.now() - t0;
          const res = { details, decodeMs, hotOnly: false };
          this.#txCache.set(txIndex, res);
          return res;
        } catch {
          return { details: null, decodeMs: null, hotOnly: false };
        }
      }

      // 3. Already decoded from Custom RPC `encoding: "json"`
      if (this.#jsonEntries) {
        const entry = this.#jsonEntries[txIndex];
        if (entry) {
          const details = txDetailsFromFerno(entry, this.selectedAbsoluteSlot, txIndex);
          const res = { details, decodeMs: null, hotOnly: false };
          this.#txCache.set(txIndex, res);
          return res;
        }
      }

      // 4. Lazy single-tx fetch when viewing a block loaded via base64 JSON-RPC
      this.#ensureFallbackTxDetails(this.selectedAbsoluteSlot, txIndex, this.loadedOrigin);
      return {
        details: {
          signature: this.selectedTxSig,
          status: "unknown",
          feeLamports: null,
          cuUsed: this.block.txCuUsed[txIndex] ?? 0,
          cuRequested: this.block.txCuUsed[txIndex] ?? null,
          accounts: [],
          instructions: [],
          innerInstructions: [],
          logs: ["Fetching decoded transaction details via GET /v1/block/:slot/:txIndex.json…"]
        },
        decodeMs: null,
        hotOnly: false
      };
    }

    const cu = this.block.txCuUsed[txIndex] ?? 0;
    return {
      details: makeTxDetails(this.selectedTxSig, this.block.slot, cu),
      decodeMs: null,
      hotOnly: false
    };
  });

  txDetails = $derived(this.txDetailsResolved.details);
  lastTxDecodeMs = $derived(this.txDetailsResolved.decodeMs);
  isHotOnlyTxDetails = $derived(this.txDetailsResolved.hotOnly);

  /**
   * Optional on-demand pubkey resolution for a single transaction when browsing in 0-Worker Direct R2 mode.
   */
  async resolveActiveTxPubkeys() {
    const txIndex = this.activeTxIndex;
    if (txIndex == null || !this.hasRealBlockForSelection || this.resolvingTxPubkeys) return;
    const slot = this.selectedAbsoluteSlot;
    const seq = this.#loadSequence;
    const resolveOrigin = originForSlot(slot, true);
    this.resolvingTxPubkeys = true;
    try {
      const t0 = performance.now();
      const details = await fetchSingleTxDetailsFallback(slot, txIndex, resolveOrigin);
      if (seq !== this.#loadSequence || !details) return;
      this.#txCache.set(txIndex, {
        details,
        decodeMs: performance.now() - t0,
        hotOnly: false
      });
      this.txDetailsRevision++;
    } finally {
      if (seq === this.#loadSequence) {
        this.resolvingTxPubkeys = false;
      }
    }
  }

  #ensureFallbackTxDetails(slot: number, txIndex: number, origin: string) {
    if (this.#txInFlight.has(txIndex)) return;
    this.#txInFlight.add(txIndex);
    const seq = this.#loadSequence;
    const resolveOrigin =
      origin === DIRECT_R2_ORIGIN ? R2_ORIGIN : origin;
    void fetchSingleTxDetailsFallback(slot, txIndex, resolveOrigin)
      .then((details) => {
        if (seq !== this.#loadSequence || !details) return;
        this.#txCache.set(txIndex, { details, decodeMs: null, hotOnly: false });
        this.txDetailsRevision++;
      })
      .finally(() => {
        this.#txInFlight.delete(txIndex);
      });
  }

  #releaseBlockResources() {
    if (this.#hotHandle) {
      try {
        this.#hotHandle.close();
      } catch {
        // ignore
      }
      this.#hotHandle = null;
    }
    if (this.#wasmHandle) {
      try {
        this.#wasmHandle.close();
      } catch {
        // ignore
      }
      this.#wasmHandle = null;
    }
    this.#jsonEntries = null;
    this.#txCache.clear();
    this.#txInFlight.clear();
    this.resolvingTxPubkeys = false;
  }

  async initWasm() {
    try {
      const [{ loadMs }, atlas] = await Promise.all([
        getHotDecoder(),
        fetchEpochsAtlas().catch(() => new Map<number, EpochAtlasSummary>())
      ]);
      this.wasmReady = true;
      this.wasmLoadMs = loadMs;
      if (atlas.size > 0) {
        this.epochsAtlas = atlas;
      }
    } catch {
      this.wasmReady = false;
    }
  }

  async ensureEpochHeatmap(epoch: number) {
    if (!isDirectR2Epoch(epoch)) {
      if (this.epochHeatmap && this.epochHeatmap.epoch !== epoch) {
        this.epochHeatmap = null;
      }
      this.heatmapLoading = false;
      this.heatmapError = null;
      return null;
    }
    if (this.epochHeatmap && this.epochHeatmap.epoch === epoch) {
      return this.epochHeatmap;
    }
    const seq = ++this.#heatmapSequence;
    this.heatmapLoading = true;
    this.heatmapError = null;
    try {
      const hm = await fetchEpochHeatmap(epoch);
      if (seq === this.#heatmapSequence && this.selectedEpoch === epoch) {
        this.epochHeatmap = hm;
      }
      return hm;
    } catch (err) {
      if (seq === this.#heatmapSequence) {
        this.heatmapError = err instanceof Error ? err.message : "Failed to load heatmap";
      }
      return null;
    } finally {
      if (seq === this.#heatmapSequence) {
        this.heatmapLoading = false;
      }
    }
  }

  setTransportMode(mode: TransportMode) {
    if (this.transportMode === mode) return;
    this.transportMode = mode;
    if (mode === "wasm-bin") {
      void getWasmDecoder().catch(() => {});
    }
    void this.loadSelectedBlock();
  }

  selectEpoch(epoch: number) {
    const next = Math.max(0, Math.floor(epoch));
    this.selectedEpoch = next;
    this.selectedSlotInEpoch = 0;
    this.selectedTxIndex = null;
    void this.ensureEpochHeatmap(next);
  }

  async jumpToEpoch(epoch: number, preferredSlotInEpoch = 0) {
    const targetEpoch = Math.max(0, Math.floor(epoch));
    this.selectedEpoch = targetEpoch;
    let slotInEpoch = clamp(Math.floor(preferredSlotInEpoch), 0, SLOTS_PER_EPOCH - 1);
    if (isDirectR2Epoch(targetEpoch)) {
      const hm = await this.ensureEpochHeatmap(targetEpoch);
      if (hm) {
        slotInEpoch = findNearestLandedSlotInEpoch(hm, slotInEpoch);
      }
    }
    await this.loadBlock(targetEpoch * SLOTS_PER_EPOCH + slotInEpoch);
  }

  selectSlot(slotInEpoch: number) {
    this.selectedSlotInEpoch = clamp(Math.floor(slotInEpoch), 0, SLOTS_PER_EPOCH - 1);
    this.selectedTxIndex = null;
  }

  selectAbsoluteSlot(slot: number) {
    const next = slotToEpoch(slot);
    const epochChanged = next.epoch !== this.selectedEpoch;
    this.selectedEpoch = next.epoch;
    this.selectedSlotInEpoch = next.slotInEpoch;
    this.currentEpoch = Math.max(this.currentEpoch, next.epoch);
    this.selectedTxIndex = null;
    if (epochChanged || !this.hasRealHeatmapForEpoch) {
      void this.ensureEpochHeatmap(next.epoch);
    }
  }

  selectTx(index: number | null) {
    this.selectedTxIndex = index;
  }

  stepSlot(delta: number) {
    this.selectAbsoluteSlot(Math.max(0, this.selectedAbsoluteSlot + delta));
  }

  async loadBlock(slot = this.selectedAbsoluteSlot) {
    const requestedSlot = Math.max(0, Math.floor(slot));
    const epoch = Math.floor(requestedSlot / SLOTS_PER_EPOCH);
    const sequence = ++this.#loadSequence;
    this.#blockAbortController?.abort();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 25_000);
    this.#blockAbortController = controller;

    this.selectAbsoluteSlot(requestedSlot);
    this.requestedBlockSlot = requestedSlot;
    this.loadState = "loading";
    this.loadError = null;

    try {
      const useDirectR2 = this.transportMode === "direct-r2" && isDirectR2Epoch(epoch);

      if (useDirectR2) {
        const direct = await loadBlockDirectR2(requestedSlot, this.limits.maxCuPerBlock, {
          signal: controller.signal
        });
        if (sequence !== this.#loadSequence) {
          direct.hotHandle.close();
          return;
        }
        this.#releaseBlockResources();
        this.#hotHandle = direct.hotHandle;
        this.epochHeatmap = direct.heatmap;
        this.loadedSummary = direct.summary;
        this.loadedSlot = requestedSlot;
        this.loadedOrigin = DIRECT_R2_ORIGIN;
        this.lastLoad = direct.telemetry;
        this.wasmReady = true;
        this.currentEpoch = Math.max(this.currentEpoch, epoch);
        this.selectedTxIndex = null;
        this.loadState = "ready";
        this.txDetailsRevision++;
        return;
      }

      // Either explicit Worker .bin / JSON-RPC mode, or automatic Worker .bin fallback for epochs outside 21-epoch R2 sample
      const payload =
        this.transportMode === "json-rpc"
          ? await loadBlockViaJsonRpc(requestedSlot, this.limits.maxCuPerBlock, {
              customRpcUrl: this.customRpcUrl,
              preferR2: this.preferR2,
              signal: controller.signal
            })
          : await loadBlockViaWasmBin(requestedSlot, this.limits.maxCuPerBlock, {
              preferR2: this.preferR2,
              signal: controller.signal
            });

      if (sequence !== this.#loadSequence) {
        payload.wasmHandle?.close();
        return;
      }

      this.#releaseBlockResources();
      this.#wasmHandle = payload.wasmHandle;
      this.#jsonEntries = payload.jsonEntries;
      this.loadedSummary = payload.summary;
      this.loadedSlot = requestedSlot;
      this.loadedOrigin = payload.origin;
      this.lastLoad = payload.telemetry;
      this.wasmReady = this.wasmReady || payload.wasmHandle !== null;
      this.currentEpoch = Math.max(this.currentEpoch, epoch);
      this.selectedTxIndex = null;
      this.loadState = "ready";
      this.txDetailsRevision++;
    } catch (error) {
      if (sequence !== this.#loadSequence) return;
      this.loadState = "error";
      this.loadError = controller.signal.aborted
        ? "Block request timed out (try a populated slot)"
        : error instanceof Error
          ? error.message
          : "Unable to load block";
    } finally {
      clearTimeout(timeout);
      if (sequence === this.#loadSequence && this.#blockAbortController === controller) {
        this.#blockAbortController = null;
      }
    }
  }

  /**
   * Race the currently selected slot head-to-head:
   * - In 0-Worker Direct R2 mode (on the 21 sample epochs): JSON-RPC (POST /) vs. 0-Worker Direct R2 (Range + WASM)
   * - In Worker .bin mode (or non-sample epochs): JSON-RPC (POST /) vs. Worker .bin (WASM) + SHA-256 parity
   */
  async raceSelectedSlot() {
    if (this.racing) return;
    const slot = this.selectedAbsoluteSlot;
    const epoch = Math.floor(slot / SLOTS_PER_EPOCH);
    this.racing = true;
    this.raceError = null;

    try {
      const isCustom = Boolean(this.customRpcUrl.trim());
      const raceDirectR2 = this.transportMode === "direct-r2" && isDirectR2Epoch(epoch);

      if (raceDirectR2) {
        // Ensure heatmap is cached first so the race compares pure per-slot block fetch!
        await this.ensureEpochHeatmap(epoch);
        const jsonPayload = await loadBlockViaJsonRpc(slot, this.limits.maxCuPerBlock, {
          customRpcUrl: this.customRpcUrl,
          preferR2: this.preferR2
        });
        const directPayload = await loadBlockDirectR2(slot, this.limits.maxCuPerBlock);

        this.#releaseBlockResources();
        this.#hotHandle = directPayload.hotHandle;
        this.epochHeatmap = directPayload.heatmap;
        this.loadedSummary = directPayload.summary;
        this.loadedSlot = slot;
        this.loadedOrigin = DIRECT_R2_ORIGIN;
        this.lastLoad = directPayload.telemetry;
        this.loadState = "ready";
        this.txDetailsRevision++;

        this.lastRace = {
          slot,
          fastLabel: "0-Worker Direct R2 (WASM)",
          bin: directPayload.telemetry,
          json: jsonPayload.telemetry,
          speedup: jsonPayload.telemetry.totalMs / Math.max(0.1, directPayload.telemetry.totalMs),
          wireReduction:
            jsonPayload.telemetry.wireBytes / Math.max(1, directPayload.telemetry.wireBytes),
          rawReduction:
            jsonPayload.telemetry.rawBytes / Math.max(1, directPayload.telemetry.wireBytes),
          shaMatch: null,
          shaPrefix: null
        };
        return;
      }

      const jsonPayload = await loadBlockViaJsonRpc(slot, this.limits.maxCuPerBlock, {
        customRpcUrl: this.customRpcUrl,
        preferR2: this.preferR2
      });
      const binPayload = await loadBlockViaWasmBin(slot, this.limits.maxCuPerBlock, {
        preferR2: this.preferR2,
        captureRpcEnvelope: !isCustom
      });

      let shaMatch: boolean | null = null;
      let shaPrefix: string | null = null;
      if (!isCustom && jsonPayload.rawRpcJsonText && binPayload.rawRpcJsonText) {
        const [shaJ, shaB] = await Promise.all([
          sha256Hex(jsonPayload.rawRpcJsonText),
          sha256Hex(binPayload.rawRpcJsonText)
        ]);
        shaMatch = shaJ === shaB;
        shaPrefix = shaB.slice(0, 14);
      }

      this.#releaseBlockResources();
      this.#wasmHandle = binPayload.wasmHandle;
      this.#jsonEntries = null;
      this.loadedSummary = binPayload.summary;
      this.loadedSlot = slot;
      this.loadedOrigin = binPayload.origin;
      this.lastLoad = binPayload.telemetry;
      this.loadState = "ready";
      this.txDetailsRevision++;

      this.lastRace = {
        slot,
        fastLabel: "Worker .bin (Full WASM)",
        bin: binPayload.telemetry,
        json: jsonPayload.telemetry,
        speedup: jsonPayload.telemetry.totalMs / Math.max(0.1, binPayload.telemetry.totalMs),
        wireReduction: jsonPayload.telemetry.wireBytes / Math.max(1, binPayload.telemetry.wireBytes),
        rawReduction: jsonPayload.telemetry.rawBytes / Math.max(1, binPayload.telemetry.wireBytes),
        shaMatch,
        shaPrefix
      };
    } catch (err) {
      this.raceError = err instanceof Error ? err.message : "Race failed";
    } finally {
      this.racing = false;
    }
  }

  loadSelectedBlock() {
    return this.loadBlock(this.selectedAbsoluteSlot);
  }

  private placeholderBlock(): BlockSummary {
    return {
      slot: this.selectedAbsoluteSlot,
      epoch: this.selectedEpoch,
      slotIndex: this.selectedSlotInEpoch,
      slotsInEpoch: SLOTS_PER_EPOCH,
      epochStartSlot: this.selectedEpoch * SLOTS_PER_EPOCH,
      blockTime: 0,
      txCount: 0,
      totalCuUsed: 0,
      leader: this.isLoadingSelection ? "loading" : this.isUnavailableSelection ? "skipped" : "not loaded",
      signatures: [],
      txCuUsed: []
    };
  }

  async loadChainContext() {
    this.chainLoadState = "loading";
    this.chainLoadError = null;

    try {
      const tipSlot = await fetchLatestTipSlot();
      if (tipSlot != null) {
        const pos = getEpochPosition(tipSlot, MAINNET_EPOCH_SCHEDULE);
        this.epochInfo = {
          absoluteSlot: tipSlot,
          blockHeight: 0,
          epoch: pos.epoch,
          slotIndex: pos.slotIndex,
          slotsInEpoch: pos.slotsInEpoch,
          transactionCount: null
        };
        this.currentEpoch = Math.max(this.currentEpoch, pos.epoch);
      }
      this.chainLoadState = "ready";
    } catch (error) {
      this.chainLoadState = "error";
      this.chainLoadError =
        error instanceof Error ? error.message : "Unable to load live tip slot";
    }
  }
}

export const explorer = new ExplorerState();
