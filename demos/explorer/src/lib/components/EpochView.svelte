<script lang="ts">
  import { onDestroy } from "svelte";

  import { explorer } from "$lib/stores/explorer.svelte";
  import { GRID_COLS, GRID_ROWS, SLOTS_PER_EPOCH, clamp } from "$lib/mock/math";
  import { estimateTxFromHeatmapLevel } from "$lib/data/directR2Client";

  const VIEW_COLS = 18;
  const VIEW_ROWS = 12;
  const CELL_COUNT = VIEW_COLS * VIEW_ROWS;

  type Cell = {
    slotInEpoch: number;
    absoluteSlot: number;
    level: number;
    txCount: number | null;
    exactTx: boolean;
    skipped: boolean;
    selected: boolean;
    hasHeatmap: boolean;
  };

  let wheelLoadTimer: ReturnType<typeof setTimeout> | undefined;

  function origin(slotInEpoch: number) {
    const selX = slotInEpoch % GRID_COLS;
    const selY = Math.floor(slotInEpoch / GRID_COLS);

    const ox = clamp(selX - Math.floor(VIEW_COLS / 2), 0, GRID_COLS - VIEW_COLS);
    const oy = clamp(selY - Math.floor(VIEW_ROWS / 2), 0, GRID_ROWS - VIEW_ROWS);
    return { ox, oy };
  }

  function color(level: number, skipped: boolean, hasHeatmap: boolean) {
    if (!hasHeatmap) return "#1e2633";
    if (skipped || level <= 0) return "#242933";
    if (level <= 3) return "#1f6b3b";
    if (level <= 7) return "#2f8c4c";
    if (level <= 11) return "#45ad61";
    return "#66d17a";
  }

  const hm = $derived(explorer.hasRealHeatmapForEpoch ? explorer.epochHeatmap : null);

  const cells = $derived.by<Cell[]>(() => {
    const vo = origin(explorer.selectedSlotInEpoch);
    const out: Cell[] = [];
    const curHm = hm;

    for (let i = 0; i < CELL_COUNT; i++) {
      const x = i % VIEW_COLS;
      const y = Math.floor(i / VIEW_COLS);
      const slotInEpoch = Math.min(SLOTS_PER_EPOCH - 1, (vo.oy + y) * GRID_COLS + vo.ox + x);
      const absoluteSlot = explorer.selectedEpoch * SLOTS_PER_EPOCH + slotInEpoch;
      const selected = slotInEpoch === explorer.selectedSlotInEpoch;

      if (curHm) {
        const level = curHm.levels[slotInEpoch] ?? 0;
        const skipped = level === 0;
        const exact = selected && explorer.hasRealBlockForSelection;
        const txCount = exact
          ? explorer.block.txCount
          : skipped
            ? 0
            : estimateTxFromHeatmapLevel(level, curHm.p99Txs);

        out.push({
          slotInEpoch,
          absoluteSlot,
          level,
          txCount,
          exactTx: exact,
          skipped,
          selected,
          hasHeatmap: true
        });
      } else {
        const exact = selected && explorer.hasRealBlockForSelection;
        out.push({
          slotInEpoch,
          absoluteSlot,
          level: exact ? 8 : 0,
          txCount: exact ? explorer.block.txCount : null,
          exactTx: exact,
          skipped: false,
          selected,
          hasHeatmap: false
        });
      }
    }

    return out;
  });

  function cellTitle(cell: Cell) {
    if (!cell.hasHeatmap) {
      return `slot ${cell.absoluteSlot} · click to load via Worker .bin`;
    }
    if (cell.skipped) {
      return `slot ${cell.absoluteSlot} · skipped (no block landed)`;
    }
    if (cell.exactTx && cell.txCount != null) {
      return `slot ${cell.absoluteSlot} · ${cell.txCount.toLocaleString("en-US")} tx (exact)`;
    }
    return `slot ${cell.absoluteSlot} · ~${(cell.txCount ?? 0).toLocaleString("en-US")} tx (density ${cell.level}/15)`;
  }

  function pick(cell: Cell) {
    explorer.selectSlot(cell.slotInEpoch);
    void explorer.loadSelectedBlock();
  }

  function onWheel(ev: WheelEvent) {
    ev.preventDefault();
    const dir = ev.deltaY > 0 ? 1 : -1;
    const step = ev.shiftKey ? VIEW_COLS * 4 : ev.altKey ? VIEW_COLS : 1;
    explorer.stepSlot(dir * step);
    clearTimeout(wheelLoadTimer);
    wheelLoadTimer = setTimeout(() => {
      void explorer.loadSelectedBlock();
    }, 220);
  }

  onDestroy(() => {
    clearTimeout(wheelLoadTimer);
  });
</script>

<div class="wrap" onwheel={onWheel}>
  <div class="hintRow">
    {#if hm}
      <span class="hint">
        real tx density (p50 {hm.p50Txs.toLocaleString("en-US")} · p99 {hm.p99Txs.toLocaleString("en-US")} tx)
      </span>
      <span class="legend" title="Dark gray = skipped slot; 4 shades of green = real tx count quantized against epoch P99">
        <i class="sw skip"></i>skip
        <i class="sw l1"></i><i class="sw l2"></i><i class="sw l3"></i><i class="sw l4"></i>p99
      </span>
    {:else if explorer.heatmapLoading}
      <span class="hint">loading epoch-{explorer.selectedEpoch}/heatmap.bin from R2…</span>
    {:else}
      <span class="hint">no R2 heatmap for epoch {explorer.selectedEpoch} · click any cell to load via Worker .bin</span>
    {/if}
  </div>

  <div class="grid" style:--cols={VIEW_COLS}>
    {#each cells as cell, idx (`${idx}:${cell.absoluteSlot}`)}
      <button
        type="button"
        class="cell"
        class:selected={cell.selected}
        class:skipped={cell.skipped}
        style:--cell-color={color(cell.level, cell.skipped, cell.hasHeatmap)}
        title={cellTitle(cell)}
        aria-label={`Inspect slot ${cell.absoluteSlot}`}
        onclick={() => pick(cell)}
      >
        <span></span>
      </button>
    {/each}
  </div>
</div>

<style>
  .wrap {
    min-height: 0;
    height: 100%;
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    gap: 8px;
  }

  .hintRow {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }

  .hint {
    min-width: 0;
    color: #9ca3af;
    font-size: 10px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .legend {
    flex: 0 0 auto;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 10px;
    color: #9ca3af;
  }

  .sw {
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 1px;
  }
  .sw.skip { background: #242933; border: 1px solid rgba(255,255,255,0.12); }
  .sw.l1 { background: #1f6b3b; }
  .sw.l2 { background: #2f8c4c; }
  .sw.l3 { background: #45ad61; }
  .sw.l4 { background: #66d17a; }

  .grid {
    --cols: 18;
    min-height: 0;
    display: grid;
    grid-template-columns: repeat(var(--cols), minmax(12px, 1fr));
    grid-auto-rows: minmax(12px, 1fr);
    gap: 4px;
    align-content: stretch;
  }

  .cell {
    min-width: 0;
    min-height: 0;
    position: relative;
    border: 0;
    padding: 0;
    background: transparent;
    cursor: pointer;
    overflow: visible;
  }

  .cell span {
    position: absolute;
    inset: 0;
    background: var(--cell-color);
    box-shadow: inset 0 0 0 1px rgba(0, 0, 0, 0.20);
    transition:
      transform 120ms ease,
      filter 120ms ease,
      box-shadow 120ms ease,
      opacity 120ms ease;
  }

  .cell.skipped span {
    opacity: 0.55;
  }

  .cell:hover {
    z-index: 2;
  }

  .cell:hover span {
    transform: scale(1.3);
    filter: brightness(1.35);
    box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.22), 0 6px 18px rgba(0, 0, 0, 0.38);
  }

  .cell.selected span {
    background: #38bdf8;
    box-shadow: inset 0 0 0 2px #7dd3fc, 0 0 0 1px rgba(56, 189, 248, 0.25);
  }

  .cell.selected:hover span {
    box-shadow: inset 0 0 0 2px #bae6fd, 0 8px 24px rgba(56, 189, 248, 0.18);
  }

  @media (max-width: 560px) {
    .grid {
      gap: 4px;
      grid-template-columns: repeat(var(--cols), minmax(9px, 1fr));
    }
  }
</style>
