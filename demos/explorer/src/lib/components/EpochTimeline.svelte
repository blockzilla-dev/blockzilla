<script lang="ts">
  import { tick } from "svelte";
  import { explorer } from "$lib/stores/explorer.svelte";
  import { isDirectR2Epoch } from "$lib/data/directR2Client";

  const CELL = 6;
  const GAP = 1.5;
  const LABEL_W = 52;
  const EPOCHS_PER_ROW = 18;
  const ROW_GAP = 4;

  const GENESIS_UTC_MS = Date.UTC(2020, 2, 16);
  const SLOTS_PER_EPOCH = 432_000;
  const SECONDS_PER_SLOT_APPROX = 0.4;
  const MS_PER_EPOCH_APPROX = SLOTS_PER_EPOCH * SECONDS_PER_SLOT_APPROX * 1000;

  const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

  const summaries = $derived(explorer.epochSummaries ?? []);
  const total = $derived(summaries.length);
  const rows = $derived(total > 0 ? Math.ceil(total / EPOCHS_PER_ROW) : 0);
  const rowIndices = $derived(Array(rows).fill(0).map((_, i) => i));
  const colIndices = Array(EPOCHS_PER_ROW).fill(0).map((_, i) => i);
  const currentRow = $derived(explorer.currentEpoch != null ? Math.floor(explorer.currentEpoch / EPOCHS_PER_ROW) : -1);

  let scroller = $state<HTMLDivElement>();
  let { collapsed = false } = $props<{ collapsed?: boolean }>();

  function monthLabel(epoch: number) {
    const d = new Date(GENESIS_UTC_MS + epoch * MS_PER_EPOCH_APPROX);
    return `${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  }

  function activityLevel(v: number, r2: boolean) {
    if (!r2) return 0;
    if (v < 0.25) return 1;
    if (v < 0.50) return 2;
    if (v < 0.75) return 3;
    return 4;
  }

  function epochTitle(epoch: number) {
    const real = explorer.epochsAtlas.get(epoch);
    if (real) {
      return `epoch ${epoch} · 0-Worker Direct R2 · ${real.landedBlocks.toLocaleString("en-US")} blocks · ${real.skippedSlots.toLocaleString("en-US")} skipped · avg ${Math.round(real.avgTxs).toLocaleString("en-US")} tx/block`;
    }
    if (isDirectR2Epoch(epoch)) {
      return `epoch ${epoch} · 0-Worker Direct R2 sample`;
    }
    return `epoch ${epoch} · Worker archive (click to load via .bin)`;
  }

  async function scrollSelectedIntoView() {
    if (!scroller) return;
    await tick();

    const el = scroller.querySelector<HTMLElement>(`[data-epoch="${explorer.selectedEpoch}"]`);
    if (!el) return;

    el.scrollIntoView({
      block: "center",
      inline: "center",
      behavior: "instant" as ScrollBehavior
    });
  }

  function pick(epoch: number) {
    void explorer.jumpToEpoch(epoch, 0);
  }

  $effect(() => {
    explorer.selectedEpoch;
    total;
    if (scroller && total > 0) {
      void scrollSelectedIntoView();
    }
  });
</script>

<div class={["wrap", { collapsed }]}>
  {#if !collapsed}
    <div class="atlasLegend">
      <span class="dot r2"></span><span>21 R2 0-Worker epochs (real avg tx)</span>
      <span class="dot arch"></span><span>Worker archive</span>
    </div>
  {/if}
  <div class="scroller" bind:this={scroller}>
    {#if total === 0}
      <div class="empty">No epoch data</div>
    {:else}
      {#each rowIndices as r}
        {@const base = r * EPOCHS_PER_ROW}
        <div
          class={["row", { currentRow: r === currentRow }]}
          style="
            --label-w: {LABEL_W}px;
            margin-bottom: {ROW_GAP}px;
          "
        >
          <div class="label">{monthLabel(base)}</div>

          <div
            class="cells"
            style="
              grid-template-columns: repeat({EPOCHS_PER_ROW}, {CELL}px);
              gap: {GAP}px;
            "
          >
            {#each colIndices as c}
              {@const idx = base + c}
              {@const it = summaries[idx]}
              {#if it}
                {@const r2 = isDirectR2Epoch(it.epoch)}
                <button
                  type="button"
                  class="cell"
                  data-level={activityLevel(it.activity, r2)}
                  data-r2={r2}
                  data-epoch={it.epoch}
                  data-selected={it.epoch === explorer.selectedEpoch}
                  data-current={it.epoch === explorer.currentEpoch}
                  title={epochTitle(it.epoch)}
                  onclick={() => pick(it.epoch)}
                ></button>
              {:else}
                <div class="cell empty"></div>
              {/if}
            {/each}
          </div>
        </div>
      {/each}
    {/if}
  </div>
</div>

<style>
  .wrap {
    display: flex;
    flex: 1;
    min-height: 0;
    width: 100%;
    flex-direction: column;
    gap: 6px;
  }

  .atlasLegend {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 0 8px;
    font-size: 10px;
    color: #9ca3af;
  }

  .atlasLegend .dot {
    width: 7px;
    height: 7px;
    border-radius: 1px;
    display: inline-block;
  }
  .atlasLegend .dot.r2 {
    background: #45ad61;
    box-shadow: 0 0 0 1px rgba(20, 241, 149, 0.45);
  }
  .atlasLegend .dot.arch {
    background: #222936;
  }

  .scroller {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 6px 4px;
    border: 1px solid rgba(255,255,255,0.06);
    background: #0b1119;
    scrollbar-width: thin;
  }

  .empty { font-size: 12px; opacity: 0.7; padding: 6px; }

  .row {
    display: grid;
    grid-template-columns: var(--label-w) max-content;
    align-items: center;
    gap: 6px;
    padding: 2px 0;
    transition: grid-template-columns 220ms ease;
  }

  .row.currentRow {
    background: rgba(255,255,255,0.03);
    outline: 1px solid rgba(255,255,255,0.06);
    outline-offset: 0px;
  }

  .label {
    width: var(--label-w);
    overflow: hidden;
    font-size: 10px;
    opacity: 0.75;
    white-space: nowrap;
    padding-left: 2px;
    transition: width 220ms ease, opacity 180ms ease, transform 220ms ease;
  }

  .cells {
    display: grid;
    align-items: center;
    padding: 2px 0;
  }

  .cell {
    width: 6px;
    height: 6px;
    padding: 0;
    cursor: pointer;
    border: 0;
    background: #222936;
  }

  .cell.empty {
    background: #171c24;
  }

  .cell[data-level="0"] { background: #222936; }
  .cell[data-level="1"] { background: #1f6b3b; }
  .cell[data-level="2"] { background: #2f8c4c; }
  .cell[data-level="3"] { background: #45ad61; }
  .cell[data-level="4"] { background: #66d17a; }

  .cell[data-r2="true"] {
    box-shadow: 0 0 0 1px rgba(20, 241, 149, 0.35);
  }

  .cell[data-selected="true"] {
    background: #38bdf8;
    outline: 1px solid rgba(125, 211, 252, 0.95);
    outline-offset: 1px;
  }

  .cell[data-current="true"] {
    box-shadow: 0 0 0 1px rgba(255,255,255,0.45) inset;
  }

  .wrap.collapsed .scroller {
    overflow: hidden auto;
    padding-inline: 2px;
    border-color: transparent;
    background: transparent;
  }

  .wrap.collapsed .row {
    grid-template-columns: 0 max-content;
    gap: 0;
  }

  .wrap.collapsed .label {
    width: 0;
    opacity: 0;
    transform: translateX(-8px);
    padding-left: 0;
  }
</style>
