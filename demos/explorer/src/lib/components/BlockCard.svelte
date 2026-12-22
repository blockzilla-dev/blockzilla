<script lang="ts">
  import { explorer } from "$lib/stores/explorer.svelte";

  const CU_CELLS = 40_000;
  const SIDE = 200;

  let canvas = $state<HTMLCanvasElement>();
  let { compact = false } = $props<{ compact?: boolean }>();

  function fmt(n: number) {
    return n.toLocaleString("en-US");
  }

  function short(value: string, head = 12, tail = 8) {
    if (value.length <= head + tail + 3) return value;
    return `${value.slice(0, head)}...${value.slice(-tail)}`;
  }

  function copy(text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
  }

  function fmtTime(value: number) {
    if (!value) return "n/a";
    return new Intl.DateTimeFormat("en-US", {
      month: "short",
      day: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    }).format(value * 1000);
  }

  function txColor(sig: string) {
    let h = 2166136261;
    for (let i = 0; i < sig.length; i++) {
      h ^= sig.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const r = 50 + (h & 0xff) * 0.8;
    const g = 50 + ((h >>> 8) & 0xff) * 0.8;
    const b = 50 + ((h >>> 16) & 0xff) * 0.8;
    return [Math.floor(r), Math.floor(g), Math.floor(b), 255] as const;
  }

  function buildCellMap(signatures: string[], txCuUsed: number[], maxCuPerBlock: number) {
    const cuPerCell = maxCuPerBlock / CU_CELLS;
    const map = new Uint16Array(CU_CELLS);
    map.fill(65535);

    let totalCu = 0;
    for (let i = 0; i < txCuUsed.length; i++) totalCu += txCuUsed[i] ?? 0;

    // Pre-CU era (e.g. Epoch 0 Genesis): render equal-share tx stripes so blocks remain inspectable!
    if (totalCu === 0 && signatures.length > 0) {
      const n = signatures.length;
      for (let j = 0; j < CU_CELLS; j++) {
        map[j] = Math.min(n - 1, Math.floor((j * n) / CU_CELLS));
      }
      return { map, cuPerCell, preCuEra: true };
    }

    let cursor = 0;

    for (let i = 0; i < txCuUsed.length; i++) {
      const cu = txCuUsed[i] ?? 0;
      const cells = Math.max(0, Math.ceil(cu / cuPerCell));
      const end = Math.min(CU_CELLS, cursor + cells);

      for (let j = cursor; j < end; j++) map[j] = i;

      cursor = end;
      if (cursor >= CU_CELLS) break;
    }

    return { map, cuPerCell, preCuEra: false };
  }

  const cellMap = $derived(
    buildCellMap(explorer.block.signatures, explorer.block.txCuUsed, explorer.limits.maxCuPerBlock)
  );

  function draw() {
    if (!canvas) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.style.width = `${canvasPx}px`;
    canvas.style.height = `${canvasPx}px`;
    canvas.width = Math.floor(canvasPx * dpr);
    canvas.height = Math.floor(canvasPx * dpr);

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, canvasPx, canvasPx);

    const off = document.createElement("canvas");
    off.width = SIDE;
    off.height = SIDE;
    const octx = off.getContext("2d");
    if (!octx) return;

    const img = octx.createImageData(SIDE, SIDE);
    const data = img.data;

    for (let i = 0; i < CU_CELLS; i++) {
      const txi = cellMap.map[i];
      const px = i % SIDE;
      const py = Math.floor(i / SIDE);
      const o = (py * SIDE + px) * 4;

      if (txi === 65535) {
        data[o + 0] = 16;
        data[o + 1] = 16;
        data[o + 2] = 16;
        data[o + 3] = 255;
      } else {
        const sig = explorer.block.signatures[txi];
        const [r, g, b, a] = txColor(sig);
        data[o + 0] = r;
        data[o + 1] = g;
        data[o + 2] = b;
        data[o + 3] = a;
      }
    }

    octx.putImageData(img, 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(off, 0, 0, canvasPx, canvasPx);

    if (explorer.activeTxIndex != null) {
      const sig = explorer.block.signatures[explorer.activeTxIndex];
      if (sig) {
        const [r, g, b] = txColor(sig);
        ctx.strokeStyle = `rgb(${r},${g},${b})`;
        ctx.lineWidth = 3;
        ctx.strokeRect(2, 2, canvasPx - 4, canvasPx - 4);
      }
    }
  }

  $effect(() => {
    draw();
  });

  function onClick(ev: MouseEvent) {
    if (!canvas) return;

    const rect = canvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const y = ev.clientY - rect.top;

    const px = Math.floor((x / rect.width) * SIDE);
    const py = Math.floor((y / rect.height) * SIDE);
    if (px < 0 || px >= SIDE || py < 0 || py >= SIDE) return;

    const idx = py * SIDE + px;
    const txi = cellMap.map[idx];
    if (txi === 65535) explorer.selectTx(null);
    else explorer.selectTx(txi);
  }

  const used = $derived(explorer.block.totalCuUsed);
  const max = $derived(explorer.limits.maxCuPerBlock);
  const usedPct = $derived(max > 0 ? Math.min(100, (used / max) * 100) : 0);
  const txCountLabel = $derived(explorer.isLoadingSelection ? "loading" : fmt(explorer.block.txCount));
  const cuUsedLabel = $derived(
    explorer.isLoadingSelection
      ? "loading"
      : cellMap.preCuEra
        ? "pre-CU era"
        : fmt(used)
  );
  const fillLabel = $derived(
    explorer.isLoadingSelection
      ? "loading"
      : cellMap.preCuEra
        ? "tx share"
        : `${usedPct.toFixed(1)}%`
  );
  const canvasPx = $derived(compact ? 520 : 260);
  const summaryItems = $derived.by(() => {
    const items = [
      { label: "Slot", value: String(explorer.block.slot), mono: true },
      { label: "Height", value: explorer.block.blockHeight == null ? "n/a" : String(explorer.block.blockHeight), mono: true },
      { label: "Time", value: fmtTime(explorer.block.blockTime), mono: false },
      { label: "Tx", value: txCountLabel, mono: true }
    ];

    return compact ? items.filter((item) => item.label !== "Time") : items;
  });
  const compactMetrics = $derived([
    { label: "Epoch", value: String(explorer.block.epoch) },
    { label: "Slot", value: String(explorer.block.slot) },
    { label: "Height", value: explorer.block.blockHeight == null ? "n/a" : String(explorer.block.blockHeight) },
    { label: "Tx count", value: txCountLabel },
    { label: "CU fill", value: fillLabel }
  ]);
</script>

<div class={["wrap", { compact }]}>
  {#if compact}
    <div class="compactTop">
      <div class="metricStrip">
        {#each compactMetrics as item (item.label)}
          <div>
            <div class="k">{item.label}</div>
            <div class="v mono">{item.value}</div>
          </div>
        {/each}
      </div>

      <div class="cuStrip">
        <span class="cuRaw mono">{cuUsedLabel}</span>
        <span class="cuBar" aria-hidden="true"><span style:width={`${usedPct}%`}></span></span>
        <span class="cuPct mono">{fillLabel}</span>
        <span class="validator" title={explorer.block.leader}>{explorer.block.leader}</span>
      </div>
    </div>

    <div class="heatmap">
      <canvas bind:this={canvas} onclick={onClick}></canvas>
    </div>
  {:else}
    <div class="summary">
      {#each summaryItems as item (item.label)}
        <div>
          <div class="k">{item.label}</div>
          <div class={["v", { mono: item.mono }]}>{item.value}</div>
        </div>
      {/each}
    </div>

    {#if explorer.block.blockhash}
      <div class="hashRow">
        <div class="hashText">
          <div class="k">Block hash</div>
          <div class="v mono" title={explorer.block.blockhash}>{short(explorer.block.blockhash, 18, 12)}</div>
        </div>
        <button class="copyBtn" onclick={() => copy(explorer.block.blockhash ?? "")}>Copy</button>
      </div>
    {/if}

    <div class="mapRow">
      <canvas bind:this={canvas} onclick={onClick}></canvas>
      <div class="mapStats">
        <div>
          <div class="k">CU used</div>
          <div class="big mono">{cuUsedLabel}</div>
        </div>
        <div>
          <div class="k">CU fill</div>
          <div class="big mono">{fillLabel}</div>
        </div>
        <div class="hint">Compute footprint map</div>
      </div>
    </div>
  {/if}
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }

  .wrap.compact {
    min-height: 0;
    height: 100%;
    gap: 10px;
    width: 100%;
  }

  .compactTop {
    display: grid;
    gap: 6px;
    min-width: 0;
  }

  .metricStrip {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
  }

  .metricStrip > div {
    min-width: 0;
    padding: 6px 8px;
    background: rgba(255, 255, 255, 0.02);
  }

  .cuStrip {
    display: grid;
    grid-template-columns: auto minmax(80px, 1fr) auto minmax(80px, auto);
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    min-width: 0;
  }

  .cuRaw,
  .cuPct {
    color: #f4f4f5;
    font-size: 12px;
    white-space: nowrap;
  }

  .cuBar {
    height: 4px;
    background: rgba(255, 255, 255, 0.08);
    overflow: hidden;
  }

  .cuBar span {
    display: block;
    height: 100%;
    background: linear-gradient(90deg, #14f195, #38bdf8);
  }

  .validator {
    min-width: 0;
    color: #9ca3af;
    font-size: 11px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .summary {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    overflow: hidden;
  }

  .summary > div {
    min-width: 0;
    padding: 10px;
    background: rgba(255, 255, 255, 0.02);
  }

  .compact .summary {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .compact .summary > div {
    padding: 7px 8px;
  }

  .k {
    font-size: 11px;
    color: #9ca3af;
  }

  .compact .k {
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .v {
    min-width: 0;
    margin-top: 3px;
    font-size: 13px;
    color: #f4f4f5;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .compact .v {
    font-size: 13px;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  }

  .hashRow {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
  }

  .hashText {
    min-width: 0;
  }

  .copyBtn {
    flex: 0 0 auto;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: transparent;
    color: #a1a1aa;
    cursor: pointer;
    font-size: 12px;
    padding: 6px 8px;
  }

  .copyBtn:hover {
    border-color: rgba(255, 255, 255, 0.20);
    color: #f4f4f5;
  }

  .mapRow {
    display: grid;
    grid-template-columns: auto minmax(220px, 1fr);
    gap: 12px;
    align-items: stretch;
  }

  .compact .mapRow {
    width: 100%;
    grid-template-columns: minmax(0, 1fr);
    gap: 8px;
  }

  .heatmap {
    min-height: 0;
    display: grid;
    place-items: center;
    overflow: hidden;
  }

  canvas {
    display: block;
    aspect-ratio: 1 / 1;
    max-width: 100%;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    cursor: crosshair;
  }

  .compact canvas {
    width: min(100%, 36vh, 360px) !important;
    height: auto !important;
    max-width: 360px;
    max-height: 360px;
    justify-self: center;
  }

  .mapStats {
    min-width: 0;
    padding: 12px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    display: grid;
    align-content: start;
    gap: 12px;
  }

  .compact .mapStats {
    width: 100%;
    justify-self: stretch;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    padding: 8px;
    gap: 8px;
  }

  .big {
    margin-top: 4px;
    font-size: 18px;
    color: #f4f4f5;
  }

  .compact .big {
    font-size: 14px;
  }

  .hint {
    font-size: 12px;
    color: #9ca3af;
    line-height: 1.4;
  }

  .compact .hint {
    display: none;
  }

  @media (max-width: 720px) {
    .summary {
      grid-template-columns: 1fr 1fr;
    }

    .mapRow {
      grid-template-columns: 1fr;
    }

    canvas {
      justify-self: center;
    }

    .compact canvas {
      width: 100% !important;
      height: auto !important;
      max-width: 300px;
    }

    .metricStrip {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }

    .cuStrip {
      grid-template-columns: auto minmax(70px, 1fr) auto;
    }

    .validator {
      grid-column: 1 / -1;
    }
  }

  @media (max-width: 560px) {
    .metricStrip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
