<!-- src/routes/+page.svelte -->
<script lang="ts">
  import { onMount } from "svelte";

  import EpochTimeline from "$lib/components/EpochTimeline.svelte";
  import EpochMinimap from "$lib/components/EpochMinimap.svelte";
  import EpochView from "$lib/components/EpochView.svelte";
  import BlockCard from "$lib/components/BlockCard.svelte";
  import DeepDive from "$lib/components/DeepDive.svelte";

  import { explorer } from "$lib/stores/explorer.svelte";
  import { DEFAULT_EXPLORER_SLOT, QUICK_PRESET_SLOTS } from "$lib/data/blockzillaClient";

  function fmtMs(ms: number | null | undefined) {
    if (ms == null || !Number.isFinite(ms)) return "--";
    return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${ms.toFixed(1)}ms`;
  }

  function fmtBytes(b: number | null | undefined) {
    if (b == null || !Number.isFinite(b) || b <= 0) return "--";
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${b} B`;
  }

  const SLOTS_PER_EPOCH = 432_000;

  function clamp(n: number, lo: number, hi: number) {
    return Math.max(lo, Math.min(hi, n));
  }

  function setEpochKeepSlot(nextEpoch: number) {
    const slot = explorer.selectedSlotInEpoch;
    void explorer.jumpToEpoch(nextEpoch, clamp(slot, 0, SLOTS_PER_EPOCH - 1));
  }

  function loadAbsoluteSlot(slot: number) {
    void explorer.loadBlock(slot);
  }

  function goPrevBlock(step = 1) {
    loadAbsoluteSlot(Math.max(0, explorer.selectedAbsoluteSlot - step));
  }

  function goNextBlock(step = 1) {
    loadAbsoluteSlot(explorer.selectedAbsoluteSlot + step);
  }

  let navCollapsed = $state(false);
  let mobileNavOpen = $state(false);
  let hasRestoredUI = $state(false);

  let jump = $state("");
  const selectedBlockTxLabel = $derived(
    explorer.isLoadingSelection ? "loading tx" : `${explorer.block.txCount.toLocaleString("en-US")} tx`
  );

  function parseJump(value: string) {
    const v = value.trim();
    if (!v) return;

    const mEpoch = v.match(/^epoch\s*:\s*(\d+)$/i);
    if (mEpoch) {
      setEpochKeepSlot(parseInt(mEpoch[1], 10));
      return;
    }

    const mIndex = v.match(/^(?:index|slot\s*index)\s*:\s*(\d+)$/i);
    if (mIndex) {
      const slotInEpoch = clamp(parseInt(mIndex[1], 10), 0, SLOTS_PER_EPOCH - 1);
      loadAbsoluteSlot(explorer.selectedEpoch * SLOTS_PER_EPOCH + slotInEpoch);
      return;
    }

    const mSlot = v.match(/^(?:slot|block)\s*:\s*(\d+)$/i);
    if (mSlot) {
      loadAbsoluteSlot(parseInt(mSlot[1], 10));
      return;
    }

    if (/^\d+$/.test(v)) {
      const n = Number(v);
      if (!Number.isFinite(n)) return;

      loadAbsoluteSlot(n);
    }
  }

  function copy(text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
  }

  function shareUrl() {
    return `${location.origin}${location.pathname}?slot=${explorer.selectedAbsoluteSlot}`;
  }

  function persistUI() {
    try {
      localStorage.setItem(
        "explorer_ui_v4",
        JSON.stringify({ navCollapsed })
      );
    } catch {}
  }

  function restoreUI() {
    try {
      const raw = localStorage.getItem("explorer_ui_v4") ?? localStorage.getItem("explorer_ui_v3");
      if (!raw) return;
      const v = JSON.parse(raw);
      if (typeof v.navCollapsed === "boolean") navCollapsed = v.navCollapsed;
    } catch {}
  }

  onMount(() => {
    restoreUI();
    hasRestoredUI = true;
    const qp = new URLSearchParams(location.search).get("slot");
    const parsedSlot = qp && /^\d+$/.test(qp) ? Number(qp) : DEFAULT_EXPLORER_SLOT;
    void explorer.initWasm();
    void explorer.loadChainContext();
    void explorer.loadBlock(parsedSlot);
  });

  function onKeyDown(ev: KeyboardEvent) {
    const tag = (ev.target as HTMLElement | null)?.tagName?.toLowerCase();
    if (
      tag === "input" ||
      tag === "textarea" ||
      (ev.target as HTMLElement | null)?.isContentEditable
    ) {
      return;
    }

    const fast = ev.shiftKey ? 10 : 1;

    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      goPrevBlock(fast);
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      goNextBlock(fast);
    } else if (ev.key === "Escape") {
      if (mobileNavOpen) mobileNavOpen = false;
    }
  }

  $effect(() => {
    if (hasRestoredUI) persistUI();
  });
</script>

<svelte:window onkeydown={onKeyDown} />
<svelte:head>
  <title>Blockzilla // Epoch &amp; Block Canvas Explorer (Browser WASM)</title>
</svelte:head>

<div class="shell" style:--nav-w={navCollapsed ? "32px" : "300px"}>
  <!-- Top command bar -->
  <header class="topbar">
    <div class="left">
      <button
        class="iconbtn mobileOnly"
        title="Open navigation"
        onclick={() => (mobileNavOpen = true)}
      >
        Map
      </button>

      <div class="titleWrap">
        <div class="title">Blockzilla Explorer</div>
      </div>

      <div class="navLinks desktopOnly">
        <a class="navLink" href="https://stream.blockzilla.dev/">Stream</a>
        <a class="navLink" href="https://stream.blockzilla.dev/race/">RPC Race</a>
      </div>
    </div>

    <div class="right">
      <div class="jump">
        <input
          class="jumpInput"
          placeholder="Go to: 475416098 or slot:1003 or epoch:1000 or index:216067"
          bind:value={jump}
          onkeydown={(e) => {
            if (e.key === "Enter") {
              parseJump(jump);
              jump = "";
            }
          }}
        />
        <button
          class="btn"
          onclick={() => {
            parseJump(jump);
            jump = "";
          }}
        >
          Go
        </button>
      </div>

      <div class="actions desktopOnly">
        <button class="btn ghost" onclick={() => copy(String(explorer.block.slot))}>Copy slot</button>
        <button class="btn ghost" onclick={() => copy(shareUrl())}>Copy link</button>
      </div>
    </div>
  </header>

  <!-- Desktop main: nav + reader -->
  <div class="main">
    <!-- Navigation rail -->
    <aside class="nav desktopOnly" aria-label="Navigation">
      <div class="navScroll">
        <div class={["navSection", "epochColumn", { collapsed: navCollapsed }]}>
          <div class="navHeader">
            <div class="navTitle">Epochs</div>
            <button
              class="collapseToggle"
              type="button"
              title={navCollapsed ? "Expand epochs" : "Collapse epochs"}
              aria-label={navCollapsed ? "Expand epochs" : "Collapse epochs"}
              onclick={() => (navCollapsed = !navCollapsed)}
            >
              {navCollapsed ? "›" : "‹"}
            </button>
          </div>
          <div class="navBody epochBody">
            <div class="timelineSlot">
              <EpochTimeline collapsed={navCollapsed} />
            </div>
          </div>
        </div>
      </div>
    </aside>

    <!-- Block reader -->
    <main class="reader" aria-label="Block reader">
      <!-- Blockzilla Transport Mode, Presets & Live Race Strip -->
      <section class="benchBar" aria-label="Blockzilla transport and race controls">
        <div class="benchRow">
          <div class="modeSeg" role="group" aria-label="Block Transport Mode">
            <button
              type="button"
              class={["modeBtn", { active: explorer.transportMode === "direct-r2" }]}
              onclick={() => explorer.setTransportMode("direct-r2")}
              title="Pure client-side: browser fetches heatmap.bin + 52B index + hot zstd + signatures straight from Cloudflare R2 (0 Workers, 0 VM, $0 egress)"
            >
              0-Worker Direct R2
            </button>
            <button
              type="button"
              class={["modeBtn", { active: explorer.transportMode === "wasm-bin" }]}
              onclick={() => explorer.setTransportMode("wasm-bin")}
              title="Blockzilla Worker .bin + Browser WASM with full Base58 pubkey resolution"
            >
              Worker .bin (Full)
            </button>
            <button
              type="button"
              class={["modeBtn", { active: explorer.transportMode === "json-rpc" }]}
              onclick={() => explorer.setTransportMode("json-rpc")}
            >
              JSON-RPC (POST /)
            </button>
          </div>

          <input
            class="rpcInput mono"
            type="url"
            placeholder="Optional custom Solana RPC URL (stays in browser)"
            bind:value={explorer.customRpcUrl}
            spellcheck="false"
          />

          <button
            type="button"
            class="btn raceBtn"
            disabled={explorer.racing || explorer.isLoadingSelection}
            onclick={() => void explorer.raceSelectedSlot()}
          >
            {explorer.racing ? "Racing slot…" : "⚡ Race This Slot"}
          </button>

          {#if explorer.lastLoad}
            {@const isFast = explorer.lastLoad.mode === "direct-r2" || explorer.lastLoad.mode === "wasm-bin"}
            <div class="telemetryPill mono">
              <span class={["tMode", { wasm: isFast }]}>
                {explorer.lastLoad.mode === "direct-r2"
                  ? "0-Worker R2"
                  : explorer.lastLoad.mode === "wasm-bin"
                    ? "Worker .bin"
                    : explorer.lastLoad.mode === "custom-rpc"
                      ? "Custom RPC"
                      : "POST JSON"}
              </span>
              <strong>{fmtMs(explorer.lastLoad.totalMs)}</strong>
              <span>{fmtBytes(explorer.lastLoad.wireBytes)}</span>
              <span class="tSplit">
                {#if explorer.lastLoad.mode === "direct-r2" && explorer.lastLoad.hotBytes != null}
                  {explorer.lastLoad.indexBytes ? `${fmtBytes(explorer.lastLoad.indexBytes)} idx + ` : "0B idx + "}{fmtBytes(explorer.lastLoad.hotBytes)} zstd + {fmtBytes(explorer.lastLoad.sigsBytes)} sigs · WASM {fmtMs(explorer.lastLoad.decodeMs)}
                {:else}
                  TTFB {fmtMs(explorer.lastLoad.ttfbMs)} · DL {fmtMs(explorer.lastLoad.downloadMs)} · {isFast ? "WASM" : "Parse"} {fmtMs(explorer.lastLoad.decodeMs)}
                {/if}
              </span>
              <span class={["tBadge", { ok: explorer.lastLoad.mode === "direct-r2" }]}>{explorer.lastLoad.cacheBadge}</span>
              {#if explorer.lastTxDecodeMs != null}
                <span class="tBadge ok">tx click {fmtMs(explorer.lastTxDecodeMs)}</span>
              {/if}
            </div>
          {/if}
        </div>

        <div class="presetRow">
          <span class="presetLabel">Quick blocks (0-Worker R2):</span>
          {#each QUICK_PRESET_SLOTS as p}
            <button
              type="button"
              class={["presetChip", { active: explorer.selectedAbsoluteSlot === p.slot }]}
              onclick={() => loadAbsoluteSlot(p.slot)}
            >
              {p.label}
            </button>
          {/each}
          <span class="throttleHint">Tip: DevTools → Network → Fast 4G / Slow 4G &amp; click <strong>Race This Slot</strong></span>
        </div>

        {#if explorer.raceError}
          <div class="raceBanner err mono">Race error: {explorer.raceError}</div>
        {:else if explorer.lastRace}
          {@const r = explorer.lastRace}
          {@const maxT = Math.max(r.json.totalMs, r.bin.totalMs, 1)}
          <div class="raceBanner">
            <div class="raceHead">
              <div class="raceTitle">
                <strong>Slot {r.slot} Live Race</strong>
                <span class={["raceTag", { win: r.speedup >= 1 }]}>
                  {r.speedup >= 1
                    ? `${r.speedup.toFixed(2)}× faster (${r.fastLabel})`
                    : `${(1 / r.speedup).toFixed(2)}× slower`}
                </span>
                <span class="raceTag info">
                  {r.wireReduction.toFixed(1)}× smaller wire ({r.rawReduction.toFixed(1)}× vs raw)
                </span>
                {#if r.bin.mode === "direct-r2"}
                  <span class="raceTag win mono">0 WORKERS · 0 VM · DIRECT R2</span>
                {:else if r.shaMatch === true}
                  <span class="raceTag win mono">SHA-256 100% IDENTICAL ({r.shaPrefix}…)</span>
                {/if}
              </div>
              <button type="button" class="closeRace" onclick={() => (explorer.lastRace = null)}>×</button>
            </div>
            <div class="raceBars">
              <div class="rBarRow">
                <span class="rLabel">
                  {r.json.mode === "custom-rpc" ? "Custom RPC (JSON)" : "JSON-RPC (POST /)"}
                </span>
                <div class="rTrack">
                  <div class="rSeg ttfb" style="width:{((r.json.ttfbMs / maxT) * 100).toFixed(1)}%"></div>
                  <div class="rSeg dl" style="width:{((r.json.downloadMs / maxT) * 100).toFixed(1)}%"></div>
                  <div class="rSeg decJson" style="width:{((r.json.decodeMs / maxT) * 100).toFixed(1)}%"></div>
                </div>
                <span class="rVal mono">
                  <strong>{fmtMs(r.json.totalMs)}</strong> ({fmtBytes(r.json.wireBytes)} / {fmtBytes(r.json.rawBytes)} raw)
                </span>
              </div>
              <div class="rBarRow">
                <span class="rLabel">{r.fastLabel}</span>
                <div class="rTrack">
                  <div class="rSeg ttfb" style="width:{((r.bin.ttfbMs / maxT) * 100).toFixed(1)}%"></div>
                  <div class="rSeg dl" style="width:{((r.bin.downloadMs / maxT) * 100).toFixed(1)}%"></div>
                  <div class="rSeg decWasm" style="width:{((r.bin.decodeMs / maxT) * 100).toFixed(1)}%"></div>
                </div>
                <span class="rVal mono">
                  <strong class="okText">{fmtMs(r.bin.totalMs)}</strong> ({fmtBytes(r.bin.wireBytes)} · {r.bin.cacheBadge})
                </span>
              </div>
            </div>
          </div>
        {/if}
      </section>

      <section class="slotNavigator" aria-label="Slot navigation">
        <div class="slotNavTop">
          <div>
            <div class="atlasTitle">Epoch {explorer.selectedEpoch}</div>
            <div class="atlasSub mono">
              slot {explorer.block.slot} · index {explorer.block.slotIndex} / {explorer.block.slotsInEpoch - 1} · {selectedBlockTxLabel}
              {#if explorer.isLoadingSelection}
                · loading
              {:else if explorer.isUnavailableSelection}
                · {explorer.loadError}
              {/if}
              {#if explorer.chainLoadState === "error"}
                · {explorer.chainLoadError}
              {/if}
            </div>
          </div>

          <div class="readerNav">
            <button class="btn" onclick={() => goPrevBlock(1)} title="Previous block (ArrowLeft)">
              Prev
            </button>
            <button class="btn" onclick={() => goNextBlock(1)} title="Next block (ArrowRight)">
              Next
            </button>
            <button class="btn ghost" onclick={() => goPrevBlock(10)} title="Fast prev (Shift+ArrowLeft)">
              -10
            </button>
            <button class="btn ghost" onclick={() => goNextBlock(10)} title="Fast next (Shift+ArrowRight)">
              +10
            </button>
          </div>
        </div>

        <div class="atlasGrid">
          <div class="atlasStack">
            <div class="atlasPanel fullEpoch">
              <div class="panelHead">
                <span>Overview</span>
                {#if explorer.hasRealHeatmapForEpoch && explorer.epochHeatmap}
                  {@const hmGz = explorer.epochsAtlas.get(explorer.epochHeatmap.epoch)?.heatmapGzBytes}
                  <span class="mono hmMeta">
                    {explorer.epochHeatmap.landedBlocks.toLocaleString("en-US")} blocks · {explorer.epochHeatmap.skippedSlots.toLocaleString("en-US")} skipped · {hmGz ? `${fmtBytes(hmGz)} gz` : fmtBytes(explorer.epochHeatmap.wireBytes)}
                  </span>
                {:else if explorer.heatmapLoading}
                  <span class="mono hmMeta">loading heatmap.bin…</span>
                {:else}
                  <span class="mono hmMeta">no R2 heatmap</span>
                {/if}
              </div>
              <EpochMinimap />
            </div>

            <div class="atlasPanel zoomEpoch">
              <div class="panelHead">
                <span>Zoom</span>
                {#if explorer.hasRealHeatmapForEpoch}
                  <span class="mono hmMeta">1 cell = 1 slot (BHM2)</span>
                {/if}
              </div>
              <EpochView />
            </div>
          </div>

          <div class="atlasPanel blockEpoch">
            <div class="panelHead">
              <span>Block</span>
            </div>
            <BlockCard compact />
          </div>
        </div>
      </section>

      <section class="card">
        <DeepDive />
      </section>
    </main>
  </div>

  <!-- Mobile navigation drawer -->
  {#if mobileNavOpen}
    <button
      class="overlay"
      type="button"
      aria-label="Close navigation"
      onclick={() => (mobileNavOpen = false)}
    ></button>
    <aside class="drawer" aria-label="Mobile navigation">
      <div class="drawerTop">
        <div class="drawerTitle">Navigate</div>
        <button class="iconbtn" onclick={() => (mobileNavOpen = false)}>x</button>
      </div>

      <div class="drawerSection">
        <div class="drawerHeader">
          <div class="drawerH">Epochs</div>
        </div>
        <EpochTimeline />
      </div>
    </aside>
  {/if}
</div>

<style>
  :global(*) {
    box-sizing: border-box;
  }

  .shell {
    --nav-w: 320px;
    min-height: 100vh;
    background: radial-gradient(1200px 600px at 20% -10%, rgba(20, 241, 149, 0.10), transparent 50%),
      radial-gradient(900px 500px at 70% -20%, rgba(153, 69, 255, 0.10), transparent 55%),
      linear-gradient(to bottom, #070a0f, #0b1017);
    color: #e4e4e7;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  }

  /* Topbar */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 20;
    display: flex;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 14px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(10, 14, 19, 0.72);
    backdrop-filter: blur(10px);
  }

  .left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 280px;
  }

  .titleWrap {
    display: grid;
    gap: 4px;
  }

  .title {
    font-size: 16px;
    font-weight: 800;
    letter-spacing: -0.2px;
    background: linear-gradient(135deg, #14f195, #9945ff);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
  }

  .right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex: 1;
    justify-content: flex-end;
    min-width: 320px;
  }

  .jump {
    display: flex;
    gap: 8px;
    align-items: center;
    flex: 1;
    max-width: 520px;
  }

  .jumpInput {
    width: 100%;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: rgba(0, 0, 0, 0.25);
    color: #e4e4e7;
    outline: none;
  }

  .jumpInput:focus {
    border-color: rgba(20, 241, 149, 0.35);
    box-shadow: 0 0 0 3px rgba(20, 241, 149, 0.10);
  }

  .actions {
    display: flex;
    gap: 8px;
    align-items: center;
  }

  .btn {
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: rgba(255, 255, 255, 0.06);
    color: #e4e4e7;
    cursor: pointer;
    font-size: 13px;
    white-space: nowrap;
  }

  .btn:hover {
    border-color: rgba(255, 255, 255, 0.18);
    background: rgba(255, 255, 255, 0.08);
  }

  .btn.ghost {
    background: transparent;
  }

  .iconbtn {
    width: 38px;
    height: 38px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: rgba(255, 255, 255, 0.06);
    color: #e4e4e7;
    cursor: pointer;
  }

  .iconbtn:hover {
    border-color: rgba(255, 255, 255, 0.18);
  }

  /* Main */
  .main {
    height: calc(100vh - 64px);
    display: grid;
    grid-template-columns: var(--nav-w) 1fr;
    gap: 12px;
    padding: 12px;
    transition: grid-template-columns 220ms ease;
  }

  /* Nav rail */
  .nav {
    background: rgba(15, 22, 32, 0.65);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    overflow: hidden;   /* keep rounded corners */
    min-height: 0;      /* critical for grid children */
    display: flex;
    flex-direction: column;
    transition: width 220ms ease;
  }

  /* FIX: scroll happens here, not on the rounded container */
  .navScroll {
    height: 100%;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    -webkit-overflow-scrolling: touch;
  }

  .navSection {
    display: grid;
    grid-template-rows: auto 1fr;
    min-height: 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
  }

  .epochColumn {
    flex: 1;
  }

  .navSection:last-child {
    border-bottom: 0;
  }

  .navHeader {
    padding: 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .navTitle {
    font-size: 13px;
    font-weight: 800;
    color: #fafafa;
    overflow: hidden;
    white-space: nowrap;
    transition: opacity 180ms ease, width 220ms ease;
  }

  .collapseToggle {
    flex: 0 0 auto;
    width: 20px;
    height: 24px;
    display: grid;
    place-items: center;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: rgba(255, 255, 255, 0.05);
    color: #d4d4d8;
    cursor: pointer;
    font-size: 18px;
    line-height: 1;
  }

  .navBody {
    min-height: 0;
    padding: 8px;
  }

  .epochBody {
    height: 100%;
    display: grid;
    grid-template-rows: minmax(0, 1fr);
    padding: 0;
    transition: padding 220ms ease;
  }

  .timelineSlot {
    min-height: 0;
    display: flex;
  }

  .navSection.collapsed .navHeader {
    padding-inline: 5px;
  }

  .navSection.collapsed .navTitle {
    width: 0;
    opacity: 0;
  }

  .navSection.collapsed .collapseToggle {
    width: 20px;
    padding: 0;
  }

  .navSection.collapsed .navBody {
    padding-inline: 2px;
  }

  /* Reader */
  .reader {
    min-height: 0;
    min-width: 0;
    overflow-y: auto;
    display: grid;
    grid-template-rows: auto minmax(390px, auto) minmax(300px, 1fr);
    gap: 10px;
  }

  .slotNavigator {
    min-height: 0;
    position: relative;
    z-index: 6;
    background: rgba(10, 14, 19, 0.72);
    backdrop-filter: blur(10px);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    padding: 10px;
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    gap: 10px;
    overflow: hidden;
  }

  .slotNavTop {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .atlasTitle {
    font-size: 14px;
    font-weight: 900;
  }

  .atlasSub {
    margin-top: 3px;
    color: #9ca3af;
    font-size: 12px;
  }

  .readerNav {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }

  .atlasGrid {
    min-height: 0;
    height: 100%;
    display: grid;
    grid-template-columns: minmax(260px, 0.58fr) minmax(430px, 1.42fr);
    gap: 12px;
    align-items: stretch;
  }

  .atlasPanel {
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    min-height: 0;
  }

  .atlasStack {
    min-width: 0;
    min-height: 0;
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    gap: 10px;
  }

  .fullEpoch,
  .zoomEpoch,
  .blockEpoch {
    min-width: 0;
    padding: 8px;
    display: grid;
    grid-template-rows: auto 1fr;
    gap: 8px;
    overflow: hidden;
  }

  .panelHead {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 10px;
    color: #9ca3af;
    font-size: 11px;
  }

  .panelHead span:first-child {
    color: #f4f4f5;
    font-weight: 800;
  }

  .fullEpoch :global(canvas) {
    width: 100% !important;
    height: auto !important;
    justify-self: center;
    image-rendering: pixelated;
  }

  .fullEpoch :global(canvas) {
    max-width: 220px;
  }

  .blockEpoch :global(canvas) {
    justify-self: center;
  }

  .mono {
    font-family: ui-monospace, "SF Mono", Monaco, "Cascadia Code", monospace;
  }

  .card {
    min-height: 0;
    background: rgba(15, 22, 32, 0.65);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    overflow: hidden;
    padding: 12px;
  }

  /* Mobile drawer */
  .overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.55);
    z-index: 50;
  }

  .drawer {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    width: min(92vw, 520px);
    background: rgba(10, 14, 19, 0.92);
    border-right: 1px solid rgba(255, 255, 255, 0.10);
    z-index: 60;
    padding: 12px;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .drawerTop {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
  }

  .drawerTitle {
    font-size: 14px;
    font-weight: 900;
  }

  .drawerSection {
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 8px;
    padding: 10px;
    background: rgba(15, 22, 32, 0.60);
  }

  .drawerHeader {
    display: grid;
    gap: 4px;
    margin-bottom: 8px;
  }

  .drawerH {
    font-size: 13px;
    font-weight: 800;
  }

  /* Responsive toggles */
  .mobileOnly {
    display: none;
  }

  .desktopOnly {
    display: block;
  }

  @media (max-width: 980px) {
    .topbar {
      align-items: stretch;
      flex-direction: column;
      padding: 10px;
    }

    .left {
      min-width: 0;
      width: 100%;
      align-items: flex-start;
    }

    .titleWrap {
      min-width: 0;
    }

    .main {
      grid-template-columns: 1fr;
      height: auto;
      gap: 8px;
      padding: 8px;
    }

    .reader {
      overflow: visible;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .readerNav {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 6px;
    }

    .readerNav .btn {
      min-width: 0;
      padding: 9px 8px;
      text-align: center;
    }

    .slotNavigator {
      position: sticky;
      top: 0;
      padding: 8px;
      gap: 8px;
      overflow: visible;
    }

    .slotNavTop {
      align-items: stretch;
      flex-direction: column;
      gap: 8px;
    }

    .atlasGrid {
      grid-template-columns: 1fr;
      height: auto;
      gap: 10px;
    }

    .atlasStack {
      grid-template-rows: auto auto;
      gap: 10px;
    }

    .fullEpoch :global(canvas) {
      max-width: min(220px, 100%);
    }

    .card {
      padding: 10px;
    }

    .right {
      min-width: 0;
      flex-wrap: wrap;
      justify-content: flex-start;
      width: 100%;
    }

    .jump {
      max-width: none;
      width: 100%;
    }

    .mobileOnly {
      display: inline-flex;
    }

    .desktopOnly {
      display: none;
    }
  }

  @media (max-width: 560px) {
    .shell {
      min-height: 100dvh;
    }

    .title {
      font-size: 15px;
    }

    .jump {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
    }

    .jumpInput {
      min-width: 0;
      padding: 9px 10px;
      border-radius: 8px;
      font-size: 12px;
    }

    .btn {
      border-radius: 8px;
      font-size: 12px;
    }

    .iconbtn {
      width: 36px;
      height: 36px;
      border-radius: 8px;
    }

    .readerNav {
      grid-template-columns: 1fr 1fr;
    }

    .fullEpoch :global(canvas) {
      max-width: min(220px, 100%);
    }

    .drawer {
      width: 100vw;
      padding: 10px;
    }
  }

  /* Blockzilla Transport & Live Race Strip */
  .navLinks {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-left: 6px;
  }
  .navLink {
    font-size: 12px;
    font-weight: 600;
    color: #9ca3af;
    text-decoration: none;
    padding: 5px 9px;
    border-radius: 7px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(255, 255, 255, 0.03);
  }
  .navLink:hover {
    color: #fff;
    border-color: rgba(20, 241, 149, 0.35);
  }

  .benchBar {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px 10px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(9, 14, 21, 0.85);
    border-radius: 8px;
  }
  .benchRow {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .modeSeg {
    display: inline-flex;
    background: #070b11;
    border: 1px solid rgba(255, 255, 255, 0.1);
    border-radius: 8px;
    padding: 2px;
    gap: 2px;
  }
  .modeBtn {
    border: 1px solid transparent;
    background: transparent;
    color: #9ca3af;
    font-size: 12px;
    font-weight: 700;
    padding: 6px 10px;
    border-radius: 6px;
    cursor: pointer;
    white-space: nowrap;
  }
  .modeBtn.active {
    background: rgba(20, 241, 149, 0.14);
    border-color: rgba(20, 241, 149, 0.42);
    color: #6ee7b7;
  }
  .rpcInput {
    flex: 1;
    min-width: 190px;
    max-width: 310px;
    padding: 7px 10px;
    border-radius: 8px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    background: rgba(0, 0, 0, 0.3);
    color: #e4e4e7;
    font-size: 11.5px;
    outline: none;
  }
  .rpcInput:focus {
    border-color: rgba(56, 189, 248, 0.45);
  }
  .raceBtn {
    padding: 7px 12px;
    font-weight: 700;
    font-size: 12px;
    background: linear-gradient(135deg, #ff5a1f, #d93f0b);
    border-color: rgba(255, 119, 68, 0.6);
    color: #fff;
  }
  .raceBtn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .telemetryPill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    font-size: 11.5px;
    padding: 5px 10px;
    border-radius: 8px;
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.09);
    color: #cbd5e1;
  }
  .tMode {
    font-weight: 700;
    color: #fdba74;
  }
  .tMode.wasm {
    color: #6ee7b7;
  }
  .tSplit {
    color: #94a3b8;
    font-size: 11px;
  }
  .tBadge {
    font-size: 10px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.35);
    color: #7dd3fc;
  }
  .tBadge.ok {
    background: rgba(16, 185, 129, 0.14);
    border-color: rgba(16, 185, 129, 0.4);
    color: #6ee7b7;
  }

  .presetRow {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 11.5px;
  }
  .presetLabel {
    color: #94a3b8;
    font-weight: 600;
  }
  .presetChip {
    border: 1px solid rgba(255, 255, 255, 0.1);
    background: rgba(255, 255, 255, 0.04);
    color: #d4d4d8;
    font-size: 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    padding: 3px 8px;
    border-radius: 6px;
    cursor: pointer;
  }
  .presetChip:hover {
    border-color: rgba(20, 241, 149, 0.35);
    color: #fff;
  }
  .presetChip.active {
    background: rgba(20, 241, 149, 0.14);
    border-color: rgba(20, 241, 149, 0.45);
    color: #6ee7b7;
  }
  .throttleHint {
    margin-left: auto;
    font-size: 11px;
    color: #7dd3fc;
  }

  .raceBanner {
    padding: 9px 11px;
    border-radius: 8px;
    background: rgba(16, 185, 129, 0.07);
    border: 1px solid rgba(16, 185, 129, 0.32);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .raceBanner.err {
    background: rgba(239, 68, 68, 0.09);
    border-color: rgba(239, 68, 68, 0.35);
    color: #fca5a5;
    font-size: 12px;
  }
  .raceHead {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .raceTitle {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    font-size: 12.5px;
  }
  .raceTag {
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.08);
    color: #e2e8f0;
  }
  .raceTag.win {
    background: rgba(16, 185, 129, 0.18);
    border: 1px solid rgba(16, 185, 129, 0.45);
    color: #6ee7b7;
  }
  .raceTag.info {
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.38);
    color: #7dd3fc;
  }
  .closeRace {
    border: 0;
    background: transparent;
    color: #94a3b8;
    font-size: 16px;
    cursor: pointer;
    padding: 0 4px;
  }
  .raceBars {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .rBarRow {
    display: grid;
    grid-template-columns: 185px 1fr auto;
    align-items: center;
    gap: 10px;
    font-size: 11.5px;
  }
  .hmMeta {
    font-size: 10px;
    color: #7dd3fc;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .rLabel {
    color: #cbd5e1;
    font-weight: 600;
    white-space: nowrap;
  }
  .rTrack {
    height: 12px;
    background: rgba(255, 255, 255, 0.06);
    border-radius: 5px;
    overflow: hidden;
    display: flex;
  }
  .rSeg { height: 100%; }
  .rSeg.ttfb { background: #38bdf8; }
  .rSeg.dl { background: #f59e0b; }
  .rSeg.decJson { background: #ff5a1f; }
  .rSeg.decWasm { background: #10b981; }
  .rVal { color: #94a3b8; white-space: nowrap; }
  .okText { color: #6ee7b7; }
</style>
