<script lang="ts">
  import { explorer } from "$lib/stores/explorer.svelte";

  const MAX_SHOW = 240;

  let query = $state("");

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const indexQuery = q.startsWith("#") ? q.slice(1) : q;
    const items = explorer.block.signatures.map((sig, index) => ({
      sig,
      index,
      cu: explorer.block.txCuUsed[index] ?? 0
    }));

    if (!q) return items;
    return items.filter((item) => item.sig.toLowerCase().includes(q) || String(item.index) === indexQuery);
  });

  const visible = $derived(filtered.slice(0, MAX_SHOW));

  function pick(i: number) {
    explorer.selectTx(i);
  }

  function short(value: string) {
    if (value.length <= 26) return value;
    return `${value.slice(0, 12)}...${value.slice(-10)}`;
  }
</script>

<div class="wrap">
  <input
    class="search"
    placeholder="Find signature or #index"
    bind:value={query}
    aria-label="Find transaction"
  />

  <div class="list">
    {#if explorer.isLoadingSelection}
      <div class="skeletonList" aria-hidden="true">
        {#each Array(8) as _}
          <div class="skeletonRow">
            <span></span>
            <strong></strong>
          </div>
        {/each}
      </div>
    {:else if explorer.block.signatures.length === 0}
      <div class="empty">Empty block</div>
    {:else if filtered.length === 0}
      <div class="empty">No matching transactions</div>
    {:else}
      {#each visible as item (item.index)}
        <button
          class={["row", { sel: explorer.activeTxIndex === item.index }]}
          onclick={() => pick(item.index)}
          title={item.sig}
        >
          <div class="sig mono">{short(item.sig)}</div>
          <span class="idx mono">#{item.index}</span>
          <span class="cu mono">{item.cu.toLocaleString("en-US")} CU</span>
        </button>
      {/each}

      {#if filtered.length > MAX_SHOW}
        <div class="more">Showing {MAX_SHOW} of {filtered.length.toLocaleString("en-US")}</div>
      {/if}
    {/if}
  </div>
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  .more,
  .empty {
    font-size: 12px;
    color: #9ca3af;
  }

  .search {
    width: 100%;
    min-height: 36px;
    padding: 8px 10px;
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: #0b1119;
    color: #e4e4e7;
    outline: none;
  }

  .search:focus {
    border-color: rgba(20, 241, 149, 0.30);
  }

  .list {
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
    max-height: 640px;
    overflow: auto;
    padding: 6px;
  }

  .empty,
  .more {
    padding: 8px;
  }

  .skeletonList {
    display: grid;
    gap: 5px;
  }

  .skeletonRow {
    display: grid;
    gap: 8px;
    padding: 9px;
    border: 1px solid rgba(255, 255, 255, 0.05);
    background: rgba(255, 255, 255, 0.025);
  }

  .skeletonRow span,
  .skeletonRow strong {
    display: block;
    height: 11px;
    background: linear-gradient(90deg, rgba(255, 255, 255, 0.035), rgba(153, 69, 255, 0.10), rgba(255, 255, 255, 0.035));
    background-size: 220% 100%;
    animation: shimmer 1.2s ease-in-out infinite;
  }

  .skeletonRow span {
    width: 44%;
  }

  .skeletonRow strong {
    width: 74%;
  }

  .row {
    width: 100%;
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    text-align: left;
    cursor: pointer;
    padding: 8px;
    border: 1px solid transparent;
    background: transparent;
    color: #ddd;
    margin-bottom: 5px;
  }

  .row:hover {
    background: rgba(255, 255, 255, 0.04);
  }

  .row.sel {
    background: rgba(20, 241, 149, 0.08);
    border-color: rgba(20, 241, 149, 0.22);
  }

  .idx {
    grid-column: 1;
    grid-row: 1;
    font-size: 12px;
    color: #f4f4f5;
  }

  .cu {
    grid-column: 3;
    grid-row: 1;
    font-size: 11px;
    color: #9ca3af;
    white-space: nowrap;
  }

  .sig {
    grid-column: 2;
    grid-row: 1;
    font-size: 12px;
    color: #a1a1aa;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  }

  @keyframes shimmer {
    0% {
      background-position: 100% 0;
      opacity: 0.56;
    }

    50% {
      opacity: 0.95;
    }

    100% {
      background-position: -100% 0;
      opacity: 0.56;
    }
  }

  @media (max-width: 980px) {
    .list {
      max-height: 280px;
    }
  }
</style>
