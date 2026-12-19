<script lang="ts">
  import { explorer } from "$lib/stores/explorer.svelte";
  import TxList from "$lib/components/TxList.svelte";
  import TxDetails from "$lib/components/TxDetails.svelte";

  const txCountLabel = $derived(
    explorer.isLoadingSelection ? "loading tx" : `${explorer.block.txCount.toLocaleString("en-US")} tx`
  );
  const selectedLabel = $derived(explorer.activeTxIndex == null ? "none selected" : `selected #${explorer.activeTxIndex}`);
</script>

<div class="wrap">
  <div class="head">
    <div>
      <div class="title">Signature detail</div>
      <div class="hint">{txCountLabel} · {selectedLabel} · {explorer.source}</div>
    </div>
  </div>

  {#if !explorer.hasDataForSelection}
    <div class="empty">
      <div class="emptyTitle">No data yet</div>
      <div class="emptyBody">This slot is outside the currently loaded chain context.</div>
    </div>
  {:else}
    <div class="workspace">
      <aside class="signatures" aria-label="Block signatures">
        <div class="paneHead">
          <div class="paneTitle">Signatures</div>
          <div class="paneMeta">{txCountLabel}</div>
        </div>
        <TxList />
      </aside>

      <section class="details" aria-label="Signature details">
        <TxDetails />
      </section>
    </div>
  {/if}
</div>

<style>
  .wrap {
    height: 100%;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }

  .head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .title {
    font-weight: 800;
    font-size: 15px;
  }

  .hint {
    font-size: 11px;
    color: #9ca3af;
  }

  .empty {
    padding: 12px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
  }

  .emptyTitle {
    font-weight: 800;
    margin-bottom: 6px;
  }

  .emptyBody {
    font-size: 12px;
    color: #9ca3af;
  }

  .workspace {
    --pane-height: clamp(260px, 34vh, 540px);
    display: grid;
    grid-template-columns: minmax(290px, 360px) minmax(0, 1fr);
    gap: 12px;
    align-items: start;
    min-width: 0;
    min-height: 0;
  }

  .details {
    min-width: 0;
    max-height: var(--pane-height);
    overflow: auto;
    padding-right: 2px;
  }

  .signatures {
    min-width: 0;
    display: grid;
    gap: 8px;
  }

  .paneHead {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 10px;
  }

  .paneTitle {
    font-size: 13px;
    font-weight: 800;
  }

  .paneMeta {
    color: #9ca3af;
    font-size: 11px;
  }

  .signatures :global(.list) {
    max-height: var(--pane-height);
  }

  @media (max-width: 980px) {
    .workspace {
      grid-template-columns: 1fr;
    }

    .signatures :global(.list) {
      max-height: 280px;
    }
  }

  @media (max-width: 720px) {
    .head {
      flex-direction: column;
    }
  }
</style>
