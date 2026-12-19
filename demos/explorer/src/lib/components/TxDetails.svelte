<script lang="ts">
  import { explorer } from "$lib/stores/explorer.svelte";

  let accountsExpanded = $state(false);
  let logsExpanded = $state(false);
  let expandedInstructions = $state<Record<number, boolean>>({});
  let lastSignature = $state<string | null>(null);

  const tx = $derived(explorer.txDetails);
  const visibleAccounts = $derived(tx ? (accountsExpanded ? tx.accounts : tx.accounts.slice(0, 10)) : []);
  const visibleLogs = $derived(tx ? (logsExpanded ? tx.logs : tx.logs.slice(0, 60)) : []);

  $effect(() => {
    if (tx?.signature !== lastSignature) {
      lastSignature = tx?.signature ?? null;
      accountsExpanded = false;
      logsExpanded = false;
      expandedInstructions = {};
    }
  });

  function fmtMaybe(n: number | null) {
    return n == null ? "n/a" : n.toLocaleString("en-US");
  }

  function short(value: string, head = 14, tail = 8) {
    if (value.length <= head + tail + 3) return value;
    return `${value.slice(0, head)}...${value.slice(-tail)}`;
  }

  function copy(text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
  }

  function toggleInstruction(index: number) {
    expandedInstructions = {
      ...expandedInstructions,
      [index]: !expandedInstructions[index]
    };
  }
</script>

<div class="wrap">
  {#if !tx}
    <div class="empty">
      {#if explorer.isLoadingSelection}
        <div class="emptyTitle">Loading block</div>
        <div class="emptyBody">Transaction accounts and logs will appear when the block payload is ready.</div>
        <div class="skeletonStack" aria-hidden="true">
          <div></div>
          <div></div>
          <div></div>
        </div>
      {:else if explorer.block.txCount === 0}
        <div class="emptyTitle">Empty block</div>
        <div class="emptyBody">This slot has no transactions.</div>
      {:else}
        <div class="emptyTitle">No transaction selected</div>
        <div class="emptyBody">Pick a transaction from the list.</div>
      {/if}
    </div>
  {:else}
    <section class="hero">
      <div class="heroTop">
        <div>
          <div class="eyebrow">Signature #{explorer.activeTxIndex ?? 0}</div>
          <div class="sig mono" title={tx.signature}>{short(tx.signature, 22, 14)}</div>
        </div>

        <div class={["status", tx.status]}>{tx.status}</div>
      </div>

      <div class="heroActions">
        <button class="tinyBtn" onclick={() => copy(tx.signature)}>Copy signature</button>
        {#if explorer.isHotOnlyTxDetails}
          <button
            class="tinyBtn resolveBtn"
            disabled={explorer.resolvingTxPubkeys}
            onclick={() => void explorer.resolveActiveTxPubkeys()}
            title="0-Worker mode shows compact registry IDs (reg#<id>). Click to resolve full Base58 pubkeys via Worker for this tx."
          >
            {explorer.resolvingTxPubkeys ? "Resolving pubkeys…" : "Resolve Full Pubkeys"}
          </button>
          <span class="hotNote">0-Worker hot decode · compact reg# IDs</span>
        {/if}
      </div>
    </section>

    <section class="metrics" aria-label="Transaction summary">
      <div>
        <div class="k">Fee</div>
        <div class="v mono">{fmtMaybe(tx.feeLamports)}</div>
      </div>
      <div>
        <div class="k">CU</div>
        <div class="v mono">{tx.cuUsed.toLocaleString("en-US")}</div>
      </div>
      <div>
        <div class="k">Blockhash</div>
        <div class="v mono" title={explorer.block.blockhash ?? ""}>{explorer.block.blockhash ? short(explorer.block.blockhash, 12, 8) : "n/a"}</div>
      </div>
    </section>

    <section class="section accountsSection">
      <div class="sectionHead">
        <div>
          <div class="st">Accounts</div>
          <div class="sub">{tx.accounts.length} total</div>
        </div>
        {#if tx.accounts.length > 10}
          <button class="tinyBtn" onclick={() => (accountsExpanded = !accountsExpanded)}>
            {accountsExpanded ? "Show less" : `Show all ${tx.accounts.length}`}
          </button>
        {/if}
      </div>

      <div class="accountList">
        {#each visibleAccounts as account, i (`${i}:${account.pubkey}`)}
          <div class="accountRow">
            <div class="badges">
              <span class="badge" data-on={account.signer}>S</span>
              <span class="badge" data-on={account.writable}>W</span>
            </div>
            <div class="account mono" title={account.pubkey}>#{i} {short(account.pubkey, 12, 8)}</div>
            <button class="copyBtn" title="Copy account" onclick={() => copy(account.pubkey)}>Copy</button>
          </div>
        {/each}
      </div>
    </section>

    <section class="section logsSection">
      <div class="sectionHead">
        <div>
          <div class="st">Logs</div>
          <div class="sub">{tx.logs.length} lines</div>
        </div>
        <div class="sectionActions">
          {#if tx.logs.length > 60}
            <button class="tinyBtn" onclick={() => (logsExpanded = !logsExpanded)}>
              {logsExpanded ? "Show less" : "Show all"}
            </button>
          {/if}
          {#if tx.logs.length > 0}
            <button class="copyBtn" onclick={() => copy(tx.logs.join("\n"))}>Copy</button>
          {/if}
        </div>
      </div>

      {#if tx.logs.length === 0}
        <div class="quiet">No logs recorded.</div>
      {:else}
        <pre class="logs mono">{visibleLogs.join("\n")}</pre>
        {#if !logsExpanded && tx.logs.length > visibleLogs.length}
          <div class="moreText">{tx.logs.length - visibleLogs.length} more lines hidden</div>
        {/if}
      {/if}
    </section>

    <section class="section">
      <div class="sectionHead">
        <div>
          <div class="st">Instructions</div>
          <div class="sub">{tx.instructions.length} outer, {tx.innerInstructions.length} inner</div>
        </div>
      </div>

      {#if tx.instructions.length === 0}
        <div class="quiet">No outer instructions.</div>
      {:else}
        <div class="ixList">
          {#each tx.instructions as ix, i (i)}
            <article class="ix">
              <div class="ixTop">
                <div>
                  <div class="ixTitle">{ix.program}</div>
                  <div class="sub">{ix.name} · {ix.accounts.length} accounts</div>
                </div>
                <div class="ixActions">
                  {#if ix.data}
                    <button class="tinyBtn" onclick={() => toggleInstruction(i)}>
                      {expandedInstructions[i] ? "Collapse" : "Data"}
                    </button>
                    <button class="copyBtn" onclick={() => copy(ix.data)}>Copy</button>
                  {/if}
                </div>
              </div>

              {#if ix.accounts.length > 0}
                <div class="accountChips">
                  {#each ix.accounts.slice(0, 6) as account, accountIndex (`${i}:${accountIndex}:${account}`)}
                    <span class="accountChip mono" title={account}>{short(account, 6, 4)}</span>
                  {/each}
                  {#if ix.accounts.length > 6}
                    <span class="moreChip">+{ix.accounts.length - 6}</span>
                  {/if}
                </div>
              {/if}

              {#if ix.data}
                <pre class={["codebox", { expanded: expandedInstructions[i] }]}>{expandedInstructions[i] ? ix.data : short(ix.data, 80, 32)}</pre>
              {/if}
            </article>
          {/each}
        </div>
      {/if}
    </section>

    {#if tx.innerInstructions.length > 0}
      <section class="section">
        <div class="sectionHead">
          <div>
            <div class="st">Inner instructions</div>
            <div class="sub">{tx.innerInstructions.length} calls</div>
          </div>
        </div>
        <div class="innerList">
          {#each tx.innerInstructions as ii, i (i)}
            <div class="innerRow" style="--depth:{ii.depth}">
              <span class="mono">#{i}</span>
              <span>{ii.program}</span>
              <span class="sub">{ii.name}</span>
            </div>
          {/each}
        </div>
      </section>
    {/if}

  {/if}
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  }

  .empty,
  .hero,
  .metrics,
  .section {
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: #0b1119;
  }

  .empty {
    padding: 14px;
  }

  .emptyTitle {
    font-weight: 800;
    margin-bottom: 6px;
  }

  .emptyBody {
    font-size: 13px;
    color: #a1a1aa;
  }

  .skeletonStack {
    margin-top: 12px;
    display: grid;
    gap: 8px;
  }

  .skeletonStack div {
    height: 36px;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: linear-gradient(90deg, rgba(255, 255, 255, 0.035), rgba(20, 241, 149, 0.08), rgba(255, 255, 255, 0.035));
    background-size: 220% 100%;
    animation: shimmer 1.2s ease-in-out infinite;
  }

  .hero {
    padding: 14px;
    display: grid;
    gap: 10px;
  }

  .heroTop,
  .sectionHead,
  .ixTop {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .eyebrow,
  .k,
  .sub {
    font-size: 11px;
    color: #9ca3af;
  }

  .sig {
    margin-top: 3px;
    font-size: 15px;
    color: #f4f4f5;
    word-break: break-all;
  }

  .status {
    flex: 0 0 auto;
    padding: 5px 8px;
    border: 1px solid rgba(255, 255, 255, 0.12);
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .status.success {
    color: #14f195;
    border-color: rgba(20, 241, 149, 0.22);
    background: rgba(20, 241, 149, 0.08);
  }

  .status.fail {
    color: #ff8a8a;
    border-color: rgba(255, 138, 138, 0.22);
    background: rgba(255, 138, 138, 0.08);
  }

  .status.unknown {
    color: #facc15;
    border-color: rgba(250, 204, 21, 0.22);
    background: rgba(250, 204, 21, 0.08);
  }

  .heroActions,
  .sectionActions,
  .ixActions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }

  .metrics {
    order: 2;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 1px;
    overflow: hidden;
  }

  .hero {
    order: 1;
  }

  .logsSection {
    order: 3;
  }

  .accountsSection {
    order: 4;
  }

  .section:not(.logsSection):not(.accountsSection) {
    order: 5;
  }

  .metrics > div {
    padding: 10px;
    background: rgba(255, 255, 255, 0.02);
  }

  .v {
    margin-top: 3px;
    font-size: 13px;
  }

  .section {
    padding: 12px;
    display: grid;
    gap: 10px;
  }

  .st {
    font-weight: 800;
    font-size: 13px;
  }

  .tinyBtn,
  .copyBtn {
    border: 1px solid rgba(255, 255, 255, 0.10);
    background: rgba(255, 255, 255, 0.05);
    color: #e4e4e7;
    cursor: pointer;
    font-size: 12px;
    padding: 6px 8px;
  }

  .copyBtn {
    color: #a1a1aa;
    background: transparent;
  }

  .tinyBtn:hover,
  .copyBtn:hover {
    border-color: rgba(255, 255, 255, 0.20);
    color: #f4f4f5;
  }

  .resolveBtn {
    border-color: rgba(20, 241, 149, 0.35);
    background: rgba(20, 241, 149, 0.12);
    color: #14f195;
    font-weight: 700;
  }

  .resolveBtn:hover:not(:disabled) {
    border-color: rgba(20, 241, 149, 0.6);
    background: rgba(20, 241, 149, 0.2);
    color: #5efac0;
  }

  .resolveBtn:disabled {
    opacity: 0.6;
    cursor: wait;
  }

  .hotNote {
    align-self: center;
    font-size: 11px;
    color: #9ca3af;
  }

  .accountList,
  .ixList,
  .innerList {
    display: grid;
    gap: 6px;
  }

  .accountRow {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 8px;
    min-width: 0;
    padding: 8px;
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid rgba(255, 255, 255, 0.05);
  }

  .badges {
    display: flex;
    gap: 4px;
  }

  .badge {
    width: 20px;
    height: 20px;
    display: inline-grid;
    place-items: center;
    font-size: 10px;
    color: #71717a;
    border: 1px solid rgba(255, 255, 255, 0.08);
  }

  .badge[data-on="true"] {
    color: #14f195;
    border-color: rgba(20, 241, 149, 0.20);
    background: rgba(20, 241, 149, 0.07);
  }

  .account {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
  }

  .ix {
    padding: 10px;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(255, 255, 255, 0.025);
    display: grid;
    gap: 8px;
  }

  .ixTitle {
    font-weight: 800;
    font-size: 13px;
  }

  .accountChips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .accountChip,
  .moreChip {
    padding: 4px 6px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: rgba(0, 0, 0, 0.18);
    font-size: 11px;
    color: #cbd5e1;
  }

  .moreChip {
    color: #9ca3af;
  }

  .codebox,
  .logs {
    margin: 0;
    padding: 10px;
    max-width: 100%;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: #070a0f;
    color: #d4d4d8;
    font-size: 11px;
    line-height: 1.55;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-all;
    overflow: auto;
  }

  .codebox:not(.expanded) {
    max-height: 72px;
  }

  .codebox.expanded {
    max-height: 260px;
  }

  .logs {
    max-height: 150px;
  }

  .innerRow {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    gap: 8px;
    padding: 7px 8px;
    padding-left: calc(8px + var(--depth) * 8px);
    background: rgba(255, 255, 255, 0.025);
    border: 1px solid rgba(255, 255, 255, 0.05);
    font-size: 12px;
  }

  .quiet,
  .moreText {
    font-size: 12px;
    color: #9ca3af;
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

  @media (max-width: 720px) {
    .metrics {
      grid-template-columns: 1fr 1fr;
    }

    .heroTop,
    .sectionHead,
    .ixTop {
      align-items: stretch;
      flex-direction: column;
    }

    .accountRow {
      grid-template-columns: auto minmax(0, 1fr);
    }

    .accountRow .copyBtn {
      grid-column: 1 / -1;
      justify-self: start;
    }

    .innerRow {
      grid-template-columns: auto minmax(0, 1fr);
    }
  }
</style>
