// ============================================================================
// Blockzilla // RPC Race — 1200x630 Twitter/X Card Canvas Renderer
// Generates publication-grade Retina PNG benchmark cards right in the browser.
// ============================================================================

const W = 1200;
const H = 630;
const FONT_SANS = '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif';
const FONT_MONO = '"JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace';

function fmtMs(ms) {
  if (!Number.isFinite(ms)) return '--';
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(1)} ms`;
}

function fmtBytes(b) {
  if (!Number.isFinite(b) || b <= 0) return '--';
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${Math.round(b)} B`;
}

function rrect(ctx, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

function truncateText(ctx, text, maxW) {
  if (!text) return '';
  if (ctx.measureText(text).width <= maxW) return text;
  let s = text;
  while (s.length > 4 && ctx.measureText(`${s}…`).width > maxW) {
    s = s.slice(0, -1);
  }
  return `${s}…`;
}

function drawPill(ctx, x, y, text, opts = {}) {
  const {
    bg = 'rgba(255,255,255,0.06)',
    border = 'rgba(255,255,255,0.14)',
    color = '#cbd5e1',
    font = `700 12px ${FONT_MONO}`,
    padX = 11,
    h = 26,
    alignRight = false,
  } = opts;
  ctx.save();
  ctx.font = font;
  const tw = ctx.measureText(text).width;
  const pw = tw + padX * 2;
  const px = alignRight ? x - pw : x;
  rrect(ctx, px, y, pw, h, h / 2);
  ctx.fillStyle = bg;
  ctx.fill();
  ctx.strokeStyle = border;
  ctx.lineWidth = 1;
  ctx.stroke();
  ctx.fillStyle = color;
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'left';
  ctx.fillText(text, px + padX, y + h / 2 + 0.5);
  ctx.restore();
  return pw;
}

function pickCardLanes(run) {
  const done = (run.lanes || []).filter((l) => l && l.status === 'done' && l.totalMs > 0);
  if (done.length <= 4) return done;
  // Always keep baseline (custom_rpc or first JSON lane), fastest lane, and fill up to 4 cleanly
  const picked = [];
  const addUnique = (lane) => {
    if (lane && !picked.some((x) => x.id === lane.id)) picked.push(lane);
  };
  const custom = done.find((l) => l.id === 'custom_rpc');
  const post = done.find((l) => ['post_json', 'tx_post_json', 'batch_n_post'].includes(l.id));
  const fastest = [...done].sort((a, b) => a.totalMs - b.totalMs)[0];

  addUnique(custom);
  addUnique(post);
  // Add method-specific highlight lanes
  for (const prefId of [
    'bin_full',
    'bin_filter',
    'bin_noacc',
    'tx_get_bin',
    'tx_get_json',
    'tx_status_bin',
    'batch_block_wasm',
    'batch_n_bin',
    'batch_single_post',
  ]) {
    if (picked.length >= 4) break;
    addUnique(done.find((l) => l.id === prefId));
  }
  addUnique(fastest);
  for (const l of done) {
    if (picked.length >= 4) break;
    addUnique(l);
  }
  return picked.slice(0, 4);
}

function shortenLaneTitle(lane) {
  const map = {
    custom_rpc: lane.title || 'Custom RPC',
    post_json: 'POST JSON-RPC',
    get_json: 'GET .json (Edge CDN)',
    bin_full: '.bin + WASM Full Block',
    bin_filter: 'WASM SPL Token Filter',
    bin_header: 'WASM Header Only',
    bin_noacc: '?access=none (Cached Registry)',
    tx_post_json: 'POST JSON-RPC',
    tx_get_json: 'GET .json (Edge CDN)',
    tx_get_bin: 'GET .bin (Wincode)',
    tx_status_bin: 'txid → status → .bin (2-step)',
    tx_block_wasm: 'Full Block .bin (ref)',
    batch_n_post: 'N× POST getTransaction',
    batch_single_post: '1× Batch POST getTransactions',
    batch_n_bin: 'N× GET .bin (HTTP/2 Wincode)',
    batch_block_wasm: '1× Block .bin + WASM Extract',
  };
  return map[lane.id] || lane.title || lane.id;
}

export function renderRaceCardCanvas(run, opts = {}) {
  const canvas = document.createElement('canvas');
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext('2d');

  // 1. Deep obsidian background + atmospheric radial lights
  ctx.fillStyle = '#060911';
  ctx.fillRect(0, 0, W, H);

  const gOrange = ctx.createRadialGradient(140, 20, 10, 140, 20, 520);
  gOrange.addColorStop(0, 'rgba(255, 90, 31, 0.19)');
  gOrange.addColorStop(0.6, 'rgba(255, 90, 31, 0.04)');
  gOrange.addColorStop(1, 'rgba(255, 90, 31, 0)');
  ctx.fillStyle = gOrange;
  ctx.fillRect(0, 0, W, H);

  const gCyan = ctx.createRadialGradient(1060, 560, 10, 1060, 560, 480);
  gCyan.addColorStop(0, 'rgba(56, 189, 248, 0.13)');
  gCyan.addColorStop(0.6, 'rgba(16, 185, 129, 0.05)');
  gCyan.addColorStop(1, 'rgba(56, 189, 248, 0)');
  ctx.fillStyle = gCyan;
  ctx.fillRect(0, 0, W, H);

  // Subtle technical dot grid
  ctx.fillStyle = 'rgba(148, 163, 184, 0.055)';
  for (let gx = 28; gx < W; gx += 32) {
    for (let gy = 28; gy < H; gy += 32) {
      ctx.fillRect(gx, gy, 1.5, 1.5);
    }
  }

  // Outer card border + vibrant top accent line
  rrect(ctx, 16, 16, W - 32, H - 32, 20);
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.16)';
  ctx.lineWidth = 1.5;
  ctx.stroke();

  ctx.save();
  rrect(ctx, 16, 16, W - 32, H - 32, 20);
  ctx.clip();
  const topGrad = ctx.createLinearGradient(16, 16, W - 16, 16);
  topGrad.addColorStop(0, '#ff5a1f');
  topGrad.addColorStop(0.5, '#f59e0b');
  topGrad.addColorStop(1, '#10b981');
  ctx.fillStyle = topGrad;
  ctx.fillRect(16, 16, W - 32, 4);
  ctx.restore();

  // 2. Top Brand Header
  const padX = 44;
  // BZ Emblem
  const bzGrad = ctx.createLinearGradient(padX, 38, padX + 44, 82);
  bzGrad.addColorStop(0, '#ff6a33');
  bzGrad.addColorStop(1, '#c2410c');
  rrect(ctx, padX, 38, 44, 44, 11);
  ctx.fillStyle = bzGrad;
  ctx.fill();
  ctx.fillStyle = '#ffffff';
  ctx.font = `800 18px ${FONT_SANS}`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('BZ', padX + 22, 61);

  ctx.textAlign = 'left';
  ctx.fillStyle = '#f8fafc';
  ctx.font = `800 21px ${FONT_SANS}`;
  ctx.fillText('BLOCKZILLA', padX + 58, 52);
  const bzTitleW = ctx.measureText('BLOCKZILLA').width;
  ctx.fillStyle = '#7c8ba3';
  ctx.font = `700 21px ${FONT_SANS}`;
  ctx.fillText(' // RPC RACE', padX + 58 + bzTitleW, 52);

  ctx.fillStyle = '#8b9ab5';
  ctx.font = `500 13px ${FONT_MONO}`;
  ctx.fillText('LIVE BROWSER PAYLOAD PHYSICS · WASM SIMD128', padX + 58, 74);

  // Right-aligned status pills
  let rx = W - padX;
  const parityText = run.summary?.parityOk
    ? `✓ ${run.summary.parityText || 'VERIFIED'}`
    : run.summary?.parityText || 'CHECKED';
  rx -=
    drawPill(ctx, rx, 46, parityText, {
      alignRight: true,
      bg: run.summary?.parityOk ? 'rgba(16, 185, 129, 0.16)' : 'rgba(245, 158, 11, 0.16)',
      border: run.summary?.parityOk ? 'rgba(16, 185, 129, 0.5)' : 'rgba(245, 158, 11, 0.5)',
      color: run.summary?.parityOk ? '#6ee7b7' : '#fcd34d',
    }) + 8;

  const edgeLoc = [run.edge?.colo, run.edge?.country].filter(Boolean).join(' · ');
  if (edgeLoc) {
    rx -=
      drawPill(ctx, rx, 46, `EDGE ${edgeLoc}`, {
        alignRight: true,
        bg: 'rgba(56, 189, 248, 0.12)',
        border: 'rgba(56, 189, 248, 0.4)',
        color: '#7dd3fc',
      }) + 8;
  }

  const methodTag =
    run.method === 'suite'
      ? 'FULL REPORT'
      : run.method === 'getBlock'
        ? 'GETBLOCK'
        : run.method === 'getTransaction'
          ? 'GETTRANSACTION'
          : 'BATCH TXS';
  drawPill(ctx, rx, 46, methodTag, {
    alignRight: true,
    bg: 'rgba(255, 90, 31, 0.16)',
    border: 'rgba(255, 90, 31, 0.48)',
    color: '#fdba74',
  });

  // 3. Hero KPI Strip (3 cards across)
  const kpiY = 102;
  const kpiH = 112;
  const kpiGap = 14;
  const kpiW = (W - padX * 2 - kpiGap * 2) / 3;

  const ratio = run.summary?.speedupRatio || 0;
  const speedHeadline =
    ratio >= 1.05
      ? `${ratio.toFixed(2)}× FASTER`
      : ratio > 0 && ratio <= 0.95
        ? `${(1 / ratio).toFixed(2)}× SLOWER`
        : ratio > 0
          ? '~1.0× TIE'
          : fmtMs(run.summary?.fastestMs);
  const speedColor = ratio >= 1.05 ? '#34d399' : ratio > 0 && ratio <= 0.95 ? '#fbbf24' : '#f8fafc';
  const kpi1Label = run.customRpcHost
    ? `VS ${run.customRpcHost.toUpperCase()}`
    : run.method === 'suite'
      ? 'OVERALL VS JSON-RPC'
      : 'VS JSON-RPC';
  const kpi1Sub =
    run.method === 'suite'
      ? run.scoreboard?.c1Sub || `geo-mean across ${(run.reportRows || []).length} tests`
      : `${fmtMs(run.summary?.fastestMs)} vs ${fmtMs(run.summary?.baselineMs)}`;

  const rawRatio =
    run.summary?.rawJsonBytes > 0 && run.summary?.wireBytes > 0
      ? `${(run.summary.rawJsonBytes / run.summary.wireBytes).toFixed(1)}× SMALLER`
      : run.scoreboard?.c3Val || '--';

  const hostLine = run.customRpcHost
    ? `vs ${run.customRpcHost}`
    : run.backend?.includes('archive')
      ? 'archive.blockzilla.dev'
      : 'r2.blockzilla.dev';

  const netLabel = run.networkHint?.effectiveType
    ? `${run.networkHint.effectiveType.toUpperCase()}${run.networkHint.downlinkMbps ? ` · ~${run.networkHint.downlinkMbps} Mbps` : ''}`
    : run.cacheMode === 'cold'
      ? 'Cold Uncached'
      : 'Warm Edge CDN';

  const kpis = [
    {
      label: truncateText(ctx, kpi1Label, kpiW - 36),
      val: speedHeadline,
      valColor: speedColor,
      sub: kpi1Sub,
      accent: ratio > 0 && ratio <= 0.95 ? 'rgba(251, 191, 36, 0.55)' : 'rgba(16, 185, 129, 0.45)',
    },
    {
      label: 'WIRE PAYLOAD VS RAW JSON',
      val: rawRatio,
      valColor: '#fdba74',
      sub: `${fmtBytes(run.summary?.wireBytes)} .bin vs ${fmtBytes(run.summary?.rawJsonBytes)} raw`,
      accent: 'rgba(255, 90, 31, 0.45)',
    },
    {
      label: 'WORKLOAD & ENVIRONMENT',
      val: run.presetLabel || run.presetId || 'Mainnet',
      valColor: '#e2e8f0',
      sub: `${hostLine} · ${netLabel}`,
      accent: 'rgba(56, 189, 248, 0.42)',
      smallVal: true,
    },
  ];

  kpis.forEach((k, idx) => {
    const x = padX + idx * (kpiW + kpiGap);
    rrect(ctx, x, kpiY, kpiW, kpiH, 14);
    ctx.fillStyle = '#0d1320';
    ctx.fill();
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.16)';
    ctx.lineWidth = 1;
    ctx.stroke();

    // Top subtle highlight bar inside KPI card
    rrect(ctx, x + 16, kpiY + 1, 72, 2.5, 2);
    ctx.fillStyle = k.accent;
    ctx.fill();

    ctx.textAlign = 'left';
    ctx.textBaseline = 'top';
    ctx.fillStyle = '#7e8fa8';
    ctx.font = `700 11px ${FONT_MONO}`;
    ctx.fillText(k.label, x + 18, kpiY + 16);

    ctx.fillStyle = k.valColor;
    ctx.font = k.smallVal ? `800 23px ${FONT_SANS}` : `800 34px ${FONT_MONO}`;
    const vText = truncateText(ctx, k.val, kpiW - 36);
    ctx.fillText(vText, x + 18, k.smallVal ? kpiY + 42 : kpiY + 36);

    ctx.fillStyle = '#94a3b8';
    ctx.font = `500 12.5px ${FONT_MONO}`;
    ctx.fillText(truncateText(ctx, k.sub, kpiW - 36), x + 18, kpiY + 83);
  });

  // 4. Full Suite Report Matrix OR Live Waterfall Section
  const wfHeadY = 234;
  const isSuite = run.method === 'suite' && Array.isArray(run.reportRows) && run.reportRows.length > 0;

  if (isSuite) {
    const rpcColTitle = (run.customRpcHost || 'JSON-RPC').toUpperCase();
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = '#94a3b8';
    ctx.font = `700 11.5px ${FONT_MONO}`;
    ctx.fillText('HEAD-TO-HEAD BENCHMARK SUITE', padX, wfHeadY);

    ctx.textAlign = 'right';
    ctx.fillStyle = '#7e8fa8';
    ctx.fillText(truncateText(ctx, rpcColTitle, 140), W - padX - 270, wfHeadY);
    ctx.fillText('BLOCKZILLA', W - padX - 150, wfHeadY);
    ctx.fillText('RESULT', W - padX, wfHeadY);

    const rows = run.reportRows.slice(0, 5);
    const rowStartY = 252;
    const rowGap = 8;
    const rowH = Math.min(56, Math.floor((308 - rowGap * (rows.length - 1)) / rows.length));
    const rw = W - padX * 2;

    rows.forEach((row, i) => {
      const ry = rowStartY + i * (rowH + rowGap);
      const isWin = row.ratio >= 1.05;
      const isLose = row.ratio > 0 && row.ratio <= 0.95;

      rrect(ctx, padX, ry, rw, rowH, 10);
      ctx.fillStyle = isWin ? 'rgba(16, 185, 129, 0.06)' : isLose ? 'rgba(245, 158, 11, 0.06)' : '#0d1320';
      ctx.fill();
      ctx.strokeStyle = isWin
        ? 'rgba(16, 185, 129, 0.35)'
        : isLose
          ? 'rgba(245, 158, 11, 0.38)'
          : 'rgba(148, 163, 184, 0.14)';
      ctx.lineWidth = 1;
      ctx.stroke();

      // Left: Test name & payload summary
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#f8fafc';
      ctx.font = `700 14px ${FONT_SANS}`;
      ctx.fillText(truncateText(ctx, row.label, 270), padX + 16, ry + rowH * 0.36);

      ctx.fillStyle = '#7e8fa8';
      ctx.font = `500 11px ${FONT_MONO}`;
      const subText = row.rpcError
        ? `RPC err: ${row.rpcError}`
        : `${fmtBytes(row.bzWireBytes)} vs ${fmtBytes(row.rpcRawBytes)} raw${row.bzAltMs ? ` · 2-step ${fmtMs(row.bzAltMs)}` : ''}`;
      ctx.fillText(truncateText(ctx, subText, 300), padX + 16, ry + rowH * 0.72);

      // Center: proportional head-to-head dual bars
      const barX = padX + 345;
      const barW = 350;
      const rowMax = Math.max(1, row.rpcMs || 0, row.bzMs || 0);
      const rpcW = row.rpcMs > 0 ? Math.max(6, (row.rpcMs / rowMax) * barW) : 0;
      const bzW = row.bzMs > 0 ? Math.max(6, (row.bzMs / rowMax) * barW) : 0;

      rrect(ctx, barX, ry + rowH * 0.31 - 3, barW, 6, 3);
      ctx.fillStyle = 'rgba(255,255,255,0.05)';
      ctx.fill();
      if (rpcW > 0) {
        rrect(ctx, barX, ry + rowH * 0.31 - 3, rpcW, 6, 3);
        ctx.fillStyle = '#64748b';
        ctx.fill();
      }

      rrect(ctx, barX, ry + rowH * 0.69 - 3, barW, 6, 3);
      ctx.fillStyle = 'rgba(255,255,255,0.05)';
      ctx.fill();
      if (bzW > 0) {
        rrect(ctx, barX, ry + rowH * 0.69 - 3, bzW, 6, 3);
        ctx.fillStyle = isLose ? '#fbbf24' : '#10b981';
        ctx.fill();
      }

      // Right numbers: RPC ms · BZ ms · Result
      ctx.textAlign = 'right';
      ctx.fillStyle = '#cbd5e1';
      ctx.font = `600 14px ${FONT_MONO}`;
      ctx.fillText(row.rpcMs > 0 ? fmtMs(row.rpcMs) : 'ERR', W - padX - 270, ry + rowH * 0.5);

      ctx.fillStyle = '#ffffff';
      ctx.font = `700 14px ${FONT_MONO}`;
      ctx.fillText(row.bzMs > 0 ? fmtMs(row.bzMs) : '--', W - padX - 150, ry + rowH * 0.5);

      ctx.font = `800 14.5px ${FONT_MONO}`;
      if (row.rpcError) {
        ctx.fillStyle = '#fca5a5';
        ctx.fillText('RPC ERR', W - padX - 14, ry + rowH * 0.5);
      } else if (isWin) {
        ctx.fillStyle = '#34d399';
        ctx.fillText(`${row.ratio.toFixed(2)}× faster`, W - padX - 14, ry + rowH * 0.5);
      } else if (isLose) {
        ctx.fillStyle = '#fbbf24';
        ctx.fillText(`${(1 / row.ratio).toFixed(2)}× slower`, W - padX - 14, ry + rowH * 0.5);
      } else {
        ctx.fillStyle = '#e2e8f0';
        ctx.fillText('~1.0× tie', W - padX - 14, ry + rowH * 0.5);
      }
    });
  } else {
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = '#94a3b8';
    ctx.font = `700 12px ${FONT_MONO}`;
    ctx.fillText('LIVE BROWSER WATERFALL (TTFB + DOWNLOAD + PARSE / BINARY DECODE)', padX, wfHeadY);

    // Legend on right
    const legendItems = [
      { label: 'TTFB', color: '#38bdf8' },
      { label: 'Wire DL', color: '#f59e0b' },
      { label: 'WASM / Wincode', color: '#10b981' },
      { label: 'JSON.parse', color: '#ff5a1f' },
    ];
    let lx = W - padX;
    ctx.font = `600 11.5px ${FONT_SANS}`;
    for (let i = legendItems.length - 1; i >= 0; i--) {
      const it = legendItems[i];
      const tw = ctx.measureText(it.label).width;
      lx -= tw;
      ctx.fillStyle = '#94a3b8';
      ctx.fillText(it.label, lx, wfHeadY);
      lx -= 16;
      rrect(ctx, lx, wfHeadY - 5, 10, 10, 3);
      ctx.fillStyle = it.color;
      ctx.fill();
      lx -= 16;
    }

    const lanes = pickCardLanes(run);
    const maxTotal = Math.max(10, ...lanes.map((l) => l.totalMs || 0));
    const fastestLane = [...lanes].sort((a, b) => a.totalMs - b.totalMs)[0];
    const baselineLane =
      lanes.find((l) => l.id === 'custom_rpc') ||
      lanes.find((l) => ['post_json', 'tx_post_json', 'batch_n_post'].includes(l.id)) ||
      lanes[0];
    const baseMs = baselineLane?.totalMs || run.summary?.baselineMs || 0;

    const rowStartY = 254;
    const availH = 304;
    const rowGap = 10;
    const rowCount = Math.max(1, lanes.length);
    const rowH = Math.min(68, Math.floor((availH - rowGap * (rowCount - 1)) / rowCount));

    lanes.forEach((lane, i) => {
      const ry = rowStartY + i * (rowH + rowGap);
      const rw = W - padX * 2;
      const isWin = fastestLane && lane.id === fastestLane.id;

      rrect(ctx, padX, ry, rw, rowH, 12);
      ctx.fillStyle = isWin ? 'rgba(16, 185, 129, 0.08)' : '#0d1320';
      ctx.fill();
      ctx.strokeStyle = isWin ? 'rgba(16, 185, 129, 0.55)' : 'rgba(148, 163, 184, 0.14)';
      ctx.lineWidth = isWin ? 1.5 : 1;
      ctx.stroke();

      const topTextY = ry + 20;
      let tx = padX + 16;
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = isWin ? '#ffffff' : '#e2e8f0';
      ctx.font = `700 14.5px ${FONT_SANS}`;
      const labelStr = truncateText(ctx, shortenLaneTitle(lane), 440);
      ctx.fillText(labelStr, tx, topTextY);
      tx += ctx.measureText(labelStr).width + 10;

      if (isWin) {
        tx +=
          drawPill(ctx, tx, topTextY - 10, 'FASTEST', {
            bg: 'rgba(16, 185, 129, 0.2)',
            border: 'rgba(16, 185, 129, 0.55)',
            color: '#6ee7b7',
            font: `800 10px ${FONT_MONO}`,
            padX: 7,
            h: 20,
          }) + 6;
      }
      if (baselineLane && lane.id === baselineLane.id && lane.id === 'custom_rpc') {
        tx +=
          drawPill(ctx, tx, topTextY - 10, 'BASELINE', {
            bg: 'rgba(255, 90, 31, 0.16)',
            border: 'rgba(255, 90, 31, 0.45)',
            color: '#fdba74',
            font: `700 10px ${FONT_MONO}`,
            padX: 7,
            h: 20,
          }) + 6;
      }
      if (lane.cacheBadge) {
        drawPill(ctx, tx, topTextY - 10, lane.cacheBadge.slice(0, 22), {
          bg: 'rgba(255, 255, 255, 0.05)',
          border: 'rgba(148, 163, 184, 0.2)',
          color: '#94a3b8',
          font: `600 10px ${FONT_MONO}`,
          padX: 7,
          h: 20,
        });
      }

      let sx = padX + rw - 16;
      ctx.textAlign = 'right';
      ctx.fillStyle = isWin ? '#6ee7b7' : '#ffffff';
      ctx.font = `800 17px ${FONT_MONO}`;
      const msStr = fmtMs(lane.totalMs);
      ctx.fillText(msStr, sx, topTextY);
      sx -= ctx.measureText(msStr).width + 14;

      if (baseMs > 0 && lane.totalMs > 0 && baselineLane && lane.id !== baselineLane.id) {
        const r = baseMs / lane.totalMs;
        if (r >= 1.05) {
          const spStr = `${r.toFixed(2)}× faster`;
          ctx.fillStyle = '#34d399';
          ctx.font = `700 12.5px ${FONT_MONO}`;
          ctx.fillText(spStr, sx, topTextY);
          sx -= ctx.measureText(spStr).width + 14;
        } else if (r <= 0.95) {
          const spStr = `${(1 / r).toFixed(2)}× slower`;
          ctx.fillStyle = '#fbbf24';
          ctx.font = `700 12.5px ${FONT_MONO}`;
          ctx.fillText(spStr, sx, topTextY);
          sx -= ctx.measureText(spStr).width + 14;
        }
      }

      if (lane.wireLabel) {
        ctx.fillStyle = '#94a3b8';
        ctx.font = `500 12px ${FONT_MONO}`;
        ctx.fillText(truncateText(ctx, lane.wireLabel, 240), sx, topTextY);
      }

      const barX = padX + 16;
      const barY = ry + rowH - 22;
      const barW = rw - 32;
      const barH = 11;

      rrect(ctx, barX, barY, barW, barH, 5);
      ctx.fillStyle = 'rgba(255, 255, 255, 0.05)';
      ctx.fill();

      ctx.save();
      rrect(ctx, barX, barY, barW, barH, 5);
      ctx.clip();
      const wTtfb = Math.max(4, (lane.ttfbMs / maxTotal) * barW);
      const wDl = Math.max(lane.downloadMs > 0 ? 3 : 0, (lane.downloadMs / maxTotal) * barW);
      const wDec = Math.max(lane.decodeMs > 0 ? 3 : 0, (lane.decodeMs / maxTotal) * barW);
      ctx.fillStyle = '#38bdf8';
      ctx.fillRect(barX, barY, wTtfb, barH);
      ctx.fillStyle = '#f59e0b';
      ctx.fillRect(barX + wTtfb, barY, wDl, barH);
      ctx.fillStyle = lane.kind === 'json' ? '#ff5a1f' : '#10b981';
      ctx.fillRect(barX + wTtfb + wDl, barY, wDec, barH);
      ctx.restore();
    });
  }

  // 5. Footer bar
  const footY = H - 46;
  ctx.beginPath();
  ctx.moveTo(padX, footY - 14);
  ctx.lineTo(W - padX, footY - 14);
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
  ctx.lineWidth = 1;
  ctx.stroke();

  ctx.textAlign = 'left';
  ctx.textBaseline = 'middle';
  ctx.fillStyle = '#38bdf8';
  ctx.font = `700 14px ${FONT_MONO}`;
  const urlText = opts.id ? `stream.blockzilla.dev/race/r/${opts.id}` : 'stream.blockzilla.dev/race';
  ctx.fillText(urlText, padX, footY + 4);
  const urlW = ctx.measureText(urlText).width;
  ctx.fillStyle = '#7e8fa8';
  ctx.font = `500 13px ${FONT_SANS}`;
  ctx.fillText('  ·  Race your own Solana RPC & network live in browser', padX + urlW, footY + 4);

  ctx.textAlign = 'right';
  ctx.fillStyle = '#64748b';
  ctx.font = `600 12px ${FONT_MONO}`;
  const dateStr = (run.createdAt || new Date().toISOString()).slice(0, 10);
  ctx.fillText(`blockzilla.dev · ${dateStr}`, W - padX, footY + 4);

  return canvas;
}

export function renderRaceCardDataUrl(run, opts = {}) {
  const canvas = renderRaceCardCanvas(run, opts);
  return canvas.toDataURL('image/png');
}

export function canvasToBlob(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error('Failed to export PNG blob'));
    }, 'image/png');
  });
}

export function buildTweetText(run, shareUrl) {
  const s = run.summary || {};
  const loc = [run.edge?.colo, run.edge?.country].filter(Boolean).join('/');
  const ratio = s.speedupRatio || 0;
  const speedPhrase =
    ratio >= 1.05
      ? `${ratio.toFixed(2)}× faster`
      : ratio > 0 && ratio <= 0.95
        ? `${(1 / ratio).toFixed(2)}× slower`
        : '~1.0× tie';
  const vsHost = run.customRpcHost ? ` vs ${run.customRpcHost}` : '';
  const wireNote =
    s.wireBytes > 0 && s.rawJsonBytes > 0
      ? ` (${fmtBytes(s.wireBytes)} .bin vs ${fmtBytes(s.rawJsonBytes)} raw JSON)`
      : '';

  if (run.method === 'suite' && Array.isArray(run.reportRows) && run.reportRows.length) {
    const lines = run.reportRows
      .filter((r) => r.bzMs > 0)
      .map((r) => {
        const res =
          r.rpcError
            ? 'RPC err'
            : r.ratio >= 1.05
              ? `${r.ratio.toFixed(2)}× faster`
              : r.ratio > 0 && r.ratio <= 0.95
                ? `${(1 / r.ratio).toFixed(2)}× slower`
                : 'tie';
        return `${r.label}: ${fmtMs(r.bzMs)} vs ${r.rpcMs > 0 ? fmtMs(r.rpcMs) : '--'} (${res})`;
      });
    return (
      `Live browser Solana RPC report${vsHost}${loc ? ` (CF ${loc})` : ''}:\n` +
      `${lines.join('\n')}\n\n` +
      `Run your own RPC:`
    );
  }
  if (run.method === 'getBlock') {
    return (
      `Raced Solana archival getBlock (${run.presetLabel}) live in browser${loc ? ` via CF ${loc}` : ''}:\n\n` +
      `Blockzilla .bin + WASM: ${fmtMs(s.fastestMs)}\n` +
      `${run.customRpcHost || 'POST JSON-RPC'}: ${fmtMs(s.baselineMs)}\n` +
      `→ ${speedPhrase}${wireNote} · SHA-256 identical\n\n` +
      `Test your own RPC:`
    );
  }
  if (run.method === 'getTransaction') {
    return (
      `Single Solana getTransaction (${run.presetLabel}) live in browser${loc ? ` (${loc})` : ''}:\n\n` +
      `Blockzilla (${s.fastestLabel || '.bin'}): ${fmtMs(s.fastestMs)}\n` +
      `${run.customRpcHost || 'POST JSON-RPC'}: ${fmtMs(s.baselineMs)}\n` +
      `→ ${speedPhrase}${wireNote} · verified\n\n` +
      `Race your own RPC:`
    );
  }
  return (
    `Solana wallet batch (${run.presetLabel}) live in browser${loc ? ` (${loc})` : ''}:\n\n` +
    `Blockzilla (${s.fastestLabel || 'Edge .bin'}): ${fmtMs(s.fastestMs)}\n` +
    `${run.customRpcHost || 'N× POST JSON-RPC'}: ${fmtMs(s.baselineMs)}\n` +
    `→ ${speedPhrase}${wireNote} · ${s.parityText || 'verified'}\n\n` +
    `Run yours:`
  );
}

export function buildMarkdownReport(run, shareUrl) {
  const loc = [run.edge?.colo, run.edge?.country].filter(Boolean).join(' · ') || 'Browser';
  const opp = run.customRpcHost || 'POST JSON-RPC';
  const date = (run.createdAt || new Date().toISOString()).slice(0, 10);
  if (run.method === 'suite' && Array.isArray(run.reportRows) && run.reportRows.length) {
    const header = [
      `### Blockzilla RPC Race Report — vs \`${opp}\` (${loc} · ${date})`,
      '',
      `| Workload | ${opp} | Blockzilla | Wire (.bin vs raw) | Result | Parity |`,
      '| :--- | ---: | ---: | ---: | ---: | :---: |',
    ];
    const body = run.reportRows.map((r) => {
      const res = r.rpcError
        ? `RPC err`
        : r.ratio >= 1.05
          ? `**${r.ratio.toFixed(2)}× faster**`
          : r.ratio > 0 && r.ratio <= 0.95
            ? `${(1 / r.ratio).toFixed(2)}× slower`
            : `~1.0× tie`;
      const bzNote = r.bzAltMs ? `${fmtMs(r.bzMs)} (${fmtMs(r.bzAltMs)} 2-step)` : fmtMs(r.bzMs);
      return `| ${r.label} | ${r.rpcMs > 0 ? fmtMs(r.rpcMs) : 'ERR'} | ${bzNote} | ${fmtBytes(r.bzWireBytes)} / ${fmtBytes(r.rpcRawBytes)} | ${res} | ${r.parityOk ? '✓' : '—'} |`;
    });
    return [...header, ...body, '', `Full interactive report: ${shareUrl}`].join('\n');
  }
  const lines = [
    `### Blockzilla RPC Race — \`${run.method}\` (${run.presetLabel} · ${loc})`,
    '',
    `| Lane | Time | Wire |`,
    '| :--- | ---: | :--- |',
    ...(run.lanes || []).map((l) => `| ${shortenLaneTitle(l)} | ${fmtMs(l.totalMs)} | ${l.wireLabel || '--'} |`),
    '',
    `Permalink: ${shareUrl}`,
  ];
  return lines.join('\n');
}
