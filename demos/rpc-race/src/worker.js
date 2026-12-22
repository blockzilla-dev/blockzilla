const BASE_ORIGIN = 'https://stream.blockzilla.dev';
const ALLOWED_METHODS = new Set(['suite', 'getBlock', 'getTransaction', 'batch25']);
const ALLOWED_BACKENDS = new Set(['https://r2.blockzilla.dev', 'https://archive.blockzilla.dev']);
const ALLOWED_CACHE_MODES = new Set(['warm', 'cold']);
const ID_RE = /^[a-z0-9]{6,16}$/;
const ID_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const MAX_POST_BYTES = 1_100_000;
const MAX_PNG_BYTES = 750_000;
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function jsonResp(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function generateRunId(len = 8) {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += ID_ALPHABET[buf[i] % ID_ALPHABET.length];
  }
  return out;
}

function cleanStr(val, maxLen = 120) {
  if (typeof val !== 'string') return '';
  return val.replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, maxLen);
}

function cleanNum(val, min = 0, max = 1e9) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return Math.min(max, Math.max(min, n));
}

function sanitizeRpcHost(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return '';
  try {
    const trimmed = raw.trim();
    const u = trimmed.includes('://') ? new URL(trimmed) : new URL(`https://${trimmed}`);
    const host = u.hostname.toLowerCase().slice(0, 100);
    return /^[a-z0-9.-]+$/.test(host) ? host : '';
  } catch {
    return '';
  }
}

function decodeBase64Png(b64) {
  if (typeof b64 !== 'string' || !b64) return null;
  const cleaned = b64.startsWith('data:image/png;base64,')
    ? b64.slice('data:image/png;base64,'.length)
    : b64;
  if (cleaned.length > Math.ceil((MAX_PNG_BYTES * 4) / 3) + 16) return null;
  let bin;
  try {
    bin = atob(cleaned);
  } catch {
    return null;
  }
  if (bin.length < 32 || bin.length > MAX_PNG_BYTES) return null;
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  for (let i = 0; i < PNG_MAGIC.length; i++) {
    if (bytes[i] !== PNG_MAGIC[i]) return null;
  }
  return bytes;
}

function safeInlineJson(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function edgeMetaFromRequest(request) {
  const cf = request.cf || {};
  return {
    colo: cleanStr(String(cf.colo || 'EDGE'), 12).toUpperCase(),
    country: cleanStr(String(cf.country || ''), 8).toUpperCase(),
    city: cleanStr(String(cf.city || ''), 48),
  };
}

function sanitizeRunPayload(raw, edge) {
  if (!raw || typeof raw !== 'object') return null;
  const method = ALLOWED_METHODS.has(raw.method) ? raw.method : null;
  if (!method) return null;

  const backend = ALLOWED_BACKENDS.has(raw.backend) ? raw.backend : 'https://r2.blockzilla.dev';
  const cacheMode = ALLOWED_CACHE_MODES.has(raw.cacheMode) ? raw.cacheMode : 'warm';
  const presetId = cleanStr(String(raw.presetId || ''), 40);
  const presetLabel = cleanStr(String(raw.presetLabel || presetId), 64);
  const customRpcHost = sanitizeRpcHost(raw.customRpcHost || '');

  const rawLanes = Array.isArray(raw.lanes) ? raw.lanes.slice(0, 8) : [];
  const lanes = rawLanes
    .filter((l) => l && typeof l === 'object' && l.status === 'done')
    .map((l) => ({
      id: cleanStr(l.id, 32),
      title: cleanStr(l.title, 110),
      badge: cleanStr(l.badge, 32),
      badgeClass: cleanStr(l.badgeClass, 24),
      cacheBadge: cleanStr(l.cacheBadge, 36),
      kind: l.kind === 'json' ? 'json' : 'wasm',
      decLabel: cleanStr(l.decLabel, 20),
      ttfbMs: Number(cleanNum(l.ttfbMs, 0, 120000).toFixed(2)),
      downloadMs: Number(cleanNum(l.downloadMs, 0, 120000).toFixed(2)),
      decodeMs: Number(cleanNum(l.decodeMs, 0, 120000).toFixed(2)),
      totalMs: Number(cleanNum(l.totalMs, 0, 120000).toFixed(2)),
      wireLabel: cleanStr(l.wireLabel, 64),
      detail: cleanStr(l.detail, 96),
      status: 'done',
    }));

  const rawRows = Array.isArray(raw.reportRows) ? raw.reportRows.slice(0, 8) : [];
  const reportRows = rawRows
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({
      id: cleanStr(r.id, 32),
      category: cleanStr(r.category, 24),
      label: cleanStr(r.label, 48),
      sub: cleanStr(r.sub, 64),
      rpcMs: Number(cleanNum(r.rpcMs, 0, 120000).toFixed(2)),
      rpcLabel: cleanStr(r.rpcLabel, 48),
      rpcWireBytes: Math.round(cleanNum(r.rpcWireBytes, 0, 5e8)),
      rpcRawBytes: Math.round(cleanNum(r.rpcRawBytes, 0, 5e8)),
      rpcError: cleanStr(r.rpcError, 120),
      bzMs: Number(cleanNum(r.bzMs, 0, 120000).toFixed(2)),
      bzLabel: cleanStr(r.bzLabel, 48),
      bzWireBytes: Math.round(cleanNum(r.bzWireBytes, 0, 5e8)),
      bzAltMs: r.bzAltMs ? Number(cleanNum(r.bzAltMs, 0, 120000).toFixed(2)) : null,
      bzAltLabel: cleanStr(r.bzAltLabel, 36),
      ratio: Number(cleanNum(r.ratio, 0, 1000).toFixed(2)),
      parityOk: Boolean(r.parityOk),
      parityText: cleanStr(r.parityText, 32),
      status: cleanStr(r.status || 'done', 16),
    }));

  if (lanes.length < 2 && reportRows.length < 1) return null;

  const s = raw.summary && typeof raw.summary === 'object' ? raw.summary : {};
  const sc = raw.scoreboard && typeof raw.scoreboard === 'object' ? raw.scoreboard : {};
  const net = raw.networkHint && typeof raw.networkHint === 'object' ? raw.networkHint : {};

  return {
    v: 1,
    method,
    presetId,
    presetLabel,
    slot: raw.slot ? Math.floor(cleanNum(raw.slot, 0, 1e12)) : null,
    txIndex: raw.txIndex != null ? Math.floor(cleanNum(raw.txIndex, 0, 1e6)) : null,
    backend,
    cacheMode,
    customRpcHost,
    edge,
    networkHint: {
      effectiveType: cleanStr(String(net.effectiveType || ''), 16),
      downlinkMbps: net.downlinkMbps ? Number(cleanNum(net.downlinkMbps, 0, 10000).toFixed(1)) : null,
      rttMs: net.rttMs ? Math.round(cleanNum(net.rttMs, 0, 10000)) : null,
    },
    summary: {
      baselineMs: Number(cleanNum(s.baselineMs, 0, 120000).toFixed(2)),
      baselineLabel: cleanStr(s.baselineLabel, 48),
      fastestMs: Number(cleanNum(s.fastestMs, 0, 120000).toFixed(2)),
      fastestLabel: cleanStr(s.fastestLabel, 48),
      speedupRatio: Number(cleanNum(s.speedupRatio, 0, 1000).toFixed(2)),
      wireBytes: Math.round(cleanNum(s.wireBytes, 0, 5e8)),
      jsonWireBytes: Math.round(cleanNum(s.jsonWireBytes, 0, 5e8)),
      rawJsonBytes: Math.round(cleanNum(s.rawJsonBytes, 0, 5e8)),
      decodeMs: Number(cleanNum(s.decodeMs, 0, 120000).toFixed(2)),
      parityOk: Boolean(s.parityOk),
      parityText: cleanStr(s.parityText, 32),
    },
    scoreboard: {
      c1Val: cleanStr(sc.c1Val, 32),
      c1Sub: cleanStr(sc.c1Sub, 80),
      c2Val: cleanStr(sc.c2Val, 32),
      c2Sub: cleanStr(sc.c2Sub, 80),
      c3Val: cleanStr(sc.c3Val, 32),
      c3Sub: cleanStr(sc.c3Sub, 80),
      c4Val: cleanStr(sc.c4Val, 32),
      c4Sub: cleanStr(sc.c4Sub, 80),
      c4Badge: cleanStr(sc.c4Badge, 24),
      parityOk: Boolean(sc.parityOk),
    },
    lanes,
    reportRows,
  };
}

function buildOgMetadata(run, shareUrl, ogImageUrl) {
  const methodLabel =
    run.method === 'suite'
      ? 'Full RPC Report'
      : run.method === 'getBlock'
        ? 'getBlock'
        : run.method === 'getTransaction'
          ? 'getTransaction (1 tx)'
          : 'getTransactions Batch';
  const ratio = run.summary?.speedupRatio || 0;
  const speedText =
    ratio >= 1.05
      ? `${ratio.toFixed(2)}× faster`
      : ratio > 0 && ratio <= 0.95
        ? `${(1 / ratio).toFixed(2)}× slower`
        : `${run.summary?.fastestMs?.toFixed(1) || '--'} ms`;
  const loc = [run.edge?.colo, run.edge?.country].filter(Boolean).join(' · ');
  const vsHost = run.customRpcHost ? ` vs ${run.customRpcHost}` : '';

  const title =
    run.method === 'suite'
      ? `Blockzilla RPC Report${vsHost} · ${speedText} avg (${loc || 'Live Browser'})`
      : `Blockzilla RPC Race · ${speedText} on ${methodLabel} (${run.presetLabel}${loc ? ` · ${loc}` : ''})`;
  const description =
    run.method === 'suite'
      ? `5-test browser benchmark (getBlock, getTransaction, Batch 25×)${vsHost}: ${speedText} overall · ${run.summary?.parityText || 'Verified'} · Run yours at stream.blockzilla.dev/race.`
      : `Measured live in browser: ${run.summary?.fastestMs?.toFixed(1)} ms (${run.summary?.fastestLabel || '.bin'}) vs ${run.summary?.baselineMs?.toFixed(1)} ms (${run.summary?.baselineLabel || 'JSON-RPC'}${vsHost}). ` +
        `${run.summary?.parityText || 'Verified'} · Race your own network at stream.blockzilla.dev/race.`;

  return { title, description, shareUrl, ogImageUrl };
}

async function updateRecentFeed(bucket, record) {
  const key = 'feed/recent.json';
  let feed = {
    totalRuns: 0,
    byMethod: { suite: 0, getBlock: 0, getTransaction: 0, batch25: 0 },
    colos: [],
    runs: [],
  };
  try {
    const existing = await bucket.get(key);
    if (existing) {
      const parsed = await existing.json();
      if (parsed && typeof parsed === 'object') {
        feed = {
          totalRuns: Number(parsed.totalRuns) || 0,
          byMethod: {
            suite: Number(parsed.byMethod?.suite) || 0,
            getBlock: Number(parsed.byMethod?.getBlock) || 0,
            getTransaction: Number(parsed.byMethod?.getTransaction) || 0,
            batch25: Number(parsed.byMethod?.batch25) || 0,
          },
          colos: Array.isArray(parsed.colos) ? parsed.colos.slice(0, 120) : [],
          runs: Array.isArray(parsed.runs) ? parsed.runs.slice(0, 24) : [],
        };
      }
    }
  } catch {
    // start fresh
  }

  feed.totalRuns += 1;
  if (record.method in feed.byMethod) {
    feed.byMethod[record.method] += 1;
  }
  if (record.edge?.colo && !feed.colos.includes(record.edge.colo)) {
    feed.colos.push(record.edge.colo);
  }

  const compactItem = {
    id: record.id,
    createdAt: record.createdAt,
    method: record.method,
    presetLabel: record.presetLabel,
    cacheMode: record.cacheMode,
    customRpcHost: record.customRpcHost,
    colo: record.edge?.colo || 'EDGE',
    country: record.edge?.country || '',
    effectiveType: record.networkHint?.effectiveType || '',
    fastestMs: record.summary.fastestMs,
    fastestLabel: record.summary.fastestLabel,
    baselineMs: record.summary.baselineMs,
    speedupRatio: record.summary.speedupRatio,
    parityOk: record.summary.parityOk,
    hasCard: record.hasCard,
  };

  feed.runs = [compactItem, ...feed.runs.filter((r) => r.id !== record.id)].slice(0, 24);

  await bucket.put(key, JSON.stringify(feed), {
    httpMetadata: { contentType: 'application/json; charset=utf-8' },
  });
}

async function handlePostRun(request, env, ctx) {
  if (!env.RACE_STORE) {
    return jsonResp({ ok: false, error: 'Race storage binding unavailable' }, 503);
  }

  const cl = Number(request.headers.get('content-length') || 0);
  if (cl > MAX_POST_BYTES) {
    return jsonResp({ ok: false, error: 'Payload too large' }, 413);
  }

  let bodyText;
  try {
    bodyText = await request.text();
  } catch {
    return jsonResp({ ok: false, error: 'Failed to read request body' }, 400);
  }
  if (bodyText.length > MAX_POST_BYTES) {
    return jsonResp({ ok: false, error: 'Payload too large' }, 413);
  }

  let payload;
  try {
    payload = JSON.parse(bodyText);
  } catch {
    return jsonResp({ ok: false, error: 'Invalid JSON body' }, 400);
  }

  const edge = edgeMetaFromRequest(request);
  const sanitized = sanitizeRunPayload(payload.run || payload, edge);
  if (!sanitized) {
    return jsonResp({ ok: false, error: 'Invalid race run payload' }, 400);
  }

  const id = generateRunId(8);
  const createdAt = new Date().toISOString();
  const pngBytes = decodeBase64Png(payload.cardPngBase64);
  const hasCard = Boolean(pngBytes);

  const record = {
    id,
    createdAt,
    hasCard,
    ...sanitized,
  };

  const puts = [
    env.RACE_STORE.put(`runs/${id}.json`, JSON.stringify(record), {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    }),
  ];
  if (pngBytes) {
    puts.push(
      env.RACE_STORE.put(`cards/${id}.png`, pngBytes, {
        httpMetadata: { contentType: 'image/png' },
      }),
    );
  }
  await Promise.all(puts);

  // Record structured analytics point (lossless across high concurrency)
  try {
    env.RACE_METRICS?.writeDataPoint({
      indexes: [record.method],
      blobs: [
        record.method,
        record.presetId,
        record.backend,
        record.cacheMode,
        edge.colo,
        edge.country,
        record.networkHint?.effectiveType || '',
        record.customRpcHost || '',
        id,
      ],
      doubles: [
        record.summary.baselineMs,
        record.summary.fastestMs,
        record.summary.speedupRatio,
        record.summary.wireBytes,
        record.summary.jsonWireBytes,
        record.summary.decodeMs,
        record.summary.parityOk ? 1 : 0,
      ],
    });
  } catch {
    // analytics is best-effort
  }

  console.log(
    JSON.stringify({
      event: 'race_run_logged',
      id,
      method: record.method,
      presetId: record.presetId,
      cacheMode: record.cacheMode,
      colo: edge.colo,
      country: edge.country,
      customRpcHost: record.customRpcHost || null,
      fastestMs: record.summary.fastestMs,
      baselineMs: record.summary.baselineMs,
      speedupRatio: record.summary.speedupRatio,
      parityOk: record.summary.parityOk,
      hasCard,
    }),
  );

  ctx.waitUntil(updateRecentFeed(env.RACE_STORE, record).catch(() => {}));

  const shareUrl = `${BASE_ORIGIN}/race/r/${id}`;
  const ogImageUrl = hasCard ? `${BASE_ORIGIN}/race/og/${id}.png` : `${BASE_ORIGIN}/race/og-default.png`;

  return jsonResp(
    {
      ok: true,
      id,
      shareUrl,
      ogImageUrl,
      colo: edge.colo,
      country: edge.country,
      city: edge.city,
      createdAt,
      hasCard,
    },
    201,
    { 'Cache-Control': 'no-store' },
  );
}

async function handleGetRecent(request, env) {
  const edge = edgeMetaFromRequest(request);
  let feed = {
    totalRuns: 0,
    byMethod: { getBlock: 0, getTransaction: 0, batch25: 0 },
    colos: [],
    runs: [],
  };
  if (env.RACE_STORE) {
    try {
      const obj = await env.RACE_STORE.get('feed/recent.json');
      if (obj) feed = await obj.json();
    } catch {
      // ignore
    }
  }
  return jsonResp(
    {
      ok: true,
      edge,
      totalRuns: feed.totalRuns || 0,
      byMethod: feed.byMethod || { getBlock: 0, getTransaction: 0, batch25: 0 },
      uniqueColos: Array.isArray(feed.colos) ? feed.colos.length : 0,
      runs: Array.isArray(feed.runs) ? feed.runs : [],
    },
    200,
    { 'Cache-Control': 'no-store' },
  );
}

async function handleGetRun(id, env) {
  if (!ID_RE.test(id) || !env.RACE_STORE) {
    return jsonResp({ ok: false, error: 'Run not found' }, 404);
  }
  const obj = await env.RACE_STORE.get(`runs/${id}.json`);
  if (!obj) {
    return jsonResp({ ok: false, error: 'Run not found' }, 404);
  }
  return new Response(obj.body, {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

async function handleGetOgImage(id, request, env) {
  if (ID_RE.test(id) && env.RACE_STORE) {
    const obj = await env.RACE_STORE.get(`cards/${id}.png`);
    if (obj) {
      return new Response(obj.body, {
        status: 200,
        headers: {
          'Content-Type': 'image/png',
          'Cache-Control': 'public, max-age=31536000, immutable',
          'X-Content-Type-Options': 'nosniff',
          ETag: obj.httpEtag,
        },
      });
    }
  }
  // Fallback to default OG card asset
  const fallbackUrl = new URL('/og-default.png', request.url);
  const fallback = await env.ASSETS.fetch(new Request(fallbackUrl.toString()));
  if (fallback.ok) {
    const headers = new Headers(fallback.headers);
    headers.set('Content-Type', 'image/png');
    headers.set('Cache-Control', 'public, max-age=3600');
    return new Response(fallback.body, { status: 200, headers });
  }
  return new Response('Not Found', { status: 404 });
}

function rewriteHtmlResponse(assetResp, { edge, sharedRun = null, og = null }) {
  const headers = new Headers(assetResp.headers);
  headers.set('Content-Type', 'text/html; charset=utf-8');
  headers.set('Cache-Control', sharedRun ? 'public, max-age=300' : 'public, max-age=0, must-revalidate');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'SAMEORIGIN');

  const baseResp = new Response(assetResp.body, {
    status: assetResp.status,
    statusText: assetResp.statusText,
    headers,
  });

  const rewriter = new HTMLRewriter();

  if (og) {
    rewriter.on('title', {
      element(el) {
        el.setInnerContent(og.title);
      },
    });
    rewriter.on('meta[name="description"]', {
      element(el) {
        el.setAttribute('content', og.description);
      },
    });
    rewriter.on('meta[property="og:title"]', {
      element(el) {
        el.setAttribute('content', og.title);
      },
    });
    rewriter.on('meta[property="og:description"]', {
      element(el) {
        el.setAttribute('content', og.description);
      },
    });
    rewriter.on('meta[property="og:url"]', {
      element(el) {
        el.setAttribute('content', og.shareUrl);
      },
    });
    rewriter.on('meta[property="og:image"]', {
      element(el) {
        el.setAttribute('content', og.ogImageUrl);
      },
    });
    rewriter.on('meta[name="twitter:title"]', {
      element(el) {
        el.setAttribute('content', og.title);
      },
    });
    rewriter.on('meta[name="twitter:description"]', {
      element(el) {
        el.setAttribute('content', og.description);
      },
    });
    rewriter.on('meta[name="twitter:image"]', {
      element(el) {
        el.setAttribute('content', og.ogImageUrl);
      },
    });
  }

  rewriter.on('head', {
    element(el) {
      const bootScript =
        `<script>window.__EDGE_INFO__=${safeInlineJson(edge)};` +
        (sharedRun ? `window.__SHARED_RUN__=${safeInlineJson(sharedRun)};` : '') +
        `</script>`;
      el.append(bootScript, { html: true });
    },
  });

  return rewriter.transform(baseResp);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Canonicalize /race -> /race/
    if (url.pathname === '/race') {
      url.pathname = '/race/';
      return Response.redirect(url.toString(), 302);
    }

    // Strip the /race mount prefix
    let subPath = url.pathname;
    if (subPath.startsWith('/race/')) {
      subPath = subPath.slice('/race'.length);
    }

    // API routes
    if (subPath === '/api/runs' && request.method === 'POST') {
      return handlePostRun(request, env, ctx);
    }
    if (subPath === '/api/recent' && request.method === 'GET') {
      return handleGetRecent(request, env);
    }
    const runApiMatch = subPath.match(/^\/api\/runs\/([a-z0-9]{6,16})$/);
    if (runApiMatch && request.method === 'GET') {
      return handleGetRun(runApiMatch[1], env);
    }

    // Dynamic OG/Twitter card PNG
    const ogMatch = subPath.match(/^\/og\/([a-z0-9]{6,16})\.png$/);
    if (ogMatch && (request.method === 'GET' || request.method === 'HEAD')) {
      return handleGetOgImage(ogMatch[1], request, env);
    }

    // Shared run permalink: /race/r/<id>
    const shareMatch = subPath.match(/^\/r\/([a-z0-9]{6,16})\/?$/);
    if (shareMatch && (request.method === 'GET' || request.method === 'HEAD')) {
      const id = shareMatch[1];
      const edge = edgeMetaFromRequest(request);
      const indexUrl = new URL('/index.html', request.url);
      const [assetResp, runObj] = await Promise.all([
        env.ASSETS.fetch(new Request(indexUrl.toString())),
        env.RACE_STORE ? env.RACE_STORE.get(`runs/${id}.json`).catch(() => null) : Promise.resolve(null),
      ]);
      let sharedRun = null;
      let og = null;
      if (runObj) {
        try {
          sharedRun = await runObj.json();
          const shareUrl = `${BASE_ORIGIN}/race/r/${id}`;
          const ogImageUrl = sharedRun.hasCard
            ? `${BASE_ORIGIN}/race/og/${id}.png`
            : `${BASE_ORIGIN}/race/og-default.png`;
          og = buildOgMetadata(sharedRun, shareUrl, ogImageUrl);
        } catch {
          sharedRun = null;
        }
      }
      return rewriteHtmlResponse(assetResp, { edge, sharedRun, og });
    }

    // Root index.html (inject viewer edge PoP cleanly)
    if (subPath === '' || subPath === '/' || subPath === '/index.html') {
      const edge = edgeMetaFromRequest(request);
      const indexUrl = new URL('/index.html', request.url);
      const assetResp = await env.ASSETS.fetch(new Request(indexUrl.toString()));
      return rewriteHtmlResponse(assetResp, { edge });
    }

    // Static assets from public/
    const assetUrl = new URL(request.url);
    assetUrl.pathname = subPath;
    assetUrl.search = '';

    const assetResp = await env.ASSETS.fetch(
      new Request(assetUrl.toString(), {
        method: request.method,
        headers: request.headers,
      }),
    );

    const headers = new Headers(assetResp.headers);
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('X-Frame-Options', 'SAMEORIGIN');

    if (subPath.endsWith('.wasm')) {
      headers.set('Content-Type', 'application/wasm');
      headers.set('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (subPath.endsWith('.png')) {
      headers.set('Content-Type', 'image/png');
      headers.set('Cache-Control', 'public, max-age=86400');
    } else if (subPath.endsWith('.mjs') || subPath.endsWith('.js')) {
      headers.set('Content-Type', 'text/javascript; charset=utf-8');
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    } else if (subPath.endsWith('.css')) {
      headers.set('Content-Type', 'text/css; charset=utf-8');
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    } else if (subPath.endsWith('.html')) {
      headers.set('Content-Type', 'text/html; charset=utf-8');
      headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    }

    return new Response(assetResp.body, {
      status: assetResp.status,
      statusText: assetResp.statusText,
      headers,
    });
  },
};
