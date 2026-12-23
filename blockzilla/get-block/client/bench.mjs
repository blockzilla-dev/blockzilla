#!/usr/bin/env node
/**
 * Head-to-head benchmark & byte-for-byte SHA-256 parity harness for
 * `@blockzilla/get-block-client` across Compact V2, Definitive V3 v5 (`BZV3FRM1`),
 * and Definitive V3 v6 (`BZV3FRM2` + Dedicated Consensus Frame `C`).
 *
 * Examples:
 *   node bench.mjs \
 *     --targets v2-fnd=https://archive.blockzilla.dev,v3=https://v3.blockzilla.dev \
 *     --slots 475416098,475416058 --runs 5 --parity
 *
 *   node bench.mjs \
 *     --targets v3-old=https://v3.blockzilla.dev,v3-v6=https://v3-v6.blockzilla.dev \
 *     --slots 475494000,475494001 --cold --v6-modes --account JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
 */

import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  createClient,
  loadDecoder,
  parseBlockBundle,
  parseV3ResolveInfo,
  parseV3StoredFramesHeader,
} from './index.mjs';

function parseArgs(argv) {
  const opts = {
    targets: [],
    slots: [],
    runs: 3,
    cold: false,
    parity: false,
    v6Modes: false,
    compareZstd: false,
    account: null,
    txIndex: 0,
    apiKey: process.env.BLOCKZILLA_API_KEY ?? null,
    jsonOut: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--targets' && argv[i + 1]) {
      for (const entry of argv[++i].split(',')) {
        const eq = entry.indexOf('=');
        if (eq > 0) {
          opts.targets.push({ label: entry.slice(0, eq), url: entry.slice(eq + 1) });
        } else if (entry.trim()) {
          opts.targets.push({ label: entry.trim(), url: entry.trim() });
        }
      }
    } else if (arg === '--slots' && argv[i + 1]) {
      for (const s of argv[++i].split(',')) {
        if (s.trim()) opts.slots.push(Number(s.trim()));
      }
    } else if (arg === '--runs' && argv[i + 1]) {
      opts.runs = Math.max(1, Number(argv[++i]));
    } else if (arg === '--cold') {
      opts.cold = true;
    } else if (arg === '--parity') {
      opts.parity = true;
    } else if (arg === '--v6-modes') {
      opts.v6Modes = true;
    } else if (arg === '--compare-zstd') {
      opts.compareZstd = true;
    } else if (arg === '--account' && argv[i + 1]) {
      opts.account = argv[++i];
    } else if (arg === '--tx-index' && argv[i + 1]) {
      opts.txIndex = Number(argv[++i]);
    } else if (arg === '--api-key' && argv[i + 1]) {
      opts.apiKey = argv[++i];
    } else if (arg === '--json') {
      opts.jsonOut = true;
    } else if (arg === '-h' || arg === '--help') {
      console.log(`Usage: node bench.mjs --targets label=url,... --slots s1,s2,... [options]

Options:
  --targets label=url,...  Comma-separated Worker base URLs to compare
  --slots s1,s2,...        Comma-separated Solana slots to benchmark
  --runs N                 Iterations per slot/mode (default: 3)
  --cold                   Pass ?profile=1 to bypass Worker & Edge caches
  --parity                 Verify exact SHA-256 parity of WASM .bin decode vs .json
  --v6-modes               Also benchmark V3 v6 ?votes=false, ?rewards=false, ?mode=state, ?mode=consensus
  --compare-zstd           Also time wasm:ruzstd alongside native node:zlib
  --account <base58>       Run two-stage V3 v6 findV6MatchingTxs + legacy filterTxs comparison
  --tx-index N             Transaction index for single-tx BZV3TX01 check (default: 0)
  --api-key <key>          Optional Bearer API key (or set BLOCKZILLA_API_KEY)
  --json                   Emit machine-readable JSON summary`);
      process.exit(0);
    }
  }
  if (opts.targets.length === 0 || opts.slots.length === 0) {
    console.error('Error: --targets and --slots are required (run with --help for usage).');
    process.exit(2);
  }
  return opts;
}

function median(values) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function fmtKb(bytes) {
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function fmtMs(ms) {
  return `${ms.toFixed(2)} ms`;
}

function describeBundleFormat(bundleBytes) {
  const parsed = parseBlockBundle(bundleBytes);
  const frm = parseV3StoredFramesHeader(parsed.hotBlock);
  const rsv = parsed.resolveInfo ? parseV3ResolveInfo(parsed.resolveInfo) : null;
  const hotTag = frm ? frm.format : parsed.hotBlockEncoding;
  const rsvTag = rsv ? rsv.format : parsed.resolveInfoEncoding;
  return {
    label: `${hotTag}+${rsvTag}`,
    parsed,
    frm,
    rsv,
  };
}

async function fetchJsonBaseline(baseUrl, slot, { cold, apiKey }) {
  const url = `${baseUrl.replace(/\/+$/, '')}/block/${slot}.json${cold ? '?profile=1' : ''}`;
  const headers = { 'Accept-Encoding': 'gzip' };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const t0 = performance.now();
  const res = await fetch(url, { headers });
  if (!res.ok) {
    throw new Error(`GET ${url} -> HTTP ${res.status}`);
  }
  const rawBuf = new Uint8Array(await res.arrayBuffer());
  const fetchMs = performance.now() - t0;
  const tParse0 = performance.now();
  const text = new TextDecoder().decode(rawBuf);
  const obj = JSON.parse(text);
  const parseMs = performance.now() - tParse0;
  return {
    rawBytes: rawBuf.byteLength,
    sha256: sha256Hex(rawBuf),
    fetchMs,
    parseMs,
    totalMs: fetchMs + parseMs,
    txCount: obj?.result?.transactions?.length ?? obj?.transactions?.length ?? 0,
    cfCache: res.headers.get('cf-cache-status') ?? res.headers.get('x-blockzilla-cache') ?? '-',
  };
}

async function benchTarget(target, opts, nativeDecoder, wasmDecoder) {
  const client = createClient({
    baseUrl: target.url,
    apiKey: opts.apiKey ?? undefined,
    decoder: nativeDecoder,
  });
  const profile = opts.cold ? '1' : undefined;
  const results = [];

  for (const slot of opts.slots) {
    const slotRes = { target: target.label, url: target.url, slot, modes: {} };

    // 1. Server .json baseline (also reference hash for --parity)
    let jsonRef = null;
    const jsonRuns = [];
    for (let r = 0; r < opts.runs; r++) {
      jsonRef = await fetchJsonBaseline(target.url, slot, {
        cold: opts.cold,
        apiKey: opts.apiKey,
      });
      jsonRuns.push(jsonRef);
    }
    slotRes.modes.server_json = {
      rawBytes: jsonRef.rawBytes,
      fetchMs: median(jsonRuns.map((x) => x.fetchMs)),
      parseMs: median(jsonRuns.map((x) => x.parseMs)),
      totalMs: median(jsonRuns.map((x) => x.totalMs)),
      txCount: jsonRef.txCount,
      cfCache: jsonRef.cfCache,
    };

    // 2. Full .bin fetch + native node:zlib + WASM decode -> RPC object
    const fullRuns = [];
    let lastBundleBytes = null;
    let fmtInfo = null;
    for (let r = 0; r < opts.runs; r++) {
      const fetched = await client.fetchBundle(slot, { profile });
      lastBundleBytes = fetched.bytes;
      fmtInfo = describeBundleFormat(fetched.bytes);

      const handle = nativeDecoder.openBlock(fetched.bytes);
      try {
        const tRender0 = performance.now();
        const rpcBytes = handle.toRpcJsonBytes({ rewards: true, rpcEnvelope: true });
        const renderMs = performance.now() - tRender0;
        const tParse0 = performance.now();
        const block = JSON.parse(new TextDecoder().decode(rpcBytes));
        const parseMs = performance.now() - tParse0;

        if (opts.parity && r === 0) {
          const gotSha = sha256Hex(rpcBytes);
          if (gotSha !== jsonRef.sha256) {
            throw new Error(
              `SHA-256 parity MISMATCH on ${target.label} slot ${slot}: bin->json=${gotSha} != server .json=${jsonRef.sha256}`,
            );
          }
          if (wasmDecoder) {
            const wasmBytes = wasmDecoder.decodeBlockRpcJsonBytes(fetched.bytes, {
              rewards: true,
              rpcEnvelope: true,
            });
            const wasmSha = sha256Hex(wasmBytes);
            if (wasmSha !== jsonRef.sha256) {
              throw new Error(
                `WASM ruzstd SHA-256 parity MISMATCH on ${target.label} slot ${slot}: ${wasmSha} != ${jsonRef.sha256}`,
              );
            }
          }
        }

        fullRuns.push({
          wireBytes: fetched.bytes.byteLength,
          fetchMs: fetched.fetchMs,
          decompressMs: handle.timings.decompressMs,
          openMs: handle.timings.openMs,
          renderMs,
          parseMs,
          decodeTotalMs: handle.timings.totalMs + renderMs + parseMs,
          endToEndMs: fetched.fetchMs + handle.timings.totalMs + renderMs + parseMs,
          zstdBackend: handle.timings.zstdBackend,
          txCount: block.result.transactions.length,
          cfCache:
            fetched.headers.get('cf-cache-status') ??
            fetched.headers.get('x-blockzilla-cache') ??
            '-',
        });
      } finally {
        handle.close();
      }
    }

    slotRes.format = fmtInfo.label;
    slotRes.frameCompressedBytes = fmtInfo.frm?.frameCompressedBytes ?? null;
    slotRes.parityOk = opts.parity ? true : null;
    slotRes.modes.bin_full = {
      wireBytes: fullRuns[0].wireBytes,
      zstdBackend: fullRuns[0].zstdBackend,
      fetchMs: median(fullRuns.map((x) => x.fetchMs)),
      decompressMs: median(fullRuns.map((x) => x.decompressMs)),
      openMs: median(fullRuns.map((x) => x.openMs)),
      renderMs: median(fullRuns.map((x) => x.renderMs)),
      parseMs: median(fullRuns.map((x) => x.parseMs)),
      decodeTotalMs: median(fullRuns.map((x) => x.decodeTotalMs)),
      endToEndMs: median(fullRuns.map((x) => x.endToEndMs)),
      txCount: fullRuns[0].txCount,
      cfCache: fullRuns[0].cfCache,
    };

    // Optional: warm-JIT local decode comparison (node:zlib vs wasm:ruzstd on identical bytes)
    if (opts.compareZstd && lastBundleBytes) {
      const benchLocal = (dec) => {
        // 1 warmup pass so V8 TurboFan / WASM Liftoff->TurboFan is hot
        const w = dec.openBlock(lastBundleBytes);
        w.toRpcJsonBytes({ rewards: true, rpcEnvelope: true });
        w.close();
        const iters = Math.max(opts.runs, 5);
        const samples = [];
        for (let r = 0; r < iters; r++) {
          const handle = dec.openBlock(lastBundleBytes);
          try {
            const tR0 = performance.now();
            const rpcBytes = handle.toRpcJsonBytes({ rewards: true, rpcEnvelope: true });
            const renderMs = performance.now() - tR0;
            const tP0 = performance.now();
            JSON.parse(new TextDecoder().decode(rpcBytes));
            const parseMs = performance.now() - tP0;
            samples.push({
              decompMs: handle.timings.decompressMs,
              openMs: handle.timings.openMs,
              renderMs,
              parseMs,
              decodeMs: handle.timings.totalMs + renderMs,
              decodeAndParseMs: handle.timings.totalMs + renderMs + parseMs,
            });
          } finally {
            handle.close();
          }
        }
        return {
          decompMs: median(samples.map((x) => x.decompMs)),
          openMs: median(samples.map((x) => x.openMs)),
          renderMs: median(samples.map((x) => x.renderMs)),
          parseMs: median(samples.map((x) => x.parseMs)),
          decodeMs: median(samples.map((x) => x.decodeMs)),
          decodeAndParseMs: median(samples.map((x) => x.decodeAndParseMs)),
        };
      };
      slotRes.modes.local_node_zlib = benchLocal(nativeDecoder);
      if (wasmDecoder) {
        slotRes.modes.local_wasm_ruzstd = benchLocal(wasmDecoder);
      }
    }

    // 3. Optional V3 v6 partial wire modes (?votes=false, ?votes=false&rewards=false, ?mode=state, ?mode=consensus)
    const isV6 = fmtInfo.frm?.format === 'BZV3FRM2';
    if (opts.v6Modes) {
      // 3a. ?votes=false
      try {
        const nvRuns = [];
        for (let r = 0; r < opts.runs; r++) {
          const { handle, timings } = await client.openBlock(slot, {
            votes: false,
            profile,
          });
          try {
            const tR0 = performance.now();
            const rpc = handle.toRpcBlock({ rewards: true, rpcEnvelope: true });
            const renderParseMs = performance.now() - tR0;
            nvRuns.push({
              wireBytes: timings.wireBytes,
              fetchMs: timings.fetchMs,
              decompressMs: timings.decompressMs,
              openMs: timings.openMs,
              renderParseMs,
              endToEndMs: timings.endToEndMs + renderParseMs,
              txCount: rpc.result.transactions.length,
            });
          } finally {
            handle.close();
          }
        }
        slotRes.modes.bin_no_votes = {
          wireBytes: nvRuns[0].wireBytes,
          fetchMs: median(nvRuns.map((x) => x.fetchMs)),
          decompressMs: median(nvRuns.map((x) => x.decompressMs)),
          openMs: median(nvRuns.map((x) => x.openMs)),
          renderParseMs: median(nvRuns.map((x) => x.renderParseMs)),
          endToEndMs: median(nvRuns.map((x) => x.endToEndMs)),
          txCount: nvRuns[0].txCount,
        };
      } catch (err) {
        slotRes.modes.bin_no_votes = { error: String(err.message ?? err) };
      }

      // 3b. ?votes=false&rewards=false
      try {
        const nvrRuns = [];
        for (let r = 0; r < opts.runs; r++) {
          const { handle, timings } = await client.openBlock(slot, {
            votes: false,
            rewards: false,
            profile,
          });
          try {
            const tR0 = performance.now();
            const rpc = handle.toRpcBlock({ rewards: false, rpcEnvelope: true });
            const renderParseMs = performance.now() - tR0;
            nvrRuns.push({
              wireBytes: timings.wireBytes,
              fetchMs: timings.fetchMs,
              decompressMs: timings.decompressMs,
              openMs: timings.openMs,
              renderParseMs,
              endToEndMs: timings.endToEndMs + renderParseMs,
              txCount: rpc.result.transactions.length,
            });
          } finally {
            handle.close();
          }
        }
        slotRes.modes.bin_no_votes_no_rewards = {
          wireBytes: nvrRuns[0].wireBytes,
          fetchMs: median(nvrRuns.map((x) => x.fetchMs)),
          decompressMs: median(nvrRuns.map((x) => x.decompressMs)),
          openMs: median(nvrRuns.map((x) => x.openMs)),
          renderParseMs: median(nvrRuns.map((x) => x.renderParseMs)),
          endToEndMs: median(nvrRuns.map((x) => x.endToEndMs)),
          txCount: nvrRuns[0].txCount,
        };
      } catch (err) {
        slotRes.modes.bin_no_votes_no_rewards = { error: String(err.message ?? err) };
      }

      // 3c. ?mode=state (inspectFrame0)
      if (isV6) {
        try {
          const stRuns = [];
          for (let r = 0; r < opts.runs; r++) {
            const res = await client.inspectFrame0(slot, { binMode: 'state', rewards: false, profile });
            stRuns.push(res.timings);
          }
          slotRes.modes.bin_state_only = {
            wireBytes: stRuns[0].wireBytes,
            fetchMs: median(stRuns.map((x) => x.fetchMs)),
            inspectMs: median(stRuns.map((x) => x.inspectMs)),
            endToEndMs: median(stRuns.map((x) => x.endToEndMs)),
          };
        } catch (err) {
          slotRes.modes.bin_state_only = { error: String(err.message ?? err) };
        }

        // 3d. ?mode=consensus
        try {
          const cRuns = [];
          for (let r = 0; r < opts.runs; r++) {
            const { handle, timings } = await client.openBlock(slot, {
              binMode: 'consensus',
              profile,
            });
            try {
              handle.header();
              cRuns.push(timings);
            } finally {
              handle.close();
            }
          }
          slotRes.modes.bin_consensus_only = {
            wireBytes: cRuns[0].wireBytes,
            fetchMs: median(cRuns.map((x) => x.fetchMs)),
            openMs: median(cRuns.map((x) => x.openMs)),
            endToEndMs: median(cRuns.map((x) => x.endToEndMs)),
          };
        } catch (err) {
          slotRes.modes.bin_consensus_only = { error: String(err.message ?? err) };
        }
      }
    }

    // 4. Optional account finder comparison (two-stage v6 findV6MatchingTxs vs generic filterTxs)
    if (opts.account) {
      if (isV6) {
        const findRuns = [];
        let lastMatch = null;
        for (let r = 0; r < opts.runs; r++) {
          lastMatch = await client.findV6MatchingTxs(slot, {
            account: opts.account,
            includeVotes: false,
            profile,
          });
          findRuns.push(lastMatch.timings);
        }
        slotRes.modes.v6_find_account = {
          wireBytes: findRuns[0].wireBytes,
          fetchMs: median(findRuns.map((x) => x.fetchMs)),
          filterMs: median(findRuns.map((x) => x.filterMs)),
          endToEndMs: median(findRuns.map((x) => x.endToEndMs)),
          matched: lastMatch.matched,
          matchCount: lastMatch.txIndices.length,
        };
      }
      const filtRuns = [];
      let lastCount = 0;
      for (let r = 0; r < opts.runs; r++) {
        const t0 = performance.now();
        const txs = nativeDecoder.filterBlockTxs(lastBundleBytes, {
          accounts: [opts.account],
          includeMeta: false,
        });
        filtRuns.push(performance.now() - t0);
        lastCount = txs.length;
      }
      slotRes.modes.local_filter_txs = {
        filterMs: median(filtRuns),
        matchCount: lastCount,
      };
    }

    results.push(slotRes);
  }
  return results;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const nativeDecoder = await loadDecoder();
  const wasmDecoder =
    opts.compareZstd || opts.parity ? await loadDecoder(undefined, { forceWasmZstd: true }) : null;

  const all = [];
  for (const target of opts.targets) {
    const res = await benchTarget(target, opts, nativeDecoder, wasmDecoder);
    all.push(...res);
  }

  if (opts.jsonOut) {
    console.log(JSON.stringify(all, null, 2));
    return;
  }

  console.log(
    `\nBlockzilla Client Benchmark (zstd=${nativeDecoder.zstdBackend}, runs=${opts.runs}, cold=${opts.cold}, parity=${opts.parity})\n`,
  );
  for (const slot of opts.slots) {
    console.log(`=== Slot ${slot} ===`);
    for (const r of all.filter((x) => x.slot === slot)) {
      const bf = r.modes.bin_full;
      const sj = r.modes.server_json;
      const parityStr = r.parityOk ? ' | SHA-256 PARITY OK' : '';
      console.log(
        `  [${r.target}] format=${r.format}${parityStr} (txs=${bf.txCount}, zstd=${bf.zstdBackend})`,
      );
      if (r.frameCompressedBytes) {
        console.log(`    frames (B):   [${r.frameCompressedBytes.join(', ')}]`);
      }
      console.log(
        `    server .json: ${fmtKb(sj.rawBytes).padStart(10)} raw | fetch=${fmtMs(sj.fetchMs)} parse=${fmtMs(sj.parseMs)} total=${fmtMs(sj.totalMs)} (${sj.cfCache})`,
      );
      console.log(
        `    client .bin:  ${fmtKb(bf.wireBytes).padStart(10)} wire | fetch=${fmtMs(bf.fetchMs)} decomp=${fmtMs(bf.decompressMs)} open=${fmtMs(bf.openMs)} render=${fmtMs(bf.renderMs)} parse=${fmtMs(bf.parseMs)} e2e=${fmtMs(bf.endToEndMs)} (${bf.cfCache})`,
      );
      if (r.modes.local_node_zlib) {
        const nz = r.modes.local_node_zlib;
        console.log(
          `    local node:z: decomp=${fmtMs(nz.decompMs)} open=${fmtMs(nz.openMs)} render=${fmtMs(nz.renderMs)} parse=${fmtMs(nz.parseMs)} | wasmOnly=${fmtMs(nz.decodeMs)} +parse=${fmtMs(nz.decodeAndParseMs)}`,
        );
      }
      if (r.modes.local_wasm_ruzstd) {
        const wz = r.modes.local_wasm_ruzstd;
        console.log(
          `    local ruzstd: decomp=${fmtMs(wz.decompMs)} open=${fmtMs(wz.openMs)} render=${fmtMs(wz.renderMs)} parse=${fmtMs(wz.parseMs)} | wasmOnly=${fmtMs(wz.decodeMs)} +parse=${fmtMs(wz.decodeAndParseMs)}`,
        );
      }
      if (r.modes.bin_no_votes && !r.modes.bin_no_votes.error) {
        const nv = r.modes.bin_no_votes;
        const pct = ((1 - nv.wireBytes / bf.wireBytes) * 100).toFixed(1);
        console.log(
          `    ?votes=false: ${fmtKb(nv.wireBytes).padStart(10)} (-${pct}%) | txs=${nv.txCount} fetch=${fmtMs(nv.fetchMs)} decomp=${fmtMs(nv.decompressMs)} open=${fmtMs(nv.openMs)} e2e=${fmtMs(nv.endToEndMs)}`,
        );
      }
      if (r.modes.bin_no_votes_no_rewards && !r.modes.bin_no_votes_no_rewards.error) {
        const nvr = r.modes.bin_no_votes_no_rewards;
        const pct = ((1 - nvr.wireBytes / bf.wireBytes) * 100).toFixed(1);
        console.log(
          `    ?v=0&rew=0:   ${fmtKb(nvr.wireBytes).padStart(10)} (-${pct}%) | txs=${nvr.txCount} fetch=${fmtMs(nvr.fetchMs)} decomp=${fmtMs(nvr.decompressMs)} open=${fmtMs(nvr.openMs)} e2e=${fmtMs(nvr.endToEndMs)}`,
        );
      }
      if (r.modes.bin_state_only && !r.modes.bin_state_only.error) {
        const st = r.modes.bin_state_only;
        const pct = ((1 - st.wireBytes / bf.wireBytes) * 100).toFixed(1);
        console.log(
          `    ?mode=state:  ${fmtKb(st.wireBytes).padStart(10)} (-${pct}%) | fetch=${fmtMs(st.fetchMs)} inspect=${fmtMs(st.inspectMs)} e2e=${fmtMs(st.endToEndMs)}`,
        );
      }
      if (r.modes.bin_consensus_only && !r.modes.bin_consensus_only.error) {
        const c = r.modes.bin_consensus_only;
        console.log(
          `    ?mode=cons.:  ${fmtKb(c.wireBytes).padStart(10)} | fetch=${fmtMs(c.fetchMs)} open=${fmtMs(c.openMs)} e2e=${fmtMs(c.endToEndMs)}`,
        );
      }
      if (r.modes.v6_find_account) {
        const fa = r.modes.v6_find_account;
        console.log(
          `    v6 findAcct:  ${fmtKb(fa.wireBytes).padStart(10)} | matched=${fa.matched} (${fa.matchCount} txs) fetch=${fmtMs(fa.fetchMs)} scan=${fmtMs(fa.filterMs)} e2e=${fmtMs(fa.endToEndMs)}`,
        );
      }
      if (r.modes.local_filter_txs) {
        const lf = r.modes.local_filter_txs;
        console.log(
          `    localFilter:  matched=${lf.matchCount} txs | filterMs=${fmtMs(lf.filterMs)}`,
        );
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
