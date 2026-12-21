# Blockzilla RPC & Archive Infrastructure Architecture

**Live-verified snapshot: 2026-12-21 (O(1) Dense `BZSLOF1!` Indexes + `p99` Optimization Parity)** — reflects the deployed production state across **Cloudflare Edge**, **`bz-2` (`213.239.141.61`, 200 Gbps `bond0`)**, **`nbg1` (`188.245.147.127`, non-RPC control plane only)**, and **Home NAS `Blockzilla-00` (`blockzilla.local`)**, with **`resolver-unified-20261221-index-page`** (V2 `:443` & `:8443`) and **`resolver-v3-20261221-index-page`** (V3 `:2096`).

---

## 1. High-Level Topology (Machines, Pipes & Ports)

Three clean RPC planes with **zero `nginx`**, **zero `cloudflared` on `bz-2`**, and **zero `nbg1` WireGuard relay in the RPC path** — all three `bz-2` Rust resolvers terminate Cloudflare Authenticated Origin Pulls **mTLS + HTTP/2** directly on `bz-2`'s **200 Gbps `bond0`** NIC (`213.239.141.61:{443,8443,2096}`) with kernel `ufw` locked strictly to Cloudflare's 15 IPv4 CIDRs, fail-closed `--public-tls-listen` mTLS enforcement, and persistent TCP **BBR + `fq`**. `nbg1` now carries zero RPC traffic (non-RPC `bz-edge-proxy` on `:2083` only). Home NAS intentionally retains `cloudflared` so personal NAS storage stays isolated from the VPS WireGuard network.

```mermaid
flowchart LR
    Clients(["Clients / RPC / SDK\nHTTPS & HTTP/3"])

    subgraph CF["Cloudflare Edge (Account 35df772c...)"]
        direction TB
        WArch["blockzilla-get-block\narchive / getblock / gettransaction.blockzilla.dev\nUnified S3+R2 • SURGICAL_TX • Dual-Origin TX"]
        WR2["blockzilla-get-block-r2\nr2.blockzilla.dev\nUnified R2 (21 ep) • SURGICAL_TX"]
        WV3["blockzilla-get-block-v3 (Next-Gen)\nblockzilla-get-block-v3...workers.dev\nBZV3RES1 • Frame 0..3 • SURGICAL_TX • Dual-Origin TX"]
        OurR2["Blockzilla R2 Buckets\nblockzilla-sample (compact-v2, compact-v3)\nblockzilla-get-block-index (live chunks)"]
        FndS3["Solana Foundation S3\nsolana-archive-data\ncompact-v2/blockzilla-20261004 (SigV4)"]

        WArch <-->|"Native R2"| OurR2
        WArch <-->|"SigV4 Range"| FndS3
        WR2 <-->|"Native R2"| OurR2
        WV3 <-->|"Native R2"| OurR2
    end

    subgraph BZ2["bz-2 Validator & Direct Origin Resolvers (213.239.141.61 • 200 Gbps bond0 • BBR + CF-Only UFW)"]
        direction TB
        Val["hivezilla-validator-green + stream-*\nLive Alpenglow Feed (feed.sqlite) + R2 Chunk Drainer"]
        R443["personal-r2-resolver\n213.239.141.61:443 (mTLS+h2) • lo:18963\n21 ep SLOT_REFS (18 GB) + 50M SWMR HotTxRing"]
        R8443["recent-get-block\n213.239.141.61:8443 (mTLS+h2) • lo:18962\n92 Foundation ep (100 GB) + live finalized recent blocks"]
        R2096["personal-v3-resolver\n213.239.141.61:2096 (mTLS+h2) • lo:18964\n4 V3 ep (5.9 GB) • 4/4 Frame0 + 4/4 MPHF"]

        Val -->|"Local RO feed.sqlite"| R443
        Val -->|"Local RO feed.sqlite"| R8443
    end

    subgraph NBG1["nbg1 Control Plane Only (188.245.147.127 • Zero RPC Traffic)"]
        EdgeCtrl["bz-edge-proxy (:2083, non-RPC)\nalertd / btc / firewatch (:18089 via wg0)"]
    end

    subgraph NAS["Home NAS: Blockzilla-00 (LAN Isolated • Read-Only Archive)"]
        direction TB
        CFd["cloudflared (5 MB RSS)\ntx-origin.blockzilla.dev -> :8795"]
        NasSvc["blockzilla-get-transaction serve (:8795, opt-v8)\nUnified tx-server + tx-index + tx-resolver\nNVMe (/volume2): hot meta, delta 2.25B, live 205M\nHDD (/volume1): 1,115 ep archive, base BZTX02 594.3B"]
        Shred["shred-tx-archiver (:18001)\nLive shreds -> /volume1/shred-compact-v2"]

        CFd -->|"Loopback :8795"| NasSvc
        Shred -.->|"5s tip chunks"| NasSvc
    end

    Clients <-->|"HTTPS / H3"| WArch
    Clients <-->|"HTTPS / H3"| WR2
    Clients <-->|"HTTPS / H3"| WV3

    WArch <-->|"Direct CF mTLS+H2 :8443\nbz-2.blockzilla.dev"| R8443
    WArch <-->|"Direct CF mTLS+H2 :443\nr2-resolver.ferno.ag (live tx)"| R443
    WR2 <-->|"Direct CF mTLS+H2 :443\nr2-resolver.ferno.ag"| R443
    WV3 <-->|"Direct CF mTLS+H2 :2096\nv3-resolver.ferno.ag"| R2096
    WV3 <-->|"Direct CF mTLS+H2 :443\nr2-resolver.ferno.ag (live tx)"| R443

    WArch <-->|"Cloudflare Tunnel\n(cold tx/addr)"| CFd
    WV3 <-->|"Cloudflare Tunnel\n(cold tx/addr)"| CFd
    Val -->|"S3 Multipart\nlive chunks"| OurR2

    style CF fill:#2b1e10,stroke:#f6821f,stroke-width:2px,color:#fff3e6
    style BZ2 fill:#162436,stroke:#4ea8de,stroke-width:2px,color:#e6f1ff
    style NBG1 fill:#1c2a24,stroke:#3ddc97,stroke-width:1px,stroke-dasharray: 4 4,color:#e9fff6
    style NAS fill:#1f1c2e,stroke:#9d8df1,stroke-width:2px,color:#f0ecff
```

---

## 2. Physical Machines & Live Resource Inventory

| Machine | Hardware | Storage | Network Role | Active RPC Workload |
|---|---|---|---|---|
| **`bz-2`** (`213.239.141.61`) | AMD EPYC 9555P (64C / **128 threads**), **1.1 TiB RAM** (`727 GiB` avail, 0 swap) | `6.8 TB` NVMe (`5.0 TB` used, **`1.9 TB` free**) | **200 Gbps LACP `bond0`** (`2 × 100 Gbps`), TCP **BBR + `fq`**, direct CF-only UFW + native `rustls` mTLS+h2 on `:443`, `:8443`, `:2096`; `wg0` (`10.77.0.1`) for non-RPC validator/firewatch control only | 3 direct-mTLS resolvers (`20261221-direct` V2 + V3), green standby validator, Alpenglow bank stream, R2 chunk drainer |
| **`nbg1`** (`188.245.147.127`) | 4 vCPU, **7.6 GiB RAM** (`6.1 GiB` avail) | Local SSD | WireGuard peer `10.77.0.2` (`wg0`); **zero RPC DNAT rules** | **None (RPC removed)** — runs `bz-edge-proxy` `:2083` for non-RPC control plane (`alertd`, `btc`, `firewatch`) only |
| **Home NAS `Blockzilla-00`** (`blockzilla.local`) | Intel i5-1235U (12 threads), **7.5 GiB RAM** (`3.4 GiB` avail) | `/volume1`: `203 TB` HDD RAID (`56 TB` free)<br>`/volume2`: `7.3 TB` NVMe (`5.5 TB` free) | `cloudflared` tunnel (`tx-origin.blockzilla.dev` → `127.0.0.1:8795`); **not** on VPS WireGuard | Unified read-only cold archive (`blockzilla-get-transaction serve`, `opt-v8`, `962 MB` RSS) + `shred-tx-archiver` (`117 MB` RSS) |

---

## 3. Network Pipes, DNS & Security Boundaries

| Public / Internal Host | Cloudflare Routing | Transport to Origin | Origin Listener | Defense-in-Depth Auth & Security |
|---|---|---|---|---|
| `archive.blockzilla.dev`<br>`getblock.blockzilla.dev`<br>`gettransaction.blockzilla.dev` | CF Custom Domain (`AAAA 100::`, proxied) | Cloudflare Edge → `blockzilla-get-block` Worker (`placement: smart`) | CF Worker | Public GET for `/block` & `/tx`; API-key KV (`BZ_RPC_API_KEYS`) for protected routes; IP Access whitelist for bench VPSes |
| `r2.blockzilla.dev` | CF Custom Domain (`AAAA 100::`, proxied) | Cloudflare Edge → `blockzilla-get-block-r2` Worker (`placement: smart`) | CF Worker | Public GET (`BZ_GET_BLOCK_PUBLIC=true`, `BZ_HTTP_GET_ONLY=true`) |
| `blockzilla-get-block-v3...workers.dev` | CF `workers.dev` (`placement: smart`) | Cloudflare Edge → `blockzilla-get-block-v3` Worker | CF Worker | Public GET + POST (`BZ_GET_BLOCK_PUBLIC=true`); `/v3/*`, `/block-lite`, `/block`, `SURGICAL_TX` (`/v1/tx/*`), `POST /` JSON-RPC 2.0, `POST /v1/txs`, dual-origin `/v1/tx-status/*`, `/v1/address/*` |
| `r2-resolver.ferno.ag` | CF Proxied `A` → `213.239.141.61:443` | **Direct CF Edge → `bz-2` `bond0:443`** (`mTLS+h2`, BBR) | `blockzilla-personal-r2-resolver` (`CAP_NET_BIND_SERVICE`) | 1. Kernel UFW allows CF's 15 IPv4 CIDRs only (non-CF dropped)<br>2. Fail-closed `--public-tls-listen` requires CF Origin Pulls mTLS CA<br>3. Bearer token + generation/prefix pins |
| `bz-2.blockzilla.dev` | CF Proxied `A` + Origin Rule → `213.239.141.61:8443` | **Direct CF Edge → `bz-2` `bond0:8443`** (`mTLS+h2`, BBR) | `blockzilla-recent-get-block` | Same 3 layers: CF-only UFW + fail-closed CF Origin mTLS + Bearer token + generation/prefix pins |
| `v3-resolver.ferno.ag` | CF Proxied `A` + Origin Rule → `213.239.141.61:2096` | **Direct CF Edge → `bz-2` `bond0:2096`** (`mTLS+h2`, BBR) | `blockzilla-personal-v3-resolver` | Same 3 layers: CF-only UFW + fail-closed CF Origin mTLS + Bearer token + generation/prefix pins |
| `tx-origin.blockzilla.dev` | CF Tunnel CNAME (`*.cfargotunnel.com`) | `cloudflared` outbound QUIC/HTTP2 → `127.0.0.1:8795` | `blockzilla-get-transaction serve` | Read-only mode + Bearer token (`tx-origin-token`); **zero inbound ports / zero VPN access to personal NAS files** |

---

## 4. Cloudflare Workers & Storage Configuration

All three RPC Workers run with **`placement: { mode: "smart" }`**, **`nodejs_compat`** (`node:zlib` native C++ Zstd decompression), **`+simd128,+relaxed-simd,...`** WASM features, stripped custom WASM sections (`-380 KB`), `cpu_ms: 30000`, and `subrequests: 10000`.

| Worker | Codebase | Primary Archive Store | Direct `bz-2` Resolver Origin | Cold TX Origin | Key Active Capabilities |
|---|---|---|---|---|---|
| **`blockzilla-get-block`** | `blockzilla-prod-opt` (V2 unified, `2.53 MiB` / `883 KiB` gzip) | Foundation S3 (`solana-archive-data`, `compact-v2/blockzilla-20261004`) + R2 `blockzilla-get-block-index` (`finalized-chunks-canary/bz2`) | `https://bz-2.blockzilla.dev` (`:8443`) + live TX `https://r2-resolver.ferno.ag` (`:443`) | `https://tx-origin.blockzilla.dev` (Home NAS `:8795`) | Unified S3/R2 `get_range_with_meta`, `SURGICAL_TX` (`bz-2:8443` `GET /v1/index-page/{slot}` + Wave 2 parallel sigs + `POST /v1/resolve-ids`), single-join Edge Cache, isolate RAM caches (`SCHEMA`/`INDEX_PAGE`/`DENSE_HEADER`/`DENSE_PAGE`/`PUBKEY_TAIL`), dual-origin `tx-status`, native finalized `≥ 483,840,000` (epoch 1120+) |
| **`blockzilla-get-block-r2`** | `blockzilla-prod-opt` (same V2 WASM, `2.53 MiB` / `883 KiB` gzip) | R2 `blockzilla-sample` (`compact-v2`, 13 active R2 epochs — all with dense O(1) `BZSLOF1!` `archive-v2-slot-offsets.v1.index`) | `https://r2-resolver.ferno.ag` (`:443`) | — | `BZ_SLOT_INDEX="dense"`, `SURGICAL_TX` (`bz-2:443` `GET /v1/index-page/{slot}` + Wave 2 parallel sigs + `POST /v1/resolve-ids`), RAM-gated `getBlock` prefetch, isolate RAM caches, 1-yr immutable Edge Cache |
| **`blockzilla-get-block-v3`** | `blockzilla/` (**V3 sunset target — full V2 parity**) | R2 `blockzilla-sample` (`compact-v3` 4 epochs — minimal 6-file layout: **`slot_offsets.bin`** `BZSLOF2!` `48 B/slot` `19.78 MiB` + `BZBHR001` unified `blockhash_registry.bin` + `BZ_SIGNATURES_PREFIX=compact-v2`; zero `archive-v2-blocks.index`, zero `archive-v2-meta.wincode`, zero `prev_blockhash_tail.bin`) | `https://v3-resolver.ferno.ag` (`:2096`) + live TX `https://r2-resolver.ferno.ag` (`:443`) | `https://tx-origin.blockzilla.dev` (Home NAS `:8795`) | `BZ_SLOT_INDEX="dense"` (`slot_offsets.bin` `BZSLOF2!` `1,024`-slot `48 KiB` pages + exact `frame0_compressed_len`), `BZV3RES1` packed flat pubkeys (`refs_sha256`), 4-frame selective reads (`/block-lite`, `/v3/frame0`, `/v3/signatures`), **V3-native `SURGICAL_TX`** (`bz-2:2096` `GET /v1/index-page/{slot}` + Wave 2 parallel sigs + `POST /v1/resolve-ids` + Frame 1..3 prefix stop), **dual-origin `tx-status`**, `POST /` JSON-RPC 2.0 + `POST /v1/txs`, shared `blockzilla-rpc-render`, `3.3 MiB` stripped WASM (`1,173 KiB` gzip) |

### R2 Buckets (`blockzilla` Cloudflare Account)

| Bucket | Purpose | Prefixes / Contents |
|---|---|---|
| **`blockzilla-sample`** | Primary personal archive (V2 + V3) | `compact-v2/epoch-*` (13 active epochs, `blocks.zstd` + `signatures.bin` + registries + **`archive-v2-slot-offsets.v1.index` `BZSLOF1!` O(1) dense index with `previous_blockhash` & all-zero skipped-slot canary**), `compact-v3/epoch-{100,500,800,1100}` (4-frame V3 blocks + **`slot_offsets.bin` `BZSLOF2!` `48 B/slot` `19.78 MiB` sole index** + **`BZBHR001` merged `blockhash_registry.bin`**; legacy `archive-v2-blocks.index`, `archive-v2-meta.wincode`, `archive-v2-slot-offsets.v1.index`, and `prev_blockhash_tail.bin` deleted) |
| **`blockzilla-get-block-index`** | Live finalized chunks & serving index | `finalized-chunks-canary/bz2` (4,096-slot chunks drained from `bz-2`), `serving/foundation-resolution-*` |
| **`blockzilla-shred-compact-v2`** | Ephemeral live shred chunks | Short-retention live tip buffers |
| **`blockzilla-rpc-race`** / **`zilla-replay-dashboard`** | Auxiliary benchmark & dashboard assets | Non-RPC serving |

---

## 5. Services Running on `bz-2` & Home NAS

### `bz-2` Direct-mTLS RPC Resolvers (all `mimalloc`, `FxHashMap`, `mmap` zero-syscall, 12-ahead `_mm_prefetch`, TLS Zstd scratch, 2s throttled `fstat`, `250 ms` permit queue, `--max-concurrent 512`, `--cache-mib 0`, fail-closed `--public-tls-listen`)

| Systemd Unit | Release Binary | Ports (`lo` / `bond0` mTLS+h2) | Mirror & Sidecars | Live RSS | Notes |
|---|---|---|---|---:|---|
| **`blockzilla-personal-r2-resolver`** | `resolver-unified-20261221-index-page` | `127.0.0.1:18963` / **`213.239.141.61:443`** | `personal-r2/mirror` — **13 R2 epochs** (+6 local, `18 GB`), `slot-refs` | `6.4 GiB` *(cgroup `40G/48G`)* | `AmbientCapabilities=CAP_NET_BIND_SERVICE`; hosts in-process `BankFeedTxTailer` → **50M-entry SWMR `HotTxRing`**, inline `< 1 µs` `GET /v1/index-page/{slot}` (`BZIP`), and `POST /v1/resolve-ids` (`BZID`→`BZIR` `mmap` batch lookup) |
| **`blockzilla-recent-get-block`** | `resolver-unified-20261221-index-page` | `127.0.0.1:18962` / **`213.239.141.61:8443`** | `source-v1` — **92 Foundation epochs** (`100 GB`) | `21 MiB` *(cgroup `48G/64G`)* | `--startup-verify metadata`, `--recent-config` (live finalized blocks), `--archive-miss-dir`, inline `< 1 µs` `GET /v1/index-page/{slot}` (`BZIP`), and `POST /v1/resolve-ids` (`BZID`→`BZIR`) |
| **`blockzilla-personal-v3-resolver`** | `resolver-v3-20261221-slot-offsets` | `127.0.0.1:18964` / **`213.239.141.61:2096`** | `personal-v3/mirror` — **4 epochs** (`100, 500, 800, 1100`, `5.9 GB`, **6 files/epoch**: `slot_offsets.bin` (`BZSLOF2!`), `frame0.zstd` (`BZF002`), `blockhash_registry.bin` (`BZBHR001`), `registry.bin`, `registry.mphf`, `vote_hash_registry.bin`) | `98 MiB` *(cgroup `24G/32G`)* | Serves `BZV3RES1`, `/v1/frame0`, `/v1/pubkey-id`, inline `< 1 µs` `GET /v1/index-page/{slot}` (`BZIP` from `slot_offsets.bin`), and `POST /v1/resolve-ids` (`BZID`→`BZIR`) from `mmap` (`0` `pread`) |
| **`blockzilla-cf-ufw-sync.timer`** | `/usr/local/sbin/sync-cloudflare-ufw-origin.py` | Weekly (`Sun 03:30 UTC`) | Syncs `cloudflare.com/ips-v4` → `CF Origin mTLS` UFW rules | oneshot | Strict `IPv4Network` validation, `10..100` CIDR sanity guard, add-before-delete zero-gap diff sync |

### Home NAS (`Blockzilla-00`) RPC Processes

| Process | Release / Binary | Port | Live RSS | Storage & Mode |
|---|---|---|---:|---|
| **`blockzilla-get-transaction serve`** | `tx-server-20261220-opt-v8` | `0.0.0.0:8795` | `962 MB` | Single unified Rust process (`tx-server` + `tx-index` + `tx-resolver`); `--read-only`, `--http-archive-mode manual` (100% offline default, opt-in R2 fallback via query param). Hot metadata + `2.25B` delta + `205M` live + latest 10 `BZAX02` on `/volume2` NVMe; `1,115`-epoch archive + `594.3B` base `BZTX02` + `382` `BZAX02` on `/volume1` HDD. |
| **`shred-tx-archiver`** | `shred-tx-archiver run` | `:18001`, `:19090` | `117 MB` | `Nice=10`; writes live mainnet shreds to `/volume1/blockzilla/shred-compact-v2`. |
| **`cloudflared`** | `tunnel --no-autoupdate run` | loopback | `5 MB` | Exposes `tx-origin.blockzilla.dev → 127.0.0.1:8795` while keeping LAN/personal files isolated. |

---

## 6. Hot-Path Data Flows

### Block & Transaction Fetch Paths (V2 Production vs V3 Next-Gen)

```mermaid
flowchart TD
    Req["Incoming Worker Request"] --> Edge{"CF Edge Cache\n(1yr immutable)"}
    Edge -->|"HIT"| Hit(["Return Cached Response\n(18.9k+ tx / 1.6k+ JSON block RPS)"])
    Edge -->|"MISS"| Kind{"Request Type"}

    Kind -->|"Single TX (<=4 txs)\nV2 & V3 SURGICAL_TX"| Surg["1. RAM 256-row page -> bz-2 GET /v1/index-page (7-40ms, 0 R2/S3) -> O(1) dense BZSLOF1!\n2. Parallel: blocks.zstd + speculative 512B-1408B sigs (tx<=8)\n3. bz-2 POST /v1/resolve-ids (7-11ms, 0 R2/S3 registry GETs! 37.0k cold peak RPS)"]
    Kind -->|"Full Block (V2)"| V2Par["Parallel:\n- Direct CF mTLS -> bz-2 :443/:8443 (~19-23 ms, SLOT_REFS)\n- Prefetch blocks.zstd + signatures.bin (R2 or S3)"]
    Kind -->|"Full / Lite Block (V3)"| V3Par["Parallel:\n- Direct CF mTLS -> bz-2 :2096 (~28 ms, BZV3RES1 flat pubkeys)\n- Prefetch Frame 0..3 (Full) or Frame 0..2 (Lite)"]
    Kind -->|"/v3/frame0 or /v3/signatures"| V3Fast["Direct CF mTLS -> bz-2 :2096 mmap Frame0 (+ MPHF)\n0 R2 reads (/frame0) or 1 sig range (/signatures)"]
    Kind -->|"tx-status / getTransactionStatus"| TxPlan["Dual-Origin Smart Router\nRecent/Live -> bz-2 :443 HotTxRing (RAM)\nHistorical / pre-e1065 votes -> Home NAS :8795"]

    Surg --> Render["Shared blockzilla-rpc-render\nWASM SIMD128 + node:zlib + U8_DEC_LUT + JSON_ESCAPE_LUT"]
    V2Par --> Render
    V3Par --> Render
    Render --> Fill["Stream JSON / Wincode + Async Edge Cache Put"]
```

---

## 7. Measured Performance Baselines (Live-Verified)

| Layer / Workload | Measured Throughput / Latency | Notes |
|---|---|---|
| **`bz-2` Direct `SLOT_REFS` (loopback)** (`opt2`, 10.5k slots / 21 ep, `--cache-mib 0`) | **`64,455 RPS`** (`4.11 GiB/s`, `p50 = 1.06 ms`, `0` `pread`, `0` errors) | Single-slot `table_resolve` CPU `105 µs` (`slot=216000500`) |
| **`bz-2` Direct V3 `BZV3RES1` (loopback)** (`v3-opt2`, `FRAME0`, `--cache-mib 0`) | **`74–103 µs`** `table_resolve` CPU, **`175–207 µs`** total CPU, `0` `pread` | `-28% to -39%` `table_resolve` vs pre-`opt2`; `encode` (`~95 µs`) is ~90% hardware SHA-NI over 155 KB |
| **`r2.blockzilla.dev` 100% Cold Full `getBlock` `.bin`** (20 ep, `c=6144`, 40k untouched slots, **direct `bz-2:443`**) | **`13,757.4 RPS` overall / `25,900.0 RPS` peak 0.5s** (`2,494 MiB/s` avg / **`42.51 Gbps` peak RX**, **`p50 = 229.1 ms`**, **`p99 = 736.8 ms`**, `0` errors) | **`15.07 Gbps`** peak direct `bz-2` `bond0` egress on only **`10.5–16.8 / 128`** cores (`8–13%` CPU, `334 µs/blk`, `0` `pread`, `0` cgroup throttles; `100,000/100,000` `200 OK` across `c=3072..6144`) — **14.3× sustained / 27× peak RPS** vs old `1.30 Gbps` `nbg1` WireGuard (`959 RPS`, `p50 663 ms`, `p99 2,382 ms`). Home NAS 10G fiber solo (IPv6): **`3,835.8` avg / `5,010.1` peak RPS** (`7.58 Gbps`, `0` errors). |
| **`blockzilla-get-block-v3` 100% Cold `getBlock` `/v3/frame0`** (4 ep, `c=10240`, 100k untouched slots, **direct `bz-2:2096`**) | **`72,282.8 RPS` avg / `111,584.9 RPS` peak 0.5s** (`425 B` gzip, **`p50 = 78.6 ms`**, **`p99 = 189.6 ms`**, `0` errors) | **Exact `+100,000` live `bz-2:2096` `mmap` Frame 0 lookups**, `0` R2 reads, `0` disk `pread`s; `/v3/header` (40k cold, `c=6144`): **`57,354` avg / `79,660` peak RPS** (`p50 = 49.8 ms`) |
| **`blockzilla-get-block-v3` 100% Cold `getBlock` `/v3/signatures`** (4 ep, `c=6144`, 40k untouched slots) | **`18,211.7 RPS` avg / `31,283.2 RPS` peak 0.5s** (`17.50 Gbps` RX, `69 KB` gzip, **`p50 = 197.8 ms`**, **`p99 = 555.1 ms`**, `0` errors) | `bz-2:2096` Frame 0 + 1 R2 `signatures.bin` range, zero `blocks.zstd` decode |
| **`blockzilla-get-block-v3` 100% Cold `getBlock` `/block-lite` `.json`** (4 ep, gzip, `c=1024`, 8k untouched slots) | **`3,519.7 RPS` avg / `4,736.6 RPS` peak 0.5s** (`9.87 Gbps` gzipped JSON, `266 KB` avg, **`p50 = 220.5 ms`**, **`p99 = 532.9 ms`**, `0` errors) | Frame 0–2 only (skips Frame 3 logs/inner-ix) — **5.4× faster** than full `.json` |
| **`blockzilla-get-block-v3` 100% Cold Full `getBlock` `.bin`** (4 ep, `c=6144`, 20k untouched slots, **direct `bz-2:2096`**) | **`6,169.9 RPS` avg / `22,092.9 RPS` peak 0.5s** (`40.39 Gbps` peak RX, `230 KB` avg, **`p50 = 298.5 ms`**, **`p99 = 864.0 ms`**, `0` errors) | `BZV3RES1` + R2 (`0` `pread`, `0` `wg0` RPC traffic) |
| **`blockzilla-get-block-v3` 100% Cold Full `getBlock` `.json`** (4 ep, gzip, `c=256`, 1k untouched slots) | **`652.8 RPS`** (`348 MiB/s` / **`2.92 Gbps`** gzipped JSON, **`p50 = 242.2 ms`**, **`p99 = 866.4 ms`**, `0` errors) | Full multi-MB JSON rendered + gzipped inside Workers from 4-frame V3 + `BZV3RES1` |
| **`r2.blockzilla.dev` 100% Cold Full `getBlock` `.json`** (20 ep, gzip, `c=256`, 1k untouched slots) | **`534.4 RPS`** (`164 MiB/s` / **`1.37 Gbps`** gzipped JSON, **`p50 = 190.2 ms`**, **`p99 = 810.7 ms`**, `0` errors) | Warm Edge Cache `.json` (`c=256`): **`1,642.6 RPS`** (`532 MiB/s` / **`4.46 Gbps`**, `p50 = 77.8 ms`, `p99 = 293.7 ms`) |
| **`blockzilla-get-block-v3` 100% Cold Single-TX** (`SURGICAL_TX` + `bz-2` `POST /v1/resolve-ids` + `64 B` surgical sigs + V3 prefix stop, 4 ep, 90k untouched slots) | **`.json` (`c=8192`, 30k): `13,175` avg / `24,350` peak RPS (`p99 = 755.7 ms`)**<br>**`base64` (`c=8192`, 30k): `15,424` avg / `23,974` peak RPS (`p99 = 783.9 ms`)**<br>**`.bin` (`c=10240`, 30k): `11,491` avg / `24,038` peak RPS (`p99 = 1,535 ms`)** | Exact **`+90,000` `< 1 µs` `bz-2:2096` `POST /v1/resolve-ids` calls** (`0` disk `pread`s, **`0` R2 registry/blockhash/vote GETs** — `4–6×` fewer R2 Class B ops, `-15% to -28%` `p99` vs pure-R2 `27.2k` peak). Warm Edge `.bin` (`c=8192`, 60k): **`81,808` avg / `119,850` peak RPS** (`p50 = 21.5 ms`). |
| **`blockzilla-get-block-v3` Dual-Origin `/v1/tx-status`** (Legacy + V0 + V1 Alpenglow) | **100% Cold Live `.bin` (`c=6144`, 25k unique): `34,570` avg / `49,939` peak RPS (`p50 = 33.8 ms`, `19 B`)**<br>**100% Cold Live `.json` (`c=6144`, 25k unique): `17,718` avg / `49,760` peak RPS (`p50 = 38.3 ms`)**<br>**Warm Edge `.bin` (`c=8192`, 60k): `95,349` avg / `119,668` peak RPS (`p50 = 21.3 ms`)** | Cold live hits **`bz-2:443` SWMR `HotTxRing`** directly (`origin=live`, `0` NAS hops, `0` errors); Cold Historical Home NAS NVMe Delta (`c=64`, 500 unique): **`582.4` avg RPS** (`p50 = 77.5 ms`, `p99 = 262.9 ms`, `0` errors). |
| **`r2.blockzilla.dev` 100% Cold Single-TX** (`SURGICAL_TX` + `bz-2:443` `index-page` + Wave 2 parallel sigs + `resolve-ids`, 4 ep, virgin slots) | **`.json` (`c=8192 --conns 512`, 30k): `20,096.3` avg / `37,035.7` peak RPS (`p50 = 221.4 ms`, `p99 = 560.8 ms`)**<br>**`.bin` (`c=64`, 500): `p50 = 218.9 ms`, `p99 = 582.6 ms`**<br>**`.bin` (`c=8192 --conns 512`, 15k): `10,914` avg / `16,519` peak RPS (`p50 = 278.8 ms`, `p99 = 886.1 ms`)** | **`+46%` avg / `+40.5%` peak cold RPS**, **`-30.4%` `p50`**, **`-32.5%` `p99`** vs prior `13.8k avg / 26.4k peak / 830.7 ms p99`; `53,354` `index_page_lookups`, `53,505` `id_batch_lookups`, `0` disk `pread`s, `0` errors. Cold `getBlock` (`?transactionDetails=none`, `c=64`, 200): **`p50 = 199.9 ms`, `p99 = 475.0 ms`** (`1.57 Gbps`, `0` errors). |
| **`blockzilla-get-block-v3` 100% Cold Single-TX** (`SURGICAL_TX` + `bz-2:2096` `index-page` + Wave 2 parallel sigs + `resolve-ids`, 4 ep `100/500/800/1100`, 20k virgin slots) | **`.json` (`c=8192 --conns 512`, 20k): `12,304.0` avg / `25,038.6` peak RPS (`p50 = 376.6 ms`, `p99 = 1,013.0 ms`, `0` errors)** | `27,960` `index_page_lookups`, `28,003` `id_batch_lookups`, `0` disk `pread`s, `100%` byte-for-byte JSON parity with V2 R2 and V2 Archive. |
| **`archive.blockzilla.dev` 100% Cold Single-TX `.json`** (Foundation S3 + `bz-2:8443` `index-page` + Wave 2 parallel sigs + `resolve-ids`, 4 ep, 200 virgin slots, `c=32`) | **`26.6` avg / `41.9` peak RPS** (**`p50 = 991.3 ms`**, **`p99 = 2,064.2 ms`**, `0` errors) | **`-43.2%` `p50`**, **`-38.7%` `p99`**, **`+71.6%` avg RPS** vs prior `1,745 ms p50 / 3,369 ms p99 / 15.5 RPS`; exact `+200` `index_page_lookups` & `+200` `id_batch_lookups` (`0` `pread`s, eliminates all 7 sequential Tokyo S3 index bisection hops!) |
| **`r2.blockzilla.dev` Warm Edge Single-TX** (public HTTPS) | **`18,965` sustained `200 OK` RPS** (`p50 = 24.8 ms`, `p99 = 53.9 ms`, `0` errors) | Peaked `27,052` OK RPS before CF L7 DDoS auto-mitigated at `32.2k` RPS |

---

## 8. Codebase Layout & V2 → V3 Consolidation Plan

| Repository | Status | Owns |
|---|---|---|
| **`blockzilla-prod-opt/`** | **Production V2 (Full Optimization Parity)** | `blockzilla-get-block` (`archive.blockzilla.dev`), `blockzilla-get-block-r2` (`r2.blockzilla.dev`), `bz-2` `:443` & `:8443` (`resolver-unified-20261221-resolve-ids`), Home NAS `tx-server` (`opt-v8`), `SURGICAL_TX` (`64 B` sigs + `POST /v1/resolve-ids`), dual-origin `tx-status` + `HotTxRing` |
| **`blockzilla/`** | **Active V3 Sunset Target (Full V2 Parity Live)** | `blockzilla-get-block-v3` (with `SURGICAL_TX`, `64 B` sigs + `POST /v1/resolve-ids`, dual-origin `tx-status`, `unified_rpc`, `tx_render`), `bz-2` `:2096` (`resolver-v3-20261221-resolve-ids`), shared `crates/blockzilla-rpc-render` + `crates/tx-locator-wire`, Canonical Compact V3 4-frame format + `BZV3RES1` + `frame0` + `registry.mphf` |

### Remaining V2 → V3 Sunset Items
1. **Consolidate `bz-2` resolvers (`:443`, `:8443`, `:2096`)**: embed `HotTxRing` + `BankFeedTxTailer` into V3 `blockzilla-resolution-service` (or run one multi-prefix V2+V3 catalog) so `bz-2` collapses from 3 resolver services back to **1 unified resolver** serving both `compact-v2` (Foundation + legacy) and `compact-v3` (new epochs).
2. **Custom domain for V3 Worker**: bind a clean hostname (e.g., `v3.blockzilla.dev`) alongside `r2.blockzilla.dev` and `archive.blockzilla.dev` — this also unlocks Cloudflare Edge `caches.default` on V3 (currently disabled on `*.workers.dev`) for index pages and immutable responses.
3. **Optional V3 `SURGICAL_TX` no-meta optimization**: when a client requests a transaction without logs/inner-instructions, skip decoding V3 Frame 3 completely.
4. **Home NAS live tip NVMe polish**: optionally move `shred-compact-v2` writes from `/volume1` HDD to `/volume2` NVMe so the NAS live tip path touches zero spinning disks, and keep `cloudflared` as the NAS isolation boundary.
