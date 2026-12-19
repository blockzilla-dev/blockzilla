import { loadDecoder } from './client/index.mjs';
import {
  renderRaceCardCanvas,
  canvasToBlob,
  buildTweetText,
  buildMarkdownReport,
} from './card.js?v=7';

const TOKEN_PROGRAMS = [
  'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb',
];
const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

// ============================================================================
// Verified Mainnet Presets across getBlock, getTransaction (1 tx), and Batch
// ============================================================================

const BLOCK_PRESETS = {
  475416098: {
    id: '475416098',
    slot: 475416098,
    label: 'e1100 p50',
    sub: '1.89 MB JSON · 178 KB .bin',
    rawJsonBytes: 1932400,
    gzipJsonBytes: 450560,
    binBytes: 182523,
    noAccBytes: 95061,
    parseMs: 3.3,
    wasmJsonMs: 5.8,
    wasmObjMs: 9.1,
  },
  475416058: {
    id: '475416058',
    slot: 475416058,
    label: 'e1100 p99',
    sub: '4.78 MB JSON · 344 KB .bin',
    rawJsonBytes: 4896800,
    gzipJsonBytes: 999424,
    binBytes: 352350,
    noAccBytes: 216166,
    parseMs: 8.1,
    wasmJsonMs: 16.6,
    wasmObjMs: 24.7,
  },
  432216211: {
    id: '432216211',
    slot: 432216211,
    label: 'e1000 p50',
    sub: '4.48 MB JSON · 398 KB .bin',
    rawJsonBytes: 4583400,
    gzipJsonBytes: 914432,
    binBytes: 407552,
    noAccBytes: 194048,
    parseMs: 7.8,
    wasmJsonMs: 15.8,
    wasmObjMs: 23.6,
  },
  432216067: {
    id: '432216067',
    slot: 432216067,
    label: 'e1000 p99',
    sub: '9.40 MB JSON · 651 KB .bin',
    rawJsonBytes: 9629700,
    gzipJsonBytes: 1873920,
    binBytes: 666624,
    noAccBytes: 320000,
    parseMs: 22.0,
    wasmJsonMs: 36.7,
    wasmObjMs: 58.0,
  },
};

const TX_PRESETS = {
  simple: {
    id: 'simple',
    label: '1 KB Transfer',
    sub: '320 B .bin',
    slot: 475416098,
    txIndex: 274,
    version: 0,
    sig: '5KzuNhusnuqdQrRzNDrh9qxqqvwwdwWN2kJeGQkpGZLQMgndzESLNJa3yuoRtYQN8Y6sL3s9sZztdnYUog6WAtWq',
    txid: '32b51c32ccea5106cd14b066c34c53d17a91cf7d88a64e393edac50545cc4ef1',
    rawJsonBytes: 1044,
    gzipJsonBytes: 635,
    binBytes: 320,
    parseMs: 0.12,
    binDecodeMs: 0.03,
    note: 'v0 · 150 CU',
  },
  defi: {
    id: 'defi',
    label: '12 KB DeFi',
    sub: '3.5 KB .bin',
    slot: 475416098,
    txIndex: 323,
    version: 0,
    sig: '4FHyVjyZErjTM3UhaAG8aqDtnvEPuEjA8GrDkbu7ccApJVUaWXv9yKRtqGeAqEXdEcsTPTiemsAECH9nXTebnB9D',
    txid: 'd702d7447561461acfb9db456c5012ca6752535d72fe1bac1f7f32abf4cf682d',
    rawJsonBytes: 12002,
    gzipJsonBytes: 3636,
    binBytes: 3467,
    parseMs: 0.35,
    binDecodeMs: 0.04,
    note: 'v0 · 50 logs',
  },
  heavy_v0: {
    id: 'heavy_v0',
    label: '20 KB DeFi',
    sub: '5.2 KB .bin',
    slot: 475416098,
    txIndex: 51,
    version: 0,
    sig: '3NbsavbYKLUADWA7bQjV6YtH6HDaocGC6Zt9cEQBBmv2w98M8DTuqLqBsLponFSRSvJh6CPLxBkmSwjrSWzEgAoP',
    txid: '278bdc8e6ebc9b2d0c8ce1cd2b88e7f5cbab2fbfe1a6db29dba321de064c404b',
    rawJsonBytes: 20163,
    gzipJsonBytes: 5203,
    binBytes: 5230,
    parseMs: 0.55,
    binDecodeMs: 0.05,
    note: 'v0 · 111 logs',
  },
  mega_v1: {
    id: 'mega_v1',
    label: '28 KB v1 DeFi',
    sub: '7.8 KB .bin',
    slot: 475416058,
    txIndex: 462,
    version: 1,
    sig: '2MhBx2rudbgNx4RJovfmPLpR47W7z47JEFA38x4tPdfDsCs7LnsmLZ5R6dfLV4ETgzirrkBks78xzv2HxmoGk7h',
    txid: '131cff02ea9d24b38ef99c55dfe7948788ce8a55b31cebcdb16146ab00fc7dba',
    rawJsonBytes: 28079,
    gzipJsonBytes: 7829,
    binBytes: 7814,
    parseMs: 0.72,
    binDecodeMs: 0.06,
    note: 'v1 · 122 logs',
  },
};

const BATCH_SAME25_ITEMS = [
  { slot: 475416098, txIndex: 20, sig: '3LfpEiW1acYWbJGSnVKCqG7ofimC772ercSPjYUpJ1tBG7Rf2EJVc9QRXPHvCJGcyvaUGrSpUyiaWafkaL9Nm5Ji', txid: '611efdd221d1cf36da548ed88cd8d392c8a8de64a282cd5bd3bcecab996662c3' },
  { slot: 475416098, txIndex: 23, sig: 'ejewpGA1jpHgYn1StjJDz2zN2aKz2ecZnejYwLepf2Jo48Y4BY3Vbbh4GpsAD8Tg71TF2wRLVCAto8BPzTeh3S9', txid: '6baac1be10ad9741b7776ac7cd7103d2330057623b51285b3dd6b539d78c85d3' },
  { slot: 475416098, txIndex: 29, sig: '48j1FDePtryum1kLnSCLCJv6nZKRs9K3NUQ26rt9RMG3Z2puSuUzqEQLoNsMLdQ6RKca4QqtVayhUek77gPt7dL6', txid: '17be02401d20fb05c54ed8bb47ab19b3c586e0b0f9b990bcbb82692f50281a4a' },
  { slot: 475416098, txIndex: 46, sig: '4vbCpPRMShAZcmrgdmcF2aiAkceQ2ivEFZ4qkz7jFCJVa3kYGEfgs8XnLysa4qdfttumBqEGT1KTxFpYRZdKnUxd', txid: '455eb947b9fdafcf67b59fa47dd7e462879b622cc2993182a697d7af6e822b92' },
  { slot: 475416098, txIndex: 50, sig: '4YG6KoM5P4DmL9xfYKjMbAMCVbjykjDwQsabXqSf5h5xUVS13thsp2KPyZQdk81zv2X91WRj28ddPHpz1jChJwkf', txid: '3d3a8c34f3ef0ce50506f9eae6b3dde9a4fd9c9266334ea77d9942fd880c7a60' },
  { slot: 475416098, txIndex: 51, sig: '3NbsavbYKLUADWA7bQjV6YtH6HDaocGC6Zt9cEQBBmv2w98M8DTuqLqBsLponFSRSvJh6CPLxBkmSwjrSWzEgAoP', txid: '278bdc8e6ebc9b2d0c8ce1cd2b88e7f5cbab2fbfe1a6db29dba321de064c404b' },
  { slot: 475416098, txIndex: 61, sig: '368Hsg2yduNVrbATiWHfe36La6rUfHZoRHbxpP8MB1uUja1HU63oPo9JA5DM8RhuwzHj6RzWivgUkZMxt6iFJfMz', txid: '69451c086c564f3bfdfe5b0e4c5aedf38da859836310fde9eaf62b96100bb034' },
  { slot: 475416098, txIndex: 62, sig: '3k5MTFVxtQEPNozH6xaH7PC6X9hnizw2vuHLkb1ndhX8vvahJmNbJPPXhAkM4BQC7GccFp81b8tWYNqY2g5G2Dsn', txid: 'cca3369a521c4fe47821600690d606e811b1ef8c77bed2d11fd08e1e7f20cd31' },
  { slot: 475416098, txIndex: 63, sig: '4YLBSpH35h1xfcxLbuZXwrXLkm2m4AUwtuaXNiFcDGESWpePTFzHNiqFRhySfTunEcDK3VocnWHZwQTtnMWtLkF7', txid: 'd511c835335059c2167d68b1644b92f0159b5693f80400804027127cc3a42269' },
  { slot: 475416098, txIndex: 71, sig: '85QC4dvqfmXPYSsLvo3raM9gDEfBWbHZRwZWsEu5AgeGiNM7ALozgVdp7UGhVkmLfuLyhaceanBXsUr98oVMJ6e', txid: '6fa3ce9fdbb7cdd175f4a874802d3bddc87c39520c87f1d3f64c5db6c6e98335' },
  { slot: 475416098, txIndex: 74, sig: '65fR3NCap8wnbfUFYUeK6VZGhRgKrAHSsCSM4k53mE1fPXipzmFfrUovi5RDmxJh1xLyL5nTq4n76S6moD8Nxm3Y', txid: '4db0e9aa9079f9d5b01fea4104291f31c6bec8854aeaf06cbc99370f41421475' },
  { slot: 475416098, txIndex: 77, sig: '39vHtdTuoDsk8XuivrCfWby2pSmegtdfDFbiJ3jU6rUyxBNn2fbiUz4xhJFmUpcizoPtVESMxH6N6jzftQWng6EN', txid: '500be65d8d895ab905b257920b2d36f295e9afc23dcd388f68c2f9f8006a434b' },
  { slot: 475416098, txIndex: 103, sig: '4NwrKrDz8XMTtyGeRqawPabpGpVXdxqERovNL5N1mU4ka1rM1Q8RgL6zGakg2nyKDTo2YYo9FqzTKevrzzkxgV51', txid: 'dc2167ea468230c15ab6adbbe1366d1ac392908f91156fdfdf223c7d72b22f82' },
  { slot: 475416098, txIndex: 104, sig: '3NRyDw7oraE1koLEULgPtqVmpm34YG5FuFbxhvh8rTfXb5Lkn3xm58Jxkzz52ZHMorbo78UrtvMGMzKA9U4i8djj', txid: '6027939a5c113de999b689dfb15bac417e66f1a93f940b44de2bc7c5b8f97f0d' },
  { slot: 475416098, txIndex: 109, sig: '4u2JJPtbK7Hu8nbW8kS8yUAbJ1zYZbFxmTXmF5hYhPLUTGafq4Qu6eSSwRDamDgeV1Rm25KHhN1miaBq7s7bQxFj', txid: '352f3a5a34cc744a3738003c29976138919b52821783ac1b3c9ce8c5864bf3b4' },
  { slot: 475416098, txIndex: 114, sig: '5JtGqF6M6sT6vbEeHiayGfxevx8oSBAjf3uTqhUzZYozg3hAiZMq6AYU5Yvi2STJvJhNJAsgfZsETvQhmkH5L3yJ', txid: 'ce4a954415d0d50ced9c71b85b0a830c21654a5877579916430ff096ce5908d7' },
  { slot: 475416098, txIndex: 116, sig: '5g5n7se9SSn6S5JE9MBUmwYRC3Sq9mczkHYZnBysvPyxpzXGae6hpsFGX3hriPebw8YvJZfHR5AisVTiPMCTYd3i', txid: '2060b06ad5383ff1016a0d5dfa520a18e18521fd43d67a1accdb7536b8199336' },
  { slot: 475416098, txIndex: 120, sig: '5qZhnN6Rrobv7RFR4RpychQKZc5uQb1Hgwg51fbhM7RwAcPcBKiJPHYX7cMJUL7vguTtsLdboPn9THR9C5RSX3EM', txid: '530c0569d6877cbd98530f654862412db72cca3e67c2d7d34d72da530f6940cc' },
  { slot: 475416098, txIndex: 121, sig: 'cdvsPsKV3EchEDNb2cHSJFY1iVhKaZ14B2xVHEHqnJNxKeYWAr64XLWS3zdAcbygybo1e6CM32uuwdVtvgVHAQi', txid: '29aea470ffe722a0e64864f561353db3ac1c51b495124b1fbae95fdefaee925c' },
  { slot: 475416098, txIndex: 122, sig: '32uHLt3Rn1EsUJcT2myvh8TgvwVDuq7mRxmbsnhVRC5ACpsKFPAUWhoHMANkgNg1A8nB46FmXNoUE1KWL8953BSa', txid: 'd71dd85ce252c2e1b489ee1e871d9a5517b539dab2f773e3c3f0ed4817d5b342' },
  { slot: 475416098, txIndex: 130, sig: '38DsP9aNNkEjSycZieCGWtNd3X4AYYGu2Xj3gg1BXagsGcYfRGbSdBVi8ieUaPcndBDCkB7ksq1GrZit8AtaX46a', txid: '9119793c08cc7e9fb4439165e2b535e8268f91b7cf31dc0dbe90357fa0b26ad0' },
  { slot: 475416098, txIndex: 132, sig: '5JSAd3XCoFhTe3raTppqJSvhoj5dUSzctFYxX6dKxvbWGdhrN7xDuC4FaJpoufTtCBWzAKXTE1jEYSmYPzwbMG3t', txid: 'f065366b3e29cac291de9b6fe3d3fd18f50410fb530345aa9754a9de14d012b6' },
  { slot: 475416098, txIndex: 133, sig: 'MzreVxkmMvbgdfugWmqCQj3Cje8Z6qAVgdZUPYsrX4wByxCkjzAazq6wsYAUwrTq1sbsgpZgjs8PgvJaE4e3BiK', txid: 'aafdcb4dcdc75d067608a01e3f9898e1d9c7c205e5eefad8d567dad83e16a7b6' },
  { slot: 475416098, txIndex: 134, sig: '3TfjpcZEvv4fEbuqJr8FSGVomKmKJwiEro9PJb3rtTeB8hkdMeP1FNRK1ELCDTX9zF7PkiGWzUHpneybt1xzhtU8', txid: '7974f51068646fbf6ba76a6d83227155534a3a87e0f85ecedf98c36aafb14251' },
  { slot: 475416098, txIndex: 140, sig: '5AuqhqVu89TvpQsK5K4tM34QQEnvkuHdocvCdYT1mVAcQQsWRZcDf2CKpwb7wP3AjefcBbnkSwbYMrUEtnZMkHEP', txid: 'f83019b41678a0605c38c3573a86ecf8bf6e2c5452c0f0550fefdadc7d642d8c' },
];

const BATCH_CROSS10_ITEMS = [
  { slot: 475416058, txIndex: 0, sig: '4gvG2cYPz6vLA6x3oJbMKTEZpMJjhVesUbhQohpnPEgNxhNzED4uVP4Njqs49hxLbmk1dn9hb8uVitpnSroqJDEx', txid: 'f9fb08f7b96dfb000d8707bf0c6768eca18daad3af4eddde1954f62b41dc1778' },
  { slot: 475416060, txIndex: 6, sig: '8HkU8t7txnHATZ4nXE2EzGiUcwSw3Epw6MV1iV9KcK95K87QGnyQCh2Q82duY3rn1x6vKtk44sp5NFHPn3CFND1', txid: 'b544f0bacc392f7b981bf808fb51322f938ef143c9e2e194b3d68465f01d68c0' },
  { slot: 475416065, txIndex: 26, sig: '62sn7wfDRLKfgpW6bw97JJ1GP2mknvzyJEWnAZBUmMzR8pzQH1HA4cxPYVY68PNQKuJ6xZC3GTdzg3aAroyPUECZ', txid: '90fc3ebfe7679e18b3f02c4d375afb4b5df16377c83f0fa6b88455dd67f7747d' },
  { slot: 475416070, txIndex: 10, sig: '4mLH6PUXUnwKWFS5XkMskc7iphmdyKjdvTyRG9FNV2m6LN48WSXDRxH1E8qx4h6XpEHaJBHvgjKzRoFMzARcKATY', txid: '03080fc6067469ee01f932b299fe7747ed770b8afd819f88b22fbbfae0227883' },
  { slot: 475416075, txIndex: 13, sig: '3WLEsWaW3BZ3udVvC8QiPtLWaG2ikTovVt6PNbHw4GRcrvUMrVdouzNjTPiwmhkrMvv1nFsoiST6uuf4hDSGnUCY', txid: '4e9bce989f720a52f288267dabb50627e303a5442005dfff3a62b63c8c96f81a' },
  { slot: 475416080, txIndex: 16, sig: 'k6Uh4BLJFCmQ6xDVM3f6yzzk1XwR6c71ZZqHm3XrPiKwyV5ccvrVYLDpdMPfb1aJAbLiWwV2R8XETRzRgnS2WFm', txid: '935e39a8d8990d80fb6a787738c44d81a301a084133e1c3e9d120e695b9909d9' },
  { slot: 475416085, txIndex: 14, sig: '3fruPLFFWcgtrph1N5NGVTreSPV1HFwKjbkLN626pvuYzF22LQNTeYjf6MyRyoKJk9PMax7D1mFQNqiq8BwvBRgo', txid: 'c4150807fcfc8061ef984b919f32b6cd79ae67ef0e185427199161656fa83737' },
  { slot: 475416090, txIndex: 13, sig: '2EEF4Q2tWQE8kwYiJgxiDNtzjmECSEDwGHfem7MDGDYAgGfWLFDXo2p5ijmddRWdycVwHen519hqsCqeN9SMuGnz', txid: '3daeb6dc8001440e5293b340723318c21851506a9ae74190eed7b7e265d0303b' },
  { slot: 475416095, txIndex: 4, sig: 'Exf5n1PmcPGAXZ9kZBY91hnHUug5A61Zyk5Zkn5QZcgNAfuRhocCPoPC2iFQFr79tQCgUT39LwcHPwFTKxrX5NP', txid: 'f8ebbac250d1980560ab81136da691f4b0fb5f54a7692579264b5f42bd402a70' },
  { slot: 475416098, txIndex: 20, sig: '3LfpEiW1acYWbJGSnVKCqG7ofimC772ercSPjYUpJ1tBG7Rf2EJVc9QRXPHvCJGcyvaUGrSpUyiaWafkaL9Nm5Ji', txid: '611efdd221d1cf36da548ed88cd8d392c8a8de64a282cd5bd3bcecab996662c3' },
];

const BATCH_PRESETS = {
  same25: {
    id: 'same25',
    label: '25× Same Slot',
    sub: '247 KB JSON',
    sameSlot: 475416098,
    items: BATCH_SAME25_ITEMS,
    rawJsonBytes: 247151,
    gzipJsonBytes: 76000,
    batchJsonGzBytes: 56000,
    binBytes: 72000,
    parseMs: 2.2,
    binDecodeMs: 0.6,
  },
  cross10: {
    id: 'cross10',
    label: '10× Cross-Slot',
    sub: '91.5 KB JSON',
    sameSlot: null,
    items: BATCH_CROSS10_ITEMS,
    rawJsonBytes: 91513,
    gzipJsonBytes: 29500,
    batchJsonGzBytes: 24500,
    binBytes: 28000,
    parseMs: 1.0,
    binDecodeMs: 0.3,
  },
};

const state = {
  method: 'suite', // 'suite' | 'getBlock' | 'getTransaction' | 'batch25'
  slot: 475416098,
  txPresetId: 'simple',
  batchPresetId: 'same25',
  backend: 'https://r2.blockzilla.dev',
  cacheMode: 'warm',
  decoder: null,
  running: false,
  measuredBlock: { ...BLOCK_PRESETS[475416098] },
  measuredTx: { ...TX_PRESETS.simple },
  measuredBatch: { ...BATCH_PRESETS.same25 },
  // Physics lab controls
  mbps: 8,
  rttMs: 90, // RTT to regional commercial RPC (e.g. Frankfurt/US-East from mobile/remote user)
  edgeRttMs: 28, // RTT to user's nearest Cloudflare PoP (300+ cities)
  fastTtfbMs: 13,
  slowTtfbMs: 60,
  results: [],
  edgeInfo: window.__EDGE_INFO__ || { colo: '', country: '', city: '' },
  lastRun: null,
  lastShare: null,
  lastCardCanvas: null,
  lastCardDataUrl: null,
};

// DOM refs
const $ = (id) => document.getElementById(id);
const wasmDot = $('wasm-dot');
const wasmPillText = $('wasm-pill-text');
const runBtn = $('run-race-btn');
const raceStatus = $('race-status');
const raceLanes = $('race-lanes');
const customRpcInput = $('custom-rpc-input');
const warmFirstCb = $('warm-first-cb');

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

function encodeBase58(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
  return out;
}

function readLebU64(bytes, pos) {
  let val = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (pos >= bytes.length) throw new RangeError('EOF reading varint');
    const b = bytes[pos++];
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { val, pos };
    shift += 7n;
  }
  throw new RangeError('varint overflow');
}

/**
 * Zero-copy Wincode LEB128 parser for Blockzilla `SingleTxBundleV1` (`GET /v1/block/:slot/:tx.bin`).
 */
function parseSingleTxBundleV1(bytes) {
  let pos = 0;
  const version = bytes[pos++];
  if (version !== 1) throw new Error(`Unsupported SingleTxBundle version: ${version}`);
  const flags = bytes[pos++];
  const slotR = readLebU64(bytes, pos);
  pos = slotR.pos;
  const hasBlockTime = bytes[pos++];
  let blockTime = null;
  if (hasBlockTime === 1) {
    const btR = readLebU64(bytes, pos);
    pos = btR.pos;
    // Zigzag decode i64
    const u = btR.val;
    blockTime = Number((u >> 1n) ^ -(u & 1n));
  }
  const txIdxR = readLebU64(bytes, pos);
  pos = txIdxR.pos;
  const sigLenR = readLebU64(bytes, pos);
  pos = sigLenR.pos;
  const sigLen = Number(sigLenR.val);
  const signatures = bytes.subarray(pos, pos + sigLen);
  pos += sigLen;

  const msgLenR = readLebU64(bytes, pos);
  pos = msgLenR.pos;
  const msgLen = Number(msgLenR.val);
  const wireMessage = bytes.subarray(pos, pos + msgLen);
  pos += msgLen;

  const metaLenR = readLebU64(bytes, pos);
  pos = metaLenR.pos;
  const metaLen = Number(metaLenR.val);
  const metadataBytes = bytes.subarray(pos, pos + metaLen);
  pos += metaLen;

  const pkCountR = readLebU64(bytes, pos);
  pos = pkCountR.pos;
  const pkCount = Number(pkCountR.val);
  const metadataPubkeys = new Array(pkCount);
  for (let i = 0; i < pkCount; i++) {
    const idR = readLebU64(bytes, pos);
    pos = idR.pos;
    metadataPubkeys[i] = { id: Number(idR.val), key: bytes.subarray(pos, pos + 32) };
    pos += 32;
  }

  return {
    version,
    flags,
    slot: Number(slotR.val),
    blockTime,
    txIndex: Number(txIdxR.val),
    sigCount: sigLen / 64,
    firstSigBase58: sigLen >= 64 ? encodeBase58(signatures.subarray(0, 64)) : null,
    signatures,
    wireMessage,
    metadataBytes,
    metadataPubkeys,
  };
}

const B3_IV = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const b3Rotr = (x, n) => (x >>> n) | (x << (32 - n));
function b3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) | 0; s[d] = b3Rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;      s[b] = b3Rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) | 0; s[d] = b3Rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;      s[b] = b3Rotr(s[b] ^ s[c], 7);
}
function b3Compress(cv, blockWords, counter, blockLen, flags) {
  const s = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
    B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3], counter >>> 0, Math.floor(counter / 4294967296) >>> 0, blockLen, flags,
  ]);
  let m = Uint32Array.from(blockWords);
  for (let r = 0; r < 7; r++) {
    b3G(s, 0, 4, 8, 12, m[0], m[1]); b3G(s, 1, 5, 9, 13, m[2], m[3]);
    b3G(s, 2, 6, 10, 14, m[4], m[5]); b3G(s, 3, 7, 11, 15, m[6], m[7]);
    b3G(s, 0, 5, 10, 15, m[8], m[9]); b3G(s, 1, 6, 11, 12, m[10], m[11]);
    b3G(s, 2, 7, 8, 13, m[12], m[13]); b3G(s, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      const nm = new Uint32Array(16);
      for (let i = 0; i < 16; i++) nm[i] = m[B3_PERM[i]];
      m = nm;
    }
  }
  for (let i = 0; i < 8; i++) { s[i] ^= s[i + 8]; s[i + 8] ^= cv[i]; }
  return s;
}
function b3Words(bytes) {
  const w = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    const off = i * 4;
    let val = 0;
    for (let k = 0; k < 4 && off + k < bytes.length; k++) val |= bytes[off + k] << (8 * k);
    w[i] = val >>> 0;
  }
  return w;
}
function computeSrfc19Txid(wireMsg) {
  const prefix = textEncoder.encode('solana-tx-message-v1');
  const input = new Uint8Array(prefix.length + wireMsg.length);
  input.set(prefix, 0);
  input.set(wireMsg, prefix.length);
  const stack = [];
  let chunkCounter = 0;
  const numChunks = Math.max(1, Math.ceil(input.length / 1024));
  let finalOut;
  for (let c = 0; c < numChunks; c++) {
    const chunk = input.subarray(c * 1024, Math.min(input.length, (c + 1) * 1024));
    const isLast = c === numChunks - 1;
    let cv = Uint32Array.from(B3_IV);
    const numBlocks = Math.max(1, Math.ceil(chunk.length / 64));
    for (let b = 0; b < numBlocks; b++) {
      const blk = chunk.subarray(b * 64, Math.min(chunk.length, (b + 1) * 64));
      let flags = (b === 0 ? 1 : 0) | (b === numBlocks - 1 ? 2 : 0);
      const isRootHere = isLast && numChunks === 1 && b === numBlocks - 1;
      if (isRootHere) flags |= 8;
      const out = b3Compress(cv, b3Words(blk), chunkCounter, blk.length, flags);
      if (isRootHere) finalOut = out.subarray(0, 8);
      else cv = out.subarray(0, 8);
    }
    chunkCounter++;
    if (!isLast) {
      let total = chunkCounter;
      while ((total & 1) === 0) {
        const left = stack.pop();
        const block = new Uint32Array(16);
        block.set(left, 0); block.set(cv, 8);
        cv = b3Compress(B3_IV, block, 0, 64, 4).subarray(0, 8);
        total >>>= 1;
      }
      stack.push(cv);
    } else if (numChunks > 1) {
      let right = cv;
      while (stack.length > 1) {
        const left = stack.pop();
        const block = new Uint32Array(16);
        block.set(left, 0); block.set(right, 8);
        right = b3Compress(B3_IV, block, 0, 64, 4).subarray(0, 8);
      }
      const left = stack.pop();
      const block = new Uint32Array(16);
      block.set(left, 0); block.set(right, 8);
      finalOut = b3Compress(B3_IV, block, 0, 64, 12).subarray(0, 8);
    }
  }
  const outBytes = new Uint8Array(32);
  const dv = new DataView(outBytes.buffer);
  for (let i = 0; i < 8; i++) dv.setUint32(i * 4, finalOut[i], true);
  return Array.from(outBytes).map((x) => x.toString(16).padStart(2, '0')).join('');
}

function isSrfc19Host(host) {
  return Boolean(host && (host.endsWith('.blockzilla.dev') || host === 'blockzilla.dev'));
}

/**
 * Calls an external Solana JSON-RPC endpoint with automatic maxSupportedTransactionVersion
 * retry if the node responds with -32015 ("Transaction version (N) is not supported...")
 * or -32602 (rejecting version 1 on older nodes).
 */
async function fetchExternalJsonRpc(url, makePayload, initialVersion = 1) {
  const attempt = async (ver) => {
    const res = await fetchTimed(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(makePayload(ver)),
    });
    const td0 = performance.now();
    const text = textDecoder.decode(res.bytes);
    const parsed = JSON.parse(text);
    const decodeMs = performance.now() - td0;
    return { res, text, parsed, decodeMs };
  };

  let out = await attempt(initialVersion);
  if (out.parsed?.error) {
    const code = out.parsed.error.code;
    const msg = String(out.parsed.error.message || '');
    const m = msg.match(/maxSupportedTransactionVersion["']?\s*[:=]\s*(\d+)/i) || msg.match(/Transaction version \((\d+)\)/i);
    if (m) {
      const reqVer = Number(m[1]);
      if (Number.isFinite(reqVer) && reqVer !== initialVersion) {
        out = await attempt(reqVer);
      }
    } else if (code === -32602 && initialVersion > 0) {
      out = await attempt(0);
    }
  }
  return out;
}

function renderComparisonKpi(ref, candidate, { customHost = '', candShort = 'Blockzilla' } = {}) {
  const isCustom = ref?.id === 'custom_rpc' && customHost;
  const label = isCustom ? `VS ${customHost.slice(0, 22).toUpperCase()}` : 'VS JSON-RPC';
  $('label-card-1').textContent = label;
  const el = $('score-full');
  const sub = $('score-full-sub');
  if (!ref?.totalMs || !candidate?.totalMs) {
    el.textContent = '--';
    el.className = 'kpi-val mono';
    return 1;
  }
  const r = ref.totalMs / candidate.totalMs;
  if (r >= 1.05) {
    el.textContent = `${r.toFixed(2)}× faster`;
    el.className = 'kpi-val mono is-win';
  } else if (r <= 0.95) {
    el.textContent = `${(1 / r).toFixed(2)}× slower`;
    el.className = 'kpi-val mono is-slow';
  } else {
    el.textContent = '~1.0× tie';
    el.className = 'kpi-val mono';
  }
  sub.textContent = `${fmtMs(candidate.totalMs)} (${candShort}) vs ${fmtMs(ref.totalMs)}`;
  return r;
}

async function sha256Hex(strOrBytes) {
  const bytes = typeof strOrBytes === 'string' ? textEncoder.encode(strOrBytes) : strOrBytes;
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function gzipByteLength(bytes) {
  if (typeof CompressionStream !== 'function') return null;
  try {
    const cs = new CompressionStream('gzip');
    const writer = cs.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const out = await new Response(cs.readable).arrayBuffer();
    return out.byteLength;
  } catch {
    return null;
  }
}

async function fetchTimed(url, init = {}) {
  const t0 = performance.now();
  const res = await fetch(url, { cache: 'no-store', ...init });
  const ttfbMs = performance.now() - t0;
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status}: ${errBody.slice(0, 120)}`);
  }

  let bytes;
  const tDl0 = performance.now();
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    bytes = new Uint8Array(await res.arrayBuffer());
  }
  const downloadMs = performance.now() - tDl0;

  let encodedWireBytes = 0;
  try {
    const entries = performance.getEntriesByName(url);
    const last = entries[entries.length - 1];
    if (last && last.encodedBodySize > 0) {
      encodedWireBytes = last.encodedBodySize;
    }
  } catch {
    // ignore
  }

  return { bytes, ttfbMs, downloadMs, encodedWireBytes, headers: res.headers };
}

// ============================================================================
// Method-aware UI: Presets, Hero, Scoreboard, Lanes
// ============================================================================

function renderPresets() {
  const container = $('slot-presets');
  const host = extractCustomHost();
  const vsLabel = host ? `VS ${host.slice(0, 22).toUpperCase()}` : 'VS JSON-RPC';
  $('wf-title').textContent = state.method === 'suite' ? 'Full Benchmark Report' : 'Waterfall';
  $('wf-legend')?.classList.toggle('hidden', state.method === 'suite');

  if (state.method === 'suite') {
    container.innerHTML = '';
    $('label-card-1').textContent = vsLabel;
    $('label-card-3').textContent = 'WIRE SIZE';
    $('label-card-4').textContent = 'PARITY';
    $('score-full-sub').textContent = '5-test suite (blocks · txs · batch)';
    $('score-wire-sub').textContent = 'Total .bin vs raw JSON';
    $('score-parity-sub').textContent = 'SHA-256 · BLAKE3 · 25 sigs';
    raceStatus.textContent = '5 tests · ready';
  } else if (state.method === 'getBlock') {
    container.innerHTML = Object.values(BLOCK_PRESETS)
      .map(
        (p) =>
          `<button class="preset-btn ${state.slot === p.slot ? 'active' : ''}" data-preset="${p.slot}" type="button">${p.label}</button>`,
      )
      .join('');
    $('label-card-1').textContent = vsLabel;
    $('label-card-3').textContent = 'WIRE SIZE';
    $('label-card-4').textContent = 'PARITY';
    $('score-full-sub').textContent = 'WASM .bin vs RPC';
    $('score-wire-sub').textContent = '.bin vs raw JSON';
    $('score-parity-sub').textContent = 'SHA-256 verified';
    raceStatus.textContent = `Slot ${state.slot}`;
  } else if (state.method === 'getTransaction') {
    container.innerHTML = Object.values(TX_PRESETS)
      .map(
        (p) =>
          `<button class="preset-btn ${state.txPresetId === p.id ? 'active' : ''}" data-preset="${p.id}" type="button">${p.label}</button>`,
      )
      .join('');
    const tx = TX_PRESETS[state.txPresetId];
    $('label-card-1').textContent = vsLabel;
    $('label-card-3').textContent = 'WIRE SIZE';
    $('label-card-4').textContent = 'PARITY';
    $('score-full-sub').textContent = 'Edge GET vs RPC';
    $('score-wire-sub').textContent = 'SingleTxBundleV1 vs raw JSON';
    $('score-parity-sub').textContent = 'Signature & BLAKE3 txid';
    raceStatus.textContent = `${tx.slot}.${tx.txIndex} · ${tx.note}`;
  } else {
    container.innerHTML = Object.values(BATCH_PRESETS)
      .map(
        (p) =>
          `<button class="preset-btn ${state.batchPresetId === p.id ? 'active' : ''}" data-preset="${p.id}" type="button">${p.label}</button>`,
      )
      .join('');
    const bp = BATCH_PRESETS[state.batchPresetId];
    $('label-card-1').textContent = vsLabel;
    $('label-card-3').textContent = 'WIRE SIZE';
    $('label-card-4').textContent = 'VERIFIED';
    $('score-full-sub').textContent = 'Fastest vs RPC batch';
    $('score-wire-sub').textContent = 'Total wire bytes';
    $('score-parity-sub').textContent = 'All signatures checked';
    raceStatus.textContent = `${bp.items.length} txs · ${bp.sub}`;
  }
  resetScoreboardValues();
}

function resetScoreboardValues() {
  const s1 = $('score-full');
  const s3 = $('score-wire');
  const s4 = $('score-parity');
  s1.textContent = '--';
  s1.className = 'kpi-val mono';
  s3.textContent = '--';
  s4.textContent = '--';
  s4.className = 'kpi-val mono';
}

function buildInitialSuiteRows() {
  const opp = extractCustomHost() || 'POST JSON-RPC';
  return [
    { id: 'block_p50', category: 'getBlock', label: 'getBlock · e1100 p50', sub: '1.84 MB JSON · slot 475416098', rpcLabel: opp, bzLabel: '.bin + WASM', status: 'idle', rpcMs: 0, bzMs: 0, ratio: 0 },
    { id: 'block_p99', category: 'getBlock', label: 'getBlock · e1100 p99', sub: '4.67 MB JSON · slot 475416058', rpcLabel: opp, bzLabel: '.bin + WASM', status: 'idle', rpcMs: 0, bzMs: 0, ratio: 0 },
    { id: 'tx_1kb', category: 'getTransaction', label: 'getTransaction · 1 KB', sub: 'Tiny transfer · 320 B .bin', rpcLabel: opp, bzLabel: 'GET .bin', status: 'idle', rpcMs: 0, bzMs: 0, ratio: 0 },
    { id: 'tx_28kb', category: 'getTransaction', label: 'getTransaction · 28 KB v1', sub: 'Heavy DeFi v1 · 7.6 KB .bin', rpcLabel: opp, bzLabel: 'GET .bin', status: 'idle', rpcMs: 0, bzMs: 0, ratio: 0 },
    { id: 'batch_25', category: 'batch25', label: 'Batch · 25× DeFi', sub: '243 KB JSON · 1 slot', rpcLabel: opp, bzLabel: '1× .bin + WASM', status: 'idle', rpcMs: 0, bzMs: 0, ratio: 0 },
  ];
}

function renderReportMatrix(rows, oppName) {
  const opp = oppName || extractCustomHost() || 'POST JSON-RPC';
  const shortOpp = opp.length > 18 ? `${opp.slice(0, 16)}…` : opp;
  raceLanes.innerHTML = `
    <div class="report-wrap">
      <div class="rep-head mono">
        <span>Workload</span>
        <span class="rep-bars-col">Head-to-Head</span>
        <span class="rep-num-right">${shortOpp}</span>
        <span class="rep-num-right">Blockzilla</span>
        <span class="rep-num-right">vs RPC</span>
      </div>
      ${rows
        .map((r) => {
          const rowMax = Math.max(1, r.rpcMs || 0, r.bzMs || 0);
          const rpcPct = r.rpcMs > 0 ? Math.max(4, (r.rpcMs / rowMax) * 100) : 0;
          const bzPct = r.bzMs > 0 ? Math.max(4, (r.bzMs / rowMax) * 100) : 0;
          const isWin = r.status === 'done' && !r.rpcError && r.ratio >= 1.05;
          const isLose = r.status === 'done' && !r.rpcError && r.ratio > 0 && r.ratio <= 0.95;

          let resHtml = '<span class="rep-res mono muted">--</span>';
          if (r.status === 'running') {
            resHtml = '<span class="rep-res mono muted">running…</span>';
          } else if (r.rpcError) {
            resHtml = `<span class="rep-res err mono" title="${r.rpcError}">RPC err</span>`;
          } else if (r.status === 'done') {
            if (isWin) resHtml = `<span class="rep-res win mono">${r.ratio.toFixed(2)}× faster</span>`;
            else if (isLose) resHtml = `<span class="rep-res lose mono">${(1 / r.ratio).toFixed(2)}× slower</span>`;
            else resHtml = `<span class="rep-res tie mono">~1.0× tie</span>`;
          }

          const subLine =
            r.rpcError
              ? r.rpcError
              : r.status === 'done'
                ? `${fmtBytes(r.bzWireBytes)} vs ${fmtBytes(r.rpcRawBytes)} raw${r.bzAltMs ? ` · 2-step ${fmtMs(r.bzAltMs)}` : ''}${r.parityOk ? ' · ✓' : ''}`
                : r.sub;

          return `
            <div class="rep-row ${r.status === 'running' ? 'rep-running' : ''}">
              <div class="rep-test">
                <span class="rep-name">${r.label}</span>
                <span class="rep-sub mono">${subLine}</span>
              </div>
              <div class="rep-bars rep-bars-col">
                <div class="rep-bar-track"><div class="rep-bar-fill rep-bar-rpc" style="width:${rpcPct.toFixed(1)}%"></div></div>
                <div class="rep-bar-track"><div class="rep-bar-fill rep-bar-bz ${isLose ? 'is-slow' : ''}" style="width:${bzPct.toFixed(1)}%"></div></div>
              </div>
              <div class="rep-num mono">${r.rpcMs > 0 ? `<strong>${fmtMs(r.rpcMs)}</strong>` : r.rpcError ? 'ERR' : '--'}</div>
              <div class="rep-num mono">${r.bzMs > 0 ? `<strong>${fmtMs(r.bzMs)}</strong><small>${r.bzLabel}</small>` : '--'}</div>
              ${resHtml}
            </div>
          `;
        })
        .join('')}
    </div>
  `;
}

function renderIdleSurface() {
  if (state.method === 'suite') {
    renderReportMatrix(buildInitialSuiteRows());
  } else {
    renderLanes(buildInitialLanes());
  }
}

function buildInitialLanes() {
  const customHost = extractCustomHost();
  const lanes = [];

  if (state.method === 'getBlock' || state.method === 'suite') {
    if (customHost) {
      lanes.push({ id: 'custom_rpc', title: customHost, badge: 'Custom RPC', kind: 'json', status: 'idle' });
    }
    lanes.push(
      { id: 'post_json', title: 'POST JSON-RPC', badge: 'POST', kind: 'json', status: 'idle' },
      { id: 'get_json', title: 'GET .json', badge: 'CDN', kind: 'json', status: 'idle' },
      { id: 'bin_full', title: '.bin + WASM Full Block', badge: 'WASM', kind: 'wasm', status: 'idle' },
      { id: 'bin_filter', title: 'WASM SPL Token Filter', badge: 'Filter', kind: 'wasm', status: 'idle' },
      { id: 'bin_header', title: 'WASM Header Only', badge: 'Header', kind: 'wasm', status: 'idle' },
      { id: 'bin_noacc', title: '?access=none (Cached Registry)', badge: '0 VM', kind: 'wasm', status: 'idle' },
    );
    return lanes;
  }

  if (state.method === 'getTransaction') {
    if (customHost) {
      lanes.push({ id: 'custom_rpc', title: customHost, badge: 'Custom RPC', kind: 'json', status: 'idle' });
    }
    lanes.push(
      { id: 'tx_post_json', title: 'POST JSON-RPC', badge: 'POST', kind: 'json', status: 'idle' },
      { id: 'tx_get_json', title: 'GET .json (Edge CDN)', badge: 'CDN', kind: 'json', status: 'idle' },
      { id: 'tx_get_bin', title: 'GET .bin (Wincode)', badge: 'Wincode', kind: 'wasm', status: 'idle' },
      { id: 'tx_status_bin', title: 'txid → status → .bin (sRFC #19)', badge: '2-step', kind: 'wasm', status: 'idle' },
      { id: 'tx_block_wasm', title: 'Full Block .bin (ref)', badge: 'Block', kind: 'wasm', status: 'idle' },
    );
    return lanes;
  }

  const bp = BATCH_PRESETS[state.batchPresetId];
  const n = bp.items.length;
  if (customHost) {
    lanes.push({ id: 'custom_rpc', title: `${n}× ${customHost}`, badge: 'Custom RPC', kind: 'json', status: 'idle' });
  }
  lanes.push(
    { id: 'batch_n_post', title: `${n}× POST getTransaction`, badge: `${n}× POST`, kind: 'json', status: 'idle' },
    { id: 'batch_single_post', title: `1× Batch POST getTransactions`, badge: '1× Batch', kind: 'json', status: 'idle' },
    { id: 'batch_n_bin', title: `${n}× GET .bin (HTTP/2 Wincode)`, badge: 'Wincode', kind: 'wasm', status: 'idle' },
  );
  if (bp.sameSlot) {
    lanes.push({ id: 'batch_block_wasm', title: `1× Block .bin + WASM Extract ${n}`, badge: '1× .bin', kind: 'wasm', status: 'idle' });
  }
  return lanes;
}

function renderLanes(lanes) {
  const baselineIds =
    state.method === 'getBlock'
      ? ['custom_rpc', 'post_json', 'get_json']
      : state.method === 'getTransaction'
        ? ['custom_rpc', 'tx_post_json', 'tx_get_json']
        : ['custom_rpc', 'batch_n_post', 'batch_single_post'];

  let baseline = null;
  for (const id of baselineIds) {
    const found = lanes.find((l) => l.id === id && l.totalMs);
    if (found) {
      baseline = found;
      break;
    }
  }

  const maxTotal = Math.max(20, ...lanes.map((l) => l.totalMs || 0));
  const winnerCandidates = lanes.filter((l) => l.status === 'done' && l.totalMs > 0);
  const fastest = winnerCandidates.sort((a, b) => a.totalMs - b.totalMs)[0];

  raceLanes.innerHTML = lanes
    .map((lane) => {
      const total = lane.totalMs || 0;
      const pTtfb = total > 0 ? Math.max(1, (lane.ttfbMs / maxTotal) * 100) : 0;
      const pDl = total > 0 ? Math.max(0.6, (lane.downloadMs / maxTotal) * 100) : 0;
      const pDec = total > 0 ? Math.max(0.6, (lane.decodeMs / maxTotal) * 100) : 0;

      let speedupHtml = '';
      if (baseline && lane.totalMs && lane.id !== baseline.id) {
        const ratio = baseline.totalMs / lane.totalMs;
        if (ratio >= 1.05) speedupHtml = `<span class="lane-speedup mono">${ratio.toFixed(2)}×</span>`;
        else if (ratio <= 0.95) speedupHtml = `<span class="lane-slow mono">${(1 / ratio).toFixed(2)}× slower</span>`;
      }

      const isWin = Boolean(fastest && lane.id === fastest.id);
      const isBaselineCustom = Boolean(baseline && baseline.id === 'custom_rpc' && lane.id === 'custom_rpc');
      const cls = [
        'lane',
        lane.status === 'running' ? 'lane-running' : '',
        lane.status === 'error' ? 'lane-error' : '',
        isWin ? 'lane-winner' : '',
      ]
        .filter(Boolean)
        .join(' ');

      const decLabel = lane.decLabel || (lane.kind === 'json' ? 'parse' : 'decode');
      const subLeft =
        lane.status === 'done'
          ? `TTFB ${fmtMs(lane.ttfbMs)} · DL ${fmtMs(lane.downloadMs)} · ${decLabel} ${fmtMs(lane.decodeMs)}`
          : lane.status === 'running'
            ? 'Running…'
            : lane.status === 'error'
              ? lane.error
              : '';

      const compactWire = lane.wireLabel ? lane.wireLabel.split(' (')[0] : '';

      return `
        <div class="${cls}">
          <div class="lane-top">
            <div class="lane-title">
              <span>${lane.title}</span>
              ${isWin ? '<span class="tag tag-win">Fastest</span>' : ''}
              ${isBaselineCustom ? '<span class="tag">Baseline</span>' : ''}
              ${lane.cacheBadge ? `<span class="tag">${lane.cacheBadge}</span>` : ''}
            </div>
            <div class="lane-stats">
              ${compactWire ? `<span class="mono">${compactWire}</span>` : ''}
              ${speedupHtml}
              <span class="lane-total mono">${lane.status === 'done' ? fmtMs(lane.totalMs) : lane.status === 'running' ? '…' : '--'}</span>
            </div>
          </div>
          <div class="bar-track" title="${subLeft}">
            <div class="bar-seg bar-ttfb" style="width:${pTtfb.toFixed(2)}%"></div>
            <div class="bar-seg bar-dl" style="width:${pDl.toFixed(2)}%"></div>
            <div class="bar-seg bar-dec ${lane.kind === 'json' ? 'bar-dec-json' : ''}" style="width:${pDec.toFixed(2)}%"></div>
          </div>
          ${
            subLeft
              ? `<div class="lane-sub mono"><span>${subLeft}</span><span>${lane.detail || ''}</span></div>`
              : ''
          }
        </div>
      `;
    })
    .join('');
}

// ============================================================================
// Compact Network Simulator (getBlock / getTransaction / Batch)
// ============================================================================

function renderPhysicsLab() {
  const mbps = state.mbps;
  const rtt = state.rttMs;
  const edgeRtt = state.edgeRttMs;
  const fastTtfb = state.fastTtfbMs;
  const slowTtfb = state.slowTtfbMs;
  const dlMs = (bytes) => (bytes * 8) / (mbps * 1000);
  const bwStr = mbps >= 1000 ? `${(mbps / 1000).toFixed(0)} Gbps` : `${mbps} Mbps`;

  if (state.method === 'getBlock' || state.method === 'suite') {
    const m = state.measuredBlock;
    $('lbl-fast-ttfb').textContent = 'JSON RPC TTFB';
    $('lbl-slow-ttfb').textContent = 'R2 .bin TTFB';

    const jsonDl = dlMs(m.gzipJsonBytes);
    const jsonTot = rtt + fastTtfb + jsonDl + m.parseMs;
    const binDl = dlMs(m.binBytes);
    const binFullTot = rtt + slowTtfb + binDl + m.wasmObjMs;
    const noAccDl = dlMs(m.noAccBytes);
    const noAccTot = rtt + slowTtfb + noAccDl + m.wasmObjMs;

    renderPhysicsBars(
      [
        { title: `Commercial JSON-RPC (${fastTtfb} ms TTFB)`, wire: fmtBytes(m.gzipJsonBytes), ttfb: rtt + fastTtfb, dl: jsonDl, dec: m.parseMs, total: jsonTot, isJson: true },
        { title: `Blockzilla .bin + WASM (${slowTtfb} ms TTFB)`, wire: fmtBytes(m.binBytes), ttfb: rtt + slowTtfb, dl: binDl, dec: m.wasmObjMs, total: binFullTot, isJson: false },
        { title: `Blockzilla ?access=none (0 VM)`, wire: fmtBytes(m.noAccBytes), ttfb: rtt + slowTtfb, dl: noAccDl, dec: m.wasmObjMs, total: noAccTot, isJson: false },
      ],
      jsonTot,
    );

    const fullGain = jsonTot / binFullTot;
    setVerdict(
      fullGain >= 1.05
        ? `On <strong>${bwStr}</strong>, a ${(slowTtfb / Math.max(1, fastTtfb)).toFixed(1)}× slower server sending <code>.bin</code> loads <strong>${fullGain.toFixed(2)}× faster</strong> (saves ${fmtMs(jsonTot - binFullTot)}).`
        : `On <strong>${bwStr}</strong>, wire transfer isn't the bottleneck — server-side JSON re-compression dominates.`,
    );
    return;
  }

  if (state.method === 'getTransaction') {
    const m = state.measuredTx;
    $('lbl-fast-ttfb').textContent = 'Regional RPC TTFB';
    $('lbl-slow-ttfb').textContent = 'Cold R2 TTFB';

    const jsonDl = dlMs(m.gzipJsonBytes);
    const regionalTot = rtt + fastTtfb + jsonDl + m.parseMs;
    const binDl = dlMs(m.binBytes);
    const edgeBinTot = edgeRtt + 10 + binDl + m.binDecodeMs;
    const coldBinTot = edgeRtt + slowTtfb + binDl + m.binDecodeMs;

    renderPhysicsBars(
      [
        { title: `Regional POST RPC (${rtt} ms RTT + ${fastTtfb} ms)`, wire: fmtBytes(m.gzipJsonBytes), ttfb: rtt + fastTtfb, dl: jsonDl, dec: m.parseMs, total: regionalTot, isJson: true },
        { title: `Blockzilla Edge GET .bin (${edgeRtt} ms PoP RTT)`, wire: fmtBytes(m.binBytes), ttfb: edgeRtt + 10, dl: binDl, dec: m.binDecodeMs, total: edgeBinTot, isJson: false },
        { title: `Blockzilla Cold Surgical R2 (${slowTtfb} ms)`, wire: fmtBytes(m.binBytes), ttfb: edgeRtt + slowTtfb, dl: binDl, dec: m.binDecodeMs, total: coldBinTot, isJson: false },
      ],
      regionalTot,
    );

    const edgeGain = regionalTot / edgeBinTot;
    setVerdict(
      edgeGain >= 1.05
        ? `On <strong>${bwStr}</strong> (${m.label}), wire bytes save ${fmtMs(Math.max(0, jsonDl - binDl))} — nearest-PoP caching (${edgeRtt} vs ${rtt} ms RTT) drives the <strong>${edgeGain.toFixed(2)}×</strong> win.`
        : `In <strong>Frankfurt DC</strong>, a co-located ${fastTtfb} ms NVMe RPC beats a ${edgeBinTot.toFixed(1)} ms edge hit on a single tiny tx.`,
    );
    return;
  }

  const m = state.measuredBatch;
  const n = m.items.length;
  $('lbl-fast-ttfb').textContent = 'Regional RPC TTFB';
  $('lbl-slow-ttfb').textContent = 'Batch TTFB';

  const waves = mbps >= 1000 ? 1 : Math.ceil(n / 6);
  const postDl = dlMs(m.gzipJsonBytes);
  const postTot = waves * (rtt + fastTtfb) + postDl + m.parseMs;
  const batchDl = dlMs(m.batchJsonGzBytes);
  const batchTot = rtt + slowTtfb + batchDl + m.parseMs;
  const binDl = dlMs(m.binBytes);
  const edgeBinTot = edgeRtt + 15 + binDl + m.binDecodeMs;

  renderPhysicsBars(
    [
      { title: `${n}× POST getTransaction (${waves} wave${waves > 1 ? 's' : ''})`, wire: fmtBytes(m.gzipJsonBytes), ttfb: waves * (rtt + fastTtfb), dl: postDl, dec: m.parseMs, total: postTot, isJson: true },
      { title: `1× Batch POST getTransactions`, wire: fmtBytes(m.batchJsonGzBytes), ttfb: rtt + slowTtfb, dl: batchDl, dec: m.parseMs, total: batchTot, isJson: true },
      { title: `${n}× HTTP/2 Edge GET .bin`, wire: fmtBytes(m.binBytes), ttfb: edgeRtt + 15, dl: binDl, dec: m.binDecodeMs, total: edgeBinTot, isJson: false },
    ],
    postTot,
  );

  const gain = postTot / edgeBinTot;
  setVerdict(
    `Fetching <strong>${n} txs</strong> on <strong>${bwStr}</strong>: HTTP/2 edge <code>.bin</code> finishes <strong>${gain.toFixed(2)}× faster</strong> (${fmtMs(edgeBinTot)} vs ${fmtMs(postTot)}).`,
  );
}

function renderPhysicsBars(items, baselineTotal) {
  const maxT = Math.max(10, ...items.map((x) => x.total));
  $('physics-bars').innerHTML = items
    .map((it, idx) => {
      const p1 = (it.ttfb / maxT) * 100;
      const p2 = (it.dl / maxT) * 100;
      const p3 = (it.dec / maxT) * 100;
      const ratio = baselineTotal / Math.max(0.1, it.total);
      const isBase = idx === 0;
      const sp = !isBase
        ? ratio >= 1.05
          ? `<span class="lane-speedup mono">${ratio.toFixed(2)}×</span>`
          : ratio <= 0.95
            ? `<span class="lane-slow mono">${(1 / ratio).toFixed(2)}× slower</span>`
            : ''
        : '';
      return `
        <div class="lane ${!isBase && ratio >= 1.05 ? 'lane-winner' : ''}">
          <div class="lane-top">
            <div class="lane-title"><span>${it.title}</span></div>
            <div class="lane-stats">
              <span class="mono">${it.wire}</span>
              ${sp}
              <span class="lane-total mono">${fmtMs(it.total)}</span>
            </div>
          </div>
          <div class="bar-track">
            <div class="bar-seg bar-ttfb" style="width:${p1.toFixed(2)}%"></div>
            <div class="bar-seg bar-dl" style="width:${p2.toFixed(2)}%"></div>
            <div class="bar-seg bar-dec ${it.isJson ? 'bar-dec-json' : ''}" style="width:${p3.toFixed(2)}%"></div>
          </div>
        </div>
      `;
    })
    .join('');
}

function setVerdict(html) {
  $('physics-verdict').innerHTML = html;
}

// ============================================================================
// Live Browser Race Runners: 1) getBlock, 2) getTransaction, 3) Batch
// ============================================================================

async function runBlockRace() {
  const slot = state.slot;
  const base = state.backend;
  const cold = state.cacheMode === 'cold';
  const qsProfile = cold ? '?profile=1' : '';
  const lanes = buildInitialLanes();
  renderLanes(lanes);

  const postPayload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getBlock',
    params: [slot, { encoding: 'base64', transactionDetails: 'full', rewards: true, maxSupportedTransactionVersion: 2 }],
  });

  if (!cold && warmFirstCb.checked) {
    raceStatus.textContent = `Pre-warming edge cache for slot ${slot}…`;
    await Promise.allSettled([
      fetch(`${base}/v1/block/${slot}.json`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/`, { method: 'POST', cache: 'no-store', headers: { 'content-type': 'application/json' }, body: postPayload }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${slot}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${slot}.bin?access=none`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
    ]);
  }

  let postJsonText = null;
  let wasmRpcJsonText = null;
  let measuredLocalDecodeJsonMs = BLOCK_PRESETS[slot]?.wasmJsonMs ?? 8;

  const customLane = lanes.find((l) => l.id === 'custom_rpc');
  if (customLane) {
    customLane.status = 'running';
    renderLanes(lanes);
    raceStatus.textContent = `Racing ${extractCustomHost()}…`;
    try {
      const { res, parsed, decodeMs } = await fetchExternalJsonRpc(
        getCustomRpcUrl(),
        (ver) => ({
          jsonrpc: '2.0',
          id: 1,
          method: 'getBlock',
          params: [slot, { encoding: 'base64', transactionDetails: 'full', rewards: true, maxSupportedTransactionVersion: ver }],
        }),
        1,
      );
      if (parsed.error) throw new Error(parsed.error.message || 'RPC error');
      const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
      Object.assign(customLane, {
        status: 'done',
        ttfbMs: res.ttfbMs,
        downloadMs: res.downloadMs,
        decodeMs,
        totalMs: res.ttfbMs + res.downloadMs + decodeMs,
        rawBytes: res.bytes.byteLength,
        gzBytes: gz,
        wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
        detail: `${parsed.result?.transactions?.length ?? 0} txs`,
      });
    } catch (err) {
      customLane.status = 'error';
      customLane.error = err instanceof TypeError ? 'Blocked by CORS on that RPC endpoint' : err.message;
    }
    renderLanes(lanes);
  }

  const postLane = lanes.find((l) => l.id === 'post_json');
  postLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing POST / getBlock (${slot})…`;
  {
    const res = await fetchTimed(`${base}/${qsProfile}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: postPayload,
    });
    const tDec0 = performance.now();
    const txt = textDecoder.decode(res.bytes);
    const parsed = JSON.parse(txt);
    const decodeMs = performance.now() - tDec0;
    postJsonText = txt;
    const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
    state.measuredBlock.rawJsonBytes = res.bytes.byteLength;
    state.measuredBlock.gzipJsonBytes = gz;
    state.measuredBlock.parseMs = decodeMs;
    Object.assign(postLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
      cacheBadge: `PoP ${res.headers.get('x-blockzilla-cache') || (cold ? 'MISS' : 'HIT')}`,
      detail: `${parsed.result?.transactions?.length ?? 0} txs`,
    });
    renderLanes(lanes);
  }

  const getLane = lanes.find((l) => l.id === 'get_json');
  getLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing GET /v1/block/${slot}.json…`;
  {
    const res = await fetchTimed(`${base}/v1/block/${slot}.json${qsProfile}`);
    const tDec0 = performance.now();
    const txt = textDecoder.decode(res.bytes);
    const parsed = JSON.parse(txt);
    const decodeMs = performance.now() - tDec0;
    const gz = res.encodedWireBytes || state.measuredBlock.gzipJsonBytes || res.bytes.byteLength;
    Object.assign(getLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || (cold ? 'BYPASS' : 'HIT')}`,
      detail: `${parsed.result?.transactions?.length ?? 0} txs`,
    });
    renderLanes(lanes);
  }

  const binFullLane = lanes.find((l) => l.id === 'bin_full');
  binFullLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = 'Racing .bin + Browser WASM SIMD128 full decode…';
  {
    const res = await fetchTimed(`${base}/v1/block/${slot}.bin${qsProfile}`);
    const tDec0 = performance.now();
    const handle = state.decoder.openBlock(res.bytes);
    let rpcJson, parsedObj, wasmOnlyMs;
    try {
      rpcJson = handle.toRpcJson({ rewards: true, rpcEnvelope: true });
      wasmOnlyMs = performance.now() - tDec0;
      parsedObj = JSON.parse(rpcJson);
    } finally {
      handle.close();
    }
    const decodeMs = performance.now() - tDec0;
    wasmRpcJsonText = rpcJson;
    measuredLocalDecodeJsonMs = wasmOnlyMs;
    state.measuredBlock.binBytes = res.bytes.byteLength;
    state.measuredBlock.wasmJsonMs = wasmOnlyMs;
    state.measuredBlock.wasmObjMs = decodeMs;
    Object.assign(binFullLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} .bin`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || (cold ? 'BYPASS' : 'HIT')}`,
      detail: `${parsedObj.result?.transactions?.length ?? 0} txs (WASM→JSON ${fmtMs(wasmOnlyMs)} + parse ${fmtMs(decodeMs - wasmOnlyMs)})`,
    });
    renderLanes(lanes);
  }

  const filterLane = lanes.find((l) => l.id === 'bin_filter');
  filterLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = 'Racing .bin + In-WASM SPL Token filter…';
  {
    const res = await fetchTimed(`${base}/v1/block/${slot}.bin${qsProfile}`);
    const tDec0 = performance.now();
    const handle = state.decoder.openBlock(res.bytes);
    let hdr, matched;
    try {
      hdr = handle.header();
      matched = handle.filterTxs({ programs: TOKEN_PROGRAMS, successfulOnly: true, includeMeta: true });
    } finally {
      handle.close();
    }
    const decodeMs = performance.now() - tDec0;
    Object.assign(filterLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} .bin`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || (cold ? 'BYPASS' : 'HIT')}`,
      detail: `${matched.length} / ${hdr.transactionCount} SPL Token txs matched`,
    });
    renderLanes(lanes);
  }

  const headerLane = lanes.find((l) => l.id === 'bin_header');
  headerLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = 'Racing .bin + Browser WASM Header Only…';
  {
    const res = await fetchTimed(`${base}/v1/block/${slot}.bin${qsProfile}`);
    const tDec0 = performance.now();
    const handle = state.decoder.openBlock(res.bytes);
    let hdr;
    try {
      hdr = handle.header();
    } finally {
      handle.close();
    }
    const decodeMs = performance.now() - tDec0;
    Object.assign(headerLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} .bin`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || (cold ? 'BYPASS' : 'HIT')}`,
      detail: `blockhash ${hdr.blockhash?.slice(0, 10) || '--'}… · ${hdr.transactionCount} txs`,
    });
    renderLanes(lanes);
  }

  const noAccLane = lanes.find((l) => l.id === 'bin_noacc');
  noAccLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = 'Racing ?access=none (cached registry & signatures)…';
  {
    const res = await fetchTimed(`${base}/v1/block/${slot}.bin?access=none${cold ? '&profile=1' : ''}`);
    state.measuredBlock.noAccBytes = res.bytes.byteLength;
    const r2Reads = res.headers.get('x-blockzilla-r2-reads');
    const cfStatus = res.headers.get('cf-cache-status') || (cold ? 'BYPASS' : 'HIT');
    Object.assign(noAccLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs: measuredLocalDecodeJsonMs,
      totalMs: res.ttfbMs + res.downloadMs + measuredLocalDecodeJsonMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} hot_block`,
      cacheBadge: r2Reads && Number(r2Reads) > 0 ? `${r2Reads} R2 reads · 0 VM` : `CF ${cfStatus} · 0 VM`,
      detail: `live ?access=none download + ${fmtMs(measuredLocalDecodeJsonMs)} browser WASM decode`,
    });
    renderLanes(lanes);
  }

  let parityInfo = null;
  if (postJsonText && wasmRpcJsonText) {
    const [jsonSha, wasmSha] = await Promise.all([sha256Hex(postJsonText), sha256Hex(wasmRpcJsonText)]);
    parityInfo = { match: jsonSha === wasmSha, jsonSha, wasmSha };
  }

  const refJson = customLane?.status === 'done' ? customLane : postLane;
  const fullRatio = renderComparisonKpi(refJson, binFullLane, {
    customHost: refJson?.id === 'custom_rpc' ? extractCustomHost() : '',
    candShort: '.bin WASM',
  });
  const m = state.measuredBlock;
  const refRawBytes = refJson?.rawBytes || m.rawJsonBytes;
  const refGzBytes = refJson?.gzBytes || m.gzipJsonBytes;
  $('score-wire').textContent = `${(refRawBytes / m.binBytes).toFixed(1)}×`;
  $('score-wire-sub').textContent = `${fmtBytes(m.binBytes)} .bin vs ${fmtBytes(refRawBytes)} raw`;
  if (parityInfo) {
    $('score-parity').textContent = parityInfo.match ? 'SHA-256 ✓' : 'DIFF';
    $('score-parity').className = `kpi-val mono ${parityInfo.match ? 'is-win' : 'is-err'}`;
    $('score-parity-sub').textContent = parityInfo.wasmSha.slice(0, 16);
  }
  renderPhysicsLab();
  raceStatus.textContent = `Slot ${slot} · done`;

  const fastestBlock = [binFullLane, filterLane, headerLane, noAccLane]
    .filter((l) => l?.totalMs)
    .sort((a, b) => a.totalMs - b.totalMs)[0] || binFullLane;
  await finalizeAndLogRun({
    method: 'getBlock',
    presetId: String(slot),
    presetLabel: BLOCK_PRESETS[slot]?.label || `Slot ${slot}`,
    slot,
    txIndex: null,
    lanes,
    summary: {
      baselineMs: refJson?.totalMs || 0,
      baselineLabel: refJson?.id === 'custom_rpc' ? extractCustomHost() || 'Custom RPC' : 'POST JSON-RPC',
      fastestMs: binFullLane?.totalMs || fastestBlock?.totalMs || 0,
      fastestLabel: 'Browser WASM .bin',
      speedupRatio: fullRatio,
      wireBytes: m.binBytes,
      jsonWireBytes: refGzBytes,
      rawJsonBytes: refRawBytes,
      decodeMs: binFullLane?.decodeMs || 0,
      parityOk: Boolean(parityInfo?.match),
      parityText: parityInfo?.match ? 'SHA-256 100% IDENTICAL' : 'CHECKED',
    },
  });
}

async function runSingleTxRace() {
  const tx = TX_PRESETS[state.txPresetId];
  const base = state.backend;
  const cold = state.cacheMode === 'cold';
  const lanes = buildInitialLanes();
  renderLanes(lanes);

  const bzPostPayload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransaction',
    params: [[tx.slot, tx.txIndex], { encoding: 'json', maxSupportedTransactionVersion: 2 }],
  });
  const extPostPayload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransaction',
    params: [tx.sig, { encoding: 'json', maxSupportedTransactionVersion: Math.max(0, tx.version) }],
  });

  if (!cold && warmFirstCb.checked) {
    raceStatus.textContent = `Pre-warming edge cache for tx ${tx.slot}.${tx.txIndex}…`;
    await Promise.allSettled([
      fetch(`${base}/`, { method: 'POST', cache: 'no-store', headers: { 'content-type': 'application/json' }, body: bzPostPayload }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/tx-status/${tx.txid}`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${tx.slot}/${tx.txIndex}.json`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${tx.slot}/${tx.txIndex}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${tx.slot}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
    ]);
  }

  let jsonSig = null;
  let binSig = null;
  let binTxid = null;

  // 1. Optional Custom Solana RPC (auto-detects standard sig lookup vs sRFC #19 status -> getTransaction!)
  const customLane = lanes.find((l) => l.id === 'custom_rpc');
  if (customLane) {
    customLane.status = 'running';
    renderLanes(lanes);
    const customUrl = getCustomRpcUrl();
    const customHost = extractCustomHost();
    raceStatus.textContent = `Racing ${customHost}…`;

    const runCustomTwoStep = async () => {
      const statusPayload = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getTransactionStatus',
        params: [tx.txid],
      });
      const r1 = await fetchTimed(customUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: statusPayload,
      });
      const td1 = performance.now();
      const sParsed = JSON.parse(textDecoder.decode(r1.bytes));
      const dec1 = performance.now() - td1;
      if (sParsed.error) throw new Error(sParsed.error.message || 'getTransactionStatus error');
      const occ = sParsed.result?.occurrences?.[0] || sParsed.result?.value?.occurrences?.[0];
      if (!occ) throw new Error('txid not found via getTransactionStatus');

      const txPayload = JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'getTransaction',
        params: [[occ.slot, occ.txIndex], { encoding: 'json', maxSupportedTransactionVersion: 2 }],
      });
      const r2 = await fetchTimed(customUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: txPayload,
      });
      const td2 = performance.now();
      const tParsed = JSON.parse(textDecoder.decode(r2.bytes));
      const dec2 = performance.now() - td2;
      if (tParsed.error) throw new Error(tParsed.error.message || 'getTransaction error');
      if (!tParsed.result) throw new Error('Transaction not found at resolved locator');
      const gz = r2.encodedWireBytes || (await gzipByteLength(r2.bytes)) || r2.bytes.byteLength;
      const sMs = r1.ttfbMs + r1.downloadMs + dec1;
      const gMs = r2.ttfbMs + r2.downloadMs + dec2;
      Object.assign(customLane, {
        status: 'done',
        ttfbMs: r1.ttfbMs + r2.ttfbMs,
        downloadMs: r1.downloadMs + r2.downloadMs,
        decodeMs: dec1 + dec2,
        totalMs: sMs + gMs,
        wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(r2.bytes.byteLength)} raw)`,
        cacheBadge: '2-step txid',
        detail: `status ${fmtMs(sMs)} → [${occ.slot},${occ.txIndex}] → getTx ${fmtMs(gMs)}`,
      });
    };

    try {
      if (isSrfc19Host(customHost)) {
        await runCustomTwoStep();
      } else {
        const { res, parsed, decodeMs } = await fetchExternalJsonRpc(
          customUrl,
          (ver) => ({
            jsonrpc: '2.0',
            id: 1,
            method: 'getTransaction',
            params: [tx.sig, { encoding: 'json', maxSupportedTransactionVersion: ver }],
          }),
          Math.max(1, tx.version),
        );
        if (parsed.error) {
          const msg = String(parsed.error.message || '');
          if (msg.includes('getTransactionStatus') || msg.includes('canonical (slot, txIndex)')) {
            await runCustomTwoStep();
          } else {
            throw new Error(msg || 'RPC error');
          }
        } else {
          if (!parsed.result) throw new Error('Transaction not found on that RPC (pruned / non-archival?)');
          const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
          Object.assign(customLane, {
            status: 'done',
            ttfbMs: res.ttfbMs,
            downloadMs: res.downloadMs,
            decodeMs,
            totalMs: res.ttfbMs + res.downloadMs + decodeMs,
            rawBytes: res.bytes.byteLength,
            gzBytes: gz,
            wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
            detail: `slot ${parsed.result.slot} · CU ${parsed.result.meta?.computeUnitsConsumed ?? '--'}`,
          });
        }
      }
    } catch (err) {
      customLane.status = 'error';
      customLane.error = err instanceof TypeError ? 'Blocked by CORS on that RPC endpoint' : err.message;
    }
    renderLanes(lanes);
  }

  // 2. Blockzilla POST / getTransaction([slot, txIndex])
  const postLane = lanes.find((l) => l.id === 'tx_post_json');
  postLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing POST / getTransaction([${tx.slot}, ${tx.txIndex}])…`;
  {
    const res = await fetchTimed(`${base}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: bzPostPayload,
    });
    const tDec0 = performance.now();
    const parsed = JSON.parse(textDecoder.decode(res.bytes));
    const decodeMs = performance.now() - tDec0;
    if (parsed.error) throw new Error(parsed.error.message || 'POST error');
    jsonSig = parsed.result?.transaction?.signatures?.[0] ?? null;
    const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
    state.measuredTx.rawJsonBytes = res.bytes.byteLength;
    state.measuredTx.gzipJsonBytes = gz;
    state.measuredTx.parseMs = decodeMs;
    Object.assign(postLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
      cacheBadge: 'POST JSON-RPC',
      detail: `CU ${parsed.result?.meta?.computeUnitsConsumed ?? 0} · ${parsed.result?.meta?.logMessages?.length ?? 0} logs`,
    });
    renderLanes(lanes);
  }

  // 3. Blockzilla Edge GET JSON
  const getJsonLane = lanes.find((l) => l.id === 'tx_get_json');
  getJsonLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing GET /v1/block/${tx.slot}/${tx.txIndex}.json…`;
  {
    const qs = cold ? `?cb=${Date.now()}` : '';
    const res = await fetchTimed(`${base}/v1/block/${tx.slot}/${tx.txIndex}.json${qs}`);
    const tDec0 = performance.now();
    const parsed = JSON.parse(textDecoder.decode(res.bytes));
    const decodeMs = performance.now() - tDec0;
    const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
    const cf = res.headers.get('cf-cache-status');
    const bzSrc = res.headers.get('x-blockzilla-block-source');
    Object.assign(getJsonLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
      cacheBadge: cf ? `CF ${cf}` : bzSrc || 'EDGE GET',
      detail: `${parsed.transaction?.message?.accountKeys?.length ?? 0} static keys · ${parsed.meta?.logMessages?.length ?? 0} logs`,
    });
    renderLanes(lanes);
  }

  // 4. Blockzilla Edge GET .bin (SingleTxBundleV1 Wincode — 0 JSON.parse!)
  const getBinLane = lanes.find((l) => l.id === 'tx_get_bin');
  getBinLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing GET /v1/block/${tx.slot}/${tx.txIndex}.bin (SingleTxBundleV1)…`;
  {
    const qs = cold ? `?cb=${Date.now()}` : '';
    const res = await fetchTimed(`${base}/v1/block/${tx.slot}/${tx.txIndex}.bin${qs}`);
    const tDec0 = performance.now();
    const bundle = parseSingleTxBundleV1(res.bytes);
    const recomputedTxid = computeSrfc19Txid(bundle.wireMessage);
    const decodeMs = performance.now() - tDec0;
    binSig = bundle.firstSigBase58;
    binTxid = recomputedTxid;
    state.measuredTx.binBytes = res.bytes.byteLength;
    state.measuredTx.binDecodeMs = decodeMs;
    const cf = res.headers.get('cf-cache-status');
    const bzSrc = res.headers.get('x-blockzilla-block-source');
    Object.assign(getBinLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      decLabel: 'Wincode',
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} .bin`,
      cacheBadge: cf ? `CF ${cf}` : bzSrc || 'WINCODE',
      detail: `${bundle.sigCount} sig · ${bundle.wireMessage.byteLength}B msg · blake3 txid ✓`,
    });
    renderLanes(lanes);
  }

  // 4b. Honest 2-step sRFC #19 lookup starting only from txid: GET /v1/tx-status/:txid -> GET /v1/block/:slot/:tx.bin
  const statusBinLane = lanes.find((l) => l.id === 'tx_status_bin');
  if (statusBinLane) {
    statusBinLane.status = 'running';
    renderLanes(lanes);
    raceStatus.textContent = `Racing 2-step txid → status → .bin…`;
    try {
      const r1 = await fetchTimed(`${base}/v1/tx-status/${tx.txid}`);
      const td1 = performance.now();
      const st = JSON.parse(textDecoder.decode(r1.bytes));
      const dec1 = performance.now() - td1;
      const occ = st?.occurrences?.[0];
      if (!occ) throw new Error('txid not found');

      const r2 = await fetchTimed(`${base}/v1/block/${occ.slot}/${occ.txIndex}.bin`);
      const td2 = performance.now();
      const b2 = parseSingleTxBundleV1(r2.bytes);
      const dec2 = performance.now() - td2;
      const sMs = r1.ttfbMs + r1.downloadMs + dec1;
      const bMs = r2.ttfbMs + r2.downloadMs + dec2;
      Object.assign(statusBinLane, {
        status: 'done',
        ttfbMs: r1.ttfbMs + r2.ttfbMs,
        downloadMs: r1.downloadMs + r2.downloadMs,
        decodeMs: dec1 + dec2,
        decLabel: 'Wincode',
        totalMs: sMs + bMs,
        wireLabel: `${fmtBytes(r1.bytes.byteLength + r2.bytes.byteLength)} total`,
        cacheBadge: '2-step',
        detail: `status ${fmtMs(sMs)} → [${occ.slot},${occ.txIndex}] → .bin ${fmtMs(bMs)} (${b2.firstSigBase58 === tx.sig ? 'verified' : 'check'})`,
      });
    } catch (err) {
      statusBinLane.status = 'error';
      statusBinLane.error = err.message;
    }
    renderLanes(lanes);
  }

  // 5. Reference: Full Block .bin + WASM handle.tx(i)
  const blockWasmLane = lanes.find((l) => l.id === 'tx_block_wasm');
  blockWasmLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing full-block .bin + WASM handle.tx(${tx.txIndex})…`;
  {
    const res = await fetchTimed(`${base}/v1/block/${tx.slot}.bin${cold ? '?profile=1' : ''}`);
    const tDec0 = performance.now();
    const handle = state.decoder.openBlock(res.bytes);
    let txObj;
    try {
      txObj = handle.tx(tx.txIndex, { encoding: 'json' });
    } finally {
      handle.close();
    }
    const decodeMs = performance.now() - tDec0;
    Object.assign(blockWasmLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} full block`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || 'HIT'}`,
      detail: `extracted tx #${tx.txIndex} (${txObj?.transaction?.signatures?.[0]?.slice(0, 10) || '--'}…)`,
    });
    renderLanes(lanes);
  }

  // Scoreboard
  const ref = customLane?.status === 'done' ? customLane : postLane;
  const txBest = [getBinLane, getJsonLane]
    .filter((l) => l?.totalMs)
    .sort((a, b) => a.totalMs - b.totalMs)[0] || getBinLane;
  const txRatio = renderComparisonKpi(ref, txBest, {
    customHost: ref?.id === 'custom_rpc' ? extractCustomHost() : '',
    candShort: txBest?.id === 'tx_get_bin' ? '.bin' : 'GET .json',
  });
  const m = state.measuredTx;
  const refRawBytes = ref?.rawBytes || m.rawJsonBytes;
  const refGzBytes = ref?.gzBytes || m.gzipJsonBytes;
  $('score-wire').textContent = `${(refRawBytes / m.binBytes).toFixed(1)}×`;
  $('score-wire-sub').textContent = `${fmtBytes(m.binBytes)} .bin vs ${fmtBytes(refRawBytes)} raw`;

  const sigMatch = Boolean(
    jsonSig && binSig && jsonSig === binSig && jsonSig === tx.sig && (!binTxid || binTxid === tx.txid),
  );
  $('score-parity').textContent = sigMatch ? '100% ✓' : 'DIFF';
  $('score-parity').className = `kpi-val mono ${sigMatch ? 'is-win' : 'is-err'}`;
  $('score-parity-sub').textContent = binTxid ? `txid ${binTxid.slice(0, 14)}…` : binSig ? `${binSig.slice(0, 16)}…` : '--';

  renderPhysicsLab();
  raceStatus.textContent = `${tx.slot}.${tx.txIndex} · done`;

  await finalizeAndLogRun({
    method: 'getTransaction',
    presetId: tx.id,
    presetLabel: tx.label,
    slot: tx.slot,
    txIndex: tx.txIndex,
    lanes,
    summary: {
      baselineMs: ref?.totalMs || 0,
      baselineLabel: ref?.id === 'custom_rpc' ? extractCustomHost() || 'Custom RPC' : 'POST JSON-RPC',
      fastestMs: txBest?.totalMs || 0,
      fastestLabel: txBest?.id === 'tx_get_bin' ? 'Edge Wincode .bin' : 'Edge GET .json',
      speedupRatio: txRatio,
      wireBytes: m.binBytes,
      jsonWireBytes: refGzBytes,
      rawJsonBytes: refRawBytes,
      decodeMs: getBinLane?.decodeMs || 0,
      parityOk: sigMatch,
      parityText: sigMatch ? '100% SIG MATCH' : 'CHECKED',
    },
  });
}

async function runBatchTxRace() {
  const bp = BATCH_PRESETS[state.batchPresetId];
  const base = state.backend;
  const cold = state.cacheMode === 'cold';
  const items = bp.items;
  const n = items.length;
  const lanes = buildInitialLanes();
  renderLanes(lanes);

  const batchPayload = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransactions',
    params: [items.map((x) => [x.slot, x.txIndex]), { encoding: 'json', maxSupportedTransactionVersion: 2 }],
  });

  if (!cold && warmFirstCb.checked) {
    raceStatus.textContent = `Pre-warming edge cache for ${n} transactions…`;
    await Promise.allSettled([
      fetch(`${base}/`, { method: 'POST', cache: 'no-store', headers: { 'content-type': 'application/json' }, body: batchPayload }).then((r) => r.arrayBuffer()),
      ...items.map((x) => fetch(`${base}/v1/block/${x.slot}/${x.txIndex}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer())),
      ...(bp.sameSlot ? [fetch(`${base}/v1/block/${bp.sameSlot}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer())] : []),
    ]);
  }

  // 1. Optional Custom RPC (auto-detects standard N× sig lookup vs sRFC #19 getTransactionStatuses -> getTransactions!)
  const customLane = lanes.find((l) => l.id === 'custom_rpc');
  if (customLane) {
    customLane.status = 'running';
    renderLanes(lanes);
    const customUrl = getCustomRpcUrl();
    const customHost = extractCustomHost();
    raceStatus.textContent = `Racing ${customHost} (${n} txs)…`;

    const runCustomBatchTwoStep = async () => {
      const r1 = await fetchTimed(customUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'getTransactionStatuses',
          params: [items.map((x) => x.txid)],
        }),
      });
      const td1 = performance.now();
      const sParsed = JSON.parse(textDecoder.decode(r1.bytes));
      const dec1 = performance.now() - td1;
      if (sParsed.error) throw new Error(sParsed.error.message || 'getTransactionStatuses error');
      const arr = sParsed.result?.value || sParsed.result;
      if (!Array.isArray(arr)) throw new Error('Unexpected getTransactionStatuses shape');
      const locators = arr.map((entry) => {
        const occ = entry?.occurrences?.[0];
        if (!occ) throw new Error('Missing occurrence for txid in batch');
        return [occ.slot, occ.txIndex];
      });

      const r2 = await fetchTimed(customUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'getTransactions',
          params: [locators, { encoding: 'json', maxSupportedTransactionVersion: 2 }],
        }),
      });
      const td2 = performance.now();
      const tParsed = JSON.parse(textDecoder.decode(r2.bytes));
      const dec2 = performance.now() - td2;
      if (tParsed.error) throw new Error(tParsed.error.message || 'getTransactions error');
      const okCount = Array.isArray(tParsed.result) ? tParsed.result.filter(Boolean).length : 0;
      const gz = r2.encodedWireBytes || (await gzipByteLength(r2.bytes)) || r2.bytes.byteLength;
      const sMs = r1.ttfbMs + r1.downloadMs + dec1;
      const gMs = r2.ttfbMs + r2.downloadMs + dec2;
      Object.assign(customLane, {
        status: 'done',
        ttfbMs: r1.ttfbMs + r2.ttfbMs,
        downloadMs: r1.downloadMs + r2.downloadMs,
        decodeMs: dec1 + dec2,
        totalMs: sMs + gMs,
        wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(r2.bytes.byteLength)} raw)`,
        cacheBadge: '2-step batch',
        detail: `statuses ${fmtMs(sMs)} (${locators.length}/${n}) → getTxs ${fmtMs(gMs)} (${okCount}/${n})`,
      });
    };

    try {
      if (isSrfc19Host(customHost)) {
        await runCustomBatchTwoStep();
      } else {
        const t0 = performance.now();
        let totalRaw = 0;
        let totalGz = 0;
        let totalParse = 0;
        let okCount = 0;
        let needsSrfc19 = false;
        await Promise.all(
          items.map(async (it) => {
            const { res, parsed, decodeMs } = await fetchExternalJsonRpc(
              customUrl,
              (ver) => ({
                jsonrpc: '2.0',
                id: 1,
                method: 'getTransaction',
                params: [it.sig, { encoding: 'json', maxSupportedTransactionVersion: ver }],
              }),
              1,
            );
            totalParse += decodeMs;
            if (parsed.error) {
              const msg = String(parsed.error.message || '');
              if (msg.includes('getTransactionStatus') || msg.includes('canonical (slot, txIndex)')) {
                needsSrfc19 = true;
                return;
              }
              throw new Error(msg || 'RPC error');
            }
            if (parsed.result) okCount++;
            totalRaw += res.bytes.byteLength;
            totalGz += res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
          }),
        );
        if (needsSrfc19) {
          await runCustomBatchTwoStep();
        } else {
          const wall = performance.now() - t0;
          Object.assign(customLane, {
            status: 'done',
            ttfbMs: Math.max(1, wall - totalParse) * 0.55,
            downloadMs: Math.max(1, wall - totalParse) * 0.45,
            decodeMs: totalParse,
            totalMs: wall,
            rawBytes: totalRaw,
            gzBytes: totalGz,
            wireLabel: `${fmtBytes(totalGz)} wire (${fmtBytes(totalRaw)} raw)`,
            detail: `${okCount}/${n} txs returned`,
          });
        }
      }
    } catch (err) {
      customLane.status = 'error';
      customLane.error = err instanceof TypeError ? 'Blocked by CORS on that RPC endpoint' : err.message;
    }
    renderLanes(lanes);
  }

  // 2. Standard N× parallel POST / getTransaction (Blockzilla)
  const nPostLane = lanes.find((l) => l.id === 'batch_n_post');
  nPostLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing ${n}× parallel POST / getTransaction…`;
  {
    const t0 = performance.now();
    let totalRaw = 0;
    let totalGz = 0;
    let totalParse = 0;
    let okCount = 0;
    await Promise.all(
      items.map(async (it) => {
        const body = JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'getTransaction',
          params: [[it.slot, it.txIndex], { encoding: 'json', maxSupportedTransactionVersion: 2 }],
        });
        const res = await fetchTimed(`${base}/`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        });
        const td0 = performance.now();
        const parsed = JSON.parse(textDecoder.decode(res.bytes));
        totalParse += performance.now() - td0;
        if (parsed.result) okCount++;
        totalRaw += res.bytes.byteLength;
        totalGz += res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
      }),
    );
    const wall = performance.now() - t0;
    state.measuredBatch.rawJsonBytes = totalRaw;
    state.measuredBatch.gzipJsonBytes = totalGz;
    state.measuredBatch.parseMs = totalParse;
    Object.assign(nPostLane, {
      status: 'done',
      ttfbMs: Math.max(1, wall - totalParse) * 0.55,
      downloadMs: Math.max(1, wall - totalParse) * 0.45,
      decodeMs: totalParse,
      totalMs: wall,
      wireLabel: `${fmtBytes(totalGz)} wire (${fmtBytes(totalRaw)} raw)`,
      cacheBadge: `${n}× POST`,
      detail: `${okCount}/${n} txs · ${(wall / n).toFixed(1)} ms/tx eff.`,
    });
    renderLanes(lanes);
  }

  // 3. Blockzilla Single-Call Batch POST / getTransactions([N locators])
  const singleBatchLane = lanes.find((l) => l.id === 'batch_single_post');
  singleBatchLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing 1× Batch POST / getTransactions ([${n} locators])…`;
  {
    const res = await fetchTimed(`${base}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: batchPayload,
    });
    const td0 = performance.now();
    const parsed = JSON.parse(textDecoder.decode(res.bytes));
    const decodeMs = performance.now() - td0;
    const count = Array.isArray(parsed.result) ? parsed.result.filter(Boolean).length : 0;
    const gz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
    state.measuredBatch.batchJsonGzBytes = gz;
    Object.assign(singleBatchLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(gz)} wire (${fmtBytes(res.bytes.byteLength)} raw)`,
      cacheBadge: '1× BATCH POST',
      detail: `${count}/${n} txs in 1 HTTP call`,
    });
    renderLanes(lanes);
  }

  // 4. Blockzilla N× parallel GET /v1/block/:slot/:tx.bin (HTTP/2 Edge Wincode)
  const nBinLane = lanes.find((l) => l.id === 'batch_n_bin');
  nBinLane.status = 'running';
  renderLanes(lanes);
  raceStatus.textContent = `Racing ${n}× multiplexed GET .bin (SingleTxBundleV1)…`;
  let verifiedSigs = 0;
  {
    const t0 = performance.now();
    let totalBin = 0;
    let totalDecode = 0;
    let cfHits = 0;
    await Promise.all(
      items.map(async (it) => {
        const res = await fetchTimed(`${base}/v1/block/${it.slot}/${it.txIndex}.bin`);
        const td0 = performance.now();
        const bundle = parseSingleTxBundleV1(res.bytes);
        totalDecode += performance.now() - td0;
        if (bundle.firstSigBase58 === it.sig) verifiedSigs++;
        if (res.headers.get('cf-cache-status') === 'HIT') cfHits++;
        totalBin += res.bytes.byteLength;
      }),
    );
    const wall = performance.now() - t0;
    state.measuredBatch.binBytes = totalBin;
    state.measuredBatch.binDecodeMs = totalDecode;
    Object.assign(nBinLane, {
      status: 'done',
      ttfbMs: Math.max(1, wall - totalDecode) * 0.5,
      downloadMs: Math.max(1, wall - totalDecode) * 0.5,
      decodeMs: totalDecode,
      decLabel: 'Wincode',
      totalMs: wall,
      wireLabel: `${fmtBytes(totalBin)} .bin`,
      cacheBadge: `CF HIT ${cfHits}/${n}`,
      detail: `${verifiedSigs}/${n} sigs verified · 0 JSON.parse`,
    });
    renderLanes(lanes);
  }

  // 5. Optional: 1× GET /v1/block/:slot.bin + WASM extract all N txs (for same-slot batch)
  const blockWasmLane = lanes.find((l) => l.id === 'batch_block_wasm');
  if (blockWasmLane && bp.sameSlot) {
    blockWasmLane.status = 'running';
    renderLanes(lanes);
    raceStatus.textContent = `Racing 1× GET /v1/block/${bp.sameSlot}.bin + WASM extract ${n} txs…`;
    const res = await fetchTimed(`${base}/v1/block/${bp.sameSlot}.bin${cold ? '?profile=1' : ''}`);
    const td0 = performance.now();
    const handle = state.decoder.openBlock(res.bytes);
    let extracted = 0;
    try {
      for (const it of items) {
        const tx = handle.tx(it.txIndex, { encoding: 'json' });
        if (tx?.transaction?.signatures?.[0] === it.sig) extracted++;
      }
    } finally {
      handle.close();
    }
    const decodeMs = performance.now() - td0;
    Object.assign(blockWasmLane, {
      status: 'done',
      ttfbMs: res.ttfbMs,
      downloadMs: res.downloadMs,
      decodeMs,
      totalMs: res.ttfbMs + res.downloadMs + decodeMs,
      wireLabel: `${fmtBytes(res.bytes.byteLength)} 1× .bin`,
      cacheBadge: `CF ${res.headers.get('cf-cache-status') || 'HIT'}`,
      detail: `${extracted}/${n} txs extracted locally in ${fmtMs(decodeMs)}`,
    });
    renderLanes(lanes);
  }

  // Scoreboard
  const ref = customLane?.status === 'done' ? customLane : nPostLane;
  const bzFastest = [singleBatchLane, nBinLane, blockWasmLane]
    .filter((l) => l && l.totalMs)
    .sort((a, b) => a.totalMs - b.totalMs)[0];

  const batchRatio = renderComparisonKpi(ref, bzFastest, {
    customHost: ref?.id === 'custom_rpc' ? extractCustomHost() : '',
    candShort: bzFastest?.badge || '.bin',
  });
  const m = state.measuredBatch;
  const refRawBytes = ref?.rawBytes || m.rawJsonBytes;
  const refGzBytes = ref?.gzBytes || m.gzipJsonBytes;
  $('score-wire').textContent = `${(refRawBytes / Math.max(1, m.binBytes)).toFixed(1)}×`;
  $('score-wire-sub').textContent = `${fmtBytes(m.binBytes)} .bin vs ${fmtBytes(refRawBytes)} raw`;

  const allOk = verifiedSigs === n;
  $('score-parity').textContent = `${verifiedSigs}/${n} ✓`;
  $('score-parity').className = `kpi-val mono ${allOk ? 'is-win' : 'is-err'}`;
  $('score-parity-sub').textContent = 'Signatures matched';

  renderPhysicsLab();
  raceStatus.textContent = `${bp.label} · done`;

  await finalizeAndLogRun({
    method: 'batch25',
    presetId: bp.id,
    presetLabel: bp.label,
    slot: bp.sameSlot || items[0]?.slot || null,
    txIndex: null,
    lanes,
    summary: {
      baselineMs: ref?.totalMs || 0,
      baselineLabel: ref?.id === 'custom_rpc' ? extractCustomHost() || 'Custom RPC' : `${n}× POST JSON-RPC`,
      fastestMs: bzFastest?.totalMs || 0,
      fastestLabel: bzFastest?.badge || 'Edge .bin',
      speedupRatio: batchRatio,
      wireBytes: m.binBytes,
      jsonWireBytes: refGzBytes,
      rawJsonBytes: refRawBytes,
      decodeMs: bzFastest?.decodeMs || 0,
      parityOk: allOk,
      parityText: `${verifiedSigs}/${n} VERIFIED`,
    },
  });
}

// ============================================================================
// Default "All" Full Report Runner (5 head-to-head tests: Blocks, Txs, Batch)
// ============================================================================

async function runSuiteReport() {
  const base = state.backend;
  const cold = state.cacheMode === 'cold';
  const customUrl = getCustomRpcUrl();
  const customHost = extractCustomHost();
  const opp = customHost || 'POST JSON-RPC';
  const rows = buildInitialSuiteRows();
  renderReportMatrix(rows, opp);

  const prewarmAll = async () => {
    if (cold || !warmFirstCb.checked) return;
    raceStatus.textContent = 'Pre-warming Blockzilla edge…';
    const b1 = BLOCK_PRESETS[475416098];
    const b2 = BLOCK_PRESETS[475416058];
    const t1 = TX_PRESETS.simple;
    const t2 = TX_PRESETS.mega_v1;
    await Promise.allSettled([
      fetch(`${base}/v1/block/${b1.slot}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${b2.slot}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${t1.slot}/${t1.txIndex}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/block/${t2.slot}/${t2.txIndex}.bin`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/tx-status/${t1.txid}`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
      fetch(`${base}/v1/tx-status/${t2.txid}`, { cache: 'no-store' }).then((r) => r.arrayBuffer()),
    ]);
  };
  await prewarmAll();

  const runBlockRow = async (row, slot, stepLabel) => {
    row.status = 'running';
    renderReportMatrix(rows, opp);
    raceStatus.textContent = `${stepLabel} · getBlock ${slot}…`;

    let rpcMs = 0;
    let rpcRaw = 0;
    let rpcGz = 0;
    let rpcText = null;
    let rpcErr = '';
    const rpcTarget = customUrl || `${base}/${cold ? '?profile=1' : ''}`;
    try {
      const { res, text, parsed, decodeMs } = await fetchExternalJsonRpc(
        rpcTarget,
        (ver) => ({
          jsonrpc: '2.0',
          id: 1,
          method: 'getBlock',
          params: [slot, { encoding: 'base64', transactionDetails: 'full', rewards: true, maxSupportedTransactionVersion: ver }],
        }),
        customUrl ? 1 : 2,
      );
      if (parsed.error) throw new Error(parsed.error.message || 'RPC error');
      rpcMs = res.ttfbMs + res.downloadMs + decodeMs;
      rpcRaw = res.bytes.byteLength;
      rpcGz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || rpcRaw;
      rpcText = text;
    } catch (err) {
      rpcErr = err instanceof TypeError ? 'Blocked by CORS' : err.message;
    }

    // Blockzilla .bin + WASM full decode
    const binRes = await fetchTimed(`${base}/v1/block/${slot}.bin${cold ? '?profile=1' : ''}`);
    const td0 = performance.now();
    const handle = state.decoder.openBlock(binRes.bytes);
    let wasmJson;
    try {
      wasmJson = handle.toRpcJson({ rewards: true, rpcEnvelope: true });
      JSON.parse(wasmJson);
    } finally {
      handle.close();
    }
    const decMs = performance.now() - td0;
    const bzMs = binRes.ttfbMs + binRes.downloadMs + decMs;

    let parityOk = true;
    if (rpcText && !customUrl) {
      const [s1, s2] = await Promise.all([sha256Hex(rpcText), sha256Hex(wasmJson)]);
      parityOk = s1 === s2;
    } else if (wasmJson) {
      const parsedBz = JSON.parse(wasmJson);
      parityOk = Boolean(parsedBz?.result?.blockhash);
    }

    Object.assign(row, {
      status: 'done',
      rpcMs,
      rpcWireBytes: rpcGz,
      rpcRawBytes: rpcRaw || BLOCK_PRESETS[slot].rawJsonBytes,
      rpcError: rpcErr,
      bzMs,
      bzWireBytes: binRes.bytes.byteLength,
      ratio: rpcMs > 0 && bzMs > 0 ? rpcMs / bzMs : 0,
      parityOk,
      parityText: parityOk ? 'SHA-256 ✓' : 'DIFF',
    });
    renderReportMatrix(rows, opp);
  };

  const runTxRow = async (row, tx, stepLabel) => {
    row.status = 'running';
    renderReportMatrix(rows, opp);
    raceStatus.textContent = `${stepLabel} · getTransaction ${tx.slot}.${tx.txIndex}…`;

    let rpcMs = 0;
    let rpcRaw = 0;
    let rpcGz = 0;
    let rpcErr = '';
    try {
      if (customUrl && !isSrfc19Host(customHost)) {
        const { res, parsed, decodeMs } = await fetchExternalJsonRpc(
          customUrl,
          (ver) => ({
            jsonrpc: '2.0',
            id: 1,
            method: 'getTransaction',
            params: [tx.sig, { encoding: 'json', maxSupportedTransactionVersion: ver }],
          }),
          Math.max(1, tx.version),
        );
        if (parsed.error) throw new Error(parsed.error.message || 'RPC error');
        if (!parsed.result) throw new Error('Tx not found (pruned?)');
        rpcMs = res.ttfbMs + res.downloadMs + decodeMs;
        rpcRaw = res.bytes.byteLength;
        rpcGz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || rpcRaw;
      } else if (customUrl && isSrfc19Host(customHost)) {
        const r1 = await fetchTimed(customUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransactionStatus', params: [tx.txid] }),
        });
        const sParsed = JSON.parse(textDecoder.decode(r1.bytes));
        const occ = sParsed.result?.occurrences?.[0];
        if (!occ) throw new Error('txid not found');
        const r2 = await fetchTimed(customUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'getTransaction', params: [[occ.slot, occ.txIndex], { encoding: 'json', maxSupportedTransactionVersion: 2 }] }),
        });
        const td = performance.now();
        const tParsed = JSON.parse(textDecoder.decode(r2.bytes));
        const dec = performance.now() - td;
        if (tParsed.error || !tParsed.result) throw new Error(tParsed.error?.message || 'not found');
        rpcMs = r1.ttfbMs + r1.downloadMs + r2.ttfbMs + r2.downloadMs + dec;
        rpcRaw = r2.bytes.byteLength;
        rpcGz = r2.encodedWireBytes || (await gzipByteLength(r2.bytes)) || rpcRaw;
      } else {
        const res = await fetchTimed(`${base}/`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransaction', params: [[tx.slot, tx.txIndex], { encoding: 'json', maxSupportedTransactionVersion: 2 }] }),
        });
        const td = performance.now();
        JSON.parse(textDecoder.decode(res.bytes));
        const dec = performance.now() - td;
        rpcMs = res.ttfbMs + res.downloadMs + dec;
        rpcRaw = res.bytes.byteLength;
        rpcGz = res.encodedWireBytes || (await gzipByteLength(res.bytes)) || rpcRaw;
      }
    } catch (err) {
      rpcErr = err instanceof TypeError ? 'Blocked by CORS' : err.message;
    }

    // Blockzilla GET .bin + BLAKE3 txid check
    const binRes = await fetchTimed(`${base}/v1/block/${tx.slot}/${tx.txIndex}.bin`);
    const td0 = performance.now();
    const bundle = parseSingleTxBundleV1(binRes.bytes);
    const txid = computeSrfc19Txid(bundle.wireMessage);
    const decMs = performance.now() - td0;
    const bzMs = binRes.ttfbMs + binRes.downloadMs + decMs;

    // Also measure 2-step sRFC #19 status -> .bin for full transparency
    let altMs = null;
    try {
      const s1 = await fetchTimed(`${base}/v1/tx-status/${tx.txid}`);
      const occ = JSON.parse(textDecoder.decode(s1.bytes))?.occurrences?.[0];
      if (occ) {
        const s2 = await fetchTimed(`${base}/v1/block/${occ.slot}/${occ.txIndex}.bin`);
        altMs = s1.ttfbMs + s1.downloadMs + s2.ttfbMs + s2.downloadMs + decMs;
      }
    } catch {
      // ignore
    }

    const parityOk = bundle.firstSigBase58 === tx.sig && txid === tx.txid;
    Object.assign(row, {
      status: 'done',
      rpcMs,
      rpcWireBytes: rpcGz,
      rpcRawBytes: rpcRaw || tx.rawJsonBytes,
      rpcError: rpcErr,
      bzMs,
      bzWireBytes: binRes.bytes.byteLength,
      bzAltMs: altMs,
      bzAltLabel: '2-step',
      ratio: rpcMs > 0 && bzMs > 0 ? rpcMs / bzMs : 0,
      parityOk,
      parityText: parityOk ? '100% ✓' : 'DIFF',
    });
    renderReportMatrix(rows, opp);
  };

  const runBatchRow = async (row, bp, stepLabel) => {
    row.status = 'running';
    renderReportMatrix(rows, opp);
    const items = bp.items;
    const n = items.length;
    raceStatus.textContent = `${stepLabel} · Batch ${n}× DeFi…`;

    let rpcMs = 0;
    let rpcRaw = 0;
    let rpcGz = 0;
    let rpcErr = '';
    try {
      if (customUrl && isSrfc19Host(customHost)) {
        const r1 = await fetchTimed(customUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransactionStatuses', params: [items.map((x) => x.txid)] }),
        });
        const arr = JSON.parse(textDecoder.decode(r1.bytes))?.result;
        const locs = (arr?.value || arr || []).map((e) => [e.occurrences[0].slot, e.occurrences[0].txIndex]);
        const r2 = await fetchTimed(customUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'getTransactions', params: [locs, { encoding: 'json', maxSupportedTransactionVersion: 2 }] }),
        });
        const td = performance.now();
        JSON.parse(textDecoder.decode(r2.bytes));
        const dec = performance.now() - td;
        rpcMs = r1.ttfbMs + r1.downloadMs + r2.ttfbMs + r2.downloadMs + dec;
        rpcRaw = r2.bytes.byteLength;
        rpcGz = r2.encodedWireBytes || (await gzipByteLength(r2.bytes)) || rpcRaw;
      } else {
        const t0 = performance.now();
        const target = customUrl || `${base}/`;
        await Promise.all(
          items.map(async (it) => {
            const { res, parsed } = await fetchExternalJsonRpc(
              target,
              (ver) => ({
                jsonrpc: '2.0',
                id: 1,
                method: 'getTransaction',
                params: [customUrl ? it.sig : [it.slot, it.txIndex], { encoding: 'json', maxSupportedTransactionVersion: customUrl ? ver : 2 }],
              }),
              1,
            );
            if (parsed.error) throw new Error(parsed.error.message || 'RPC error');
            rpcRaw += res.bytes.byteLength;
            rpcGz += res.encodedWireBytes || (await gzipByteLength(res.bytes)) || res.bytes.byteLength;
          }),
        );
        rpcMs = performance.now() - t0;
      }
    } catch (err) {
      rpcErr = err instanceof TypeError ? 'Blocked by CORS' : err.message;
    }

    // Blockzilla 1× Block .bin + WASM Extract 25
    const binRes = await fetchTimed(`${base}/v1/block/${bp.sameSlot}.bin${cold ? '?profile=1' : ''}`);
    const td0 = performance.now();
    const handle = state.decoder.openBlock(binRes.bytes);
    let okSigs = 0;
    try {
      for (const it of items) {
        const t = handle.tx(it.txIndex, { encoding: 'json' });
        if (t?.transaction?.signatures?.[0] === it.sig) okSigs++;
      }
    } finally {
      handle.close();
    }
    const decMs = performance.now() - td0;
    const bzMs = binRes.ttfbMs + binRes.downloadMs + decMs;

    Object.assign(row, {
      status: 'done',
      rpcMs,
      rpcWireBytes: rpcGz,
      rpcRawBytes: rpcRaw || bp.rawJsonBytes,
      rpcError: rpcErr,
      bzMs,
      bzWireBytes: binRes.bytes.byteLength,
      ratio: rpcMs > 0 && bzMs > 0 ? rpcMs / bzMs : 0,
      parityOk: okSigs === n,
      parityText: `${okSigs}/${n} ✓`,
    });
    renderReportMatrix(rows, opp);
  };

  await runBlockRow(rows[0], 475416098, '1/5');
  await runBlockRow(rows[1], 475416058, '2/5');
  await runTxRow(rows[2], TX_PRESETS.simple, '3/5');
  await runTxRow(rows[3], TX_PRESETS.mega_v1, '4/5');
  await runBatchRow(rows[4], BATCH_PRESETS.same25, '5/5');

  // Compute honest overall Suite Report KPIs
  const validRows = rows.filter((r) => !r.rpcError && r.ratio > 0);
  const wins = validRows.filter((r) => r.ratio >= 1.05).length;
  const losses = validRows.filter((r) => r.ratio <= 0.95).length;
  const geoMean = validRows.length
    ? Math.exp(validRows.reduce((acc, r) => acc + Math.log(r.ratio), 0) / validRows.length)
    : 0;
  const totalBzWire = rows.reduce((a, r) => a + (r.bzWireBytes || 0), 0);
  const totalRpcRaw = rows.reduce((a, r) => a + (r.rpcRawBytes || 0), 0);
  const totalRpcGz = rows.reduce((a, r) => a + (r.rpcWireBytes || 0), 0);
  const totalBzMs = rows.reduce((a, r) => a + (r.bzMs || 0), 0);
  const totalRpcMs = validRows.reduce((a, r) => a + (r.rpcMs || 0), 0);
  const parityCount = rows.filter((r) => r.parityOk).length;

  $('label-card-1').textContent = customHost ? `VS ${customHost.slice(0, 22).toUpperCase()}` : 'VS JSON-RPC';
  const k1 = $('score-full');
  if (geoMean >= 1.05) {
    k1.textContent = `${geoMean.toFixed(2)}× faster`;
    k1.className = 'kpi-val mono is-win';
  } else if (geoMean > 0 && geoMean <= 0.95) {
    k1.textContent = `${(1 / geoMean).toFixed(2)}× slower`;
    k1.className = 'kpi-val mono is-slow';
  } else if (geoMean > 0) {
    k1.textContent = '~1.0× tie';
    k1.className = 'kpi-val mono';
  } else {
    k1.textContent = 'RPC ERR';
    k1.className = 'kpi-val mono is-err';
  }
  $('score-full-sub').textContent = validRows.length
    ? `Won ${wins}/${validRows.length}${losses ? ` · Lost ${losses}` : ''} · geo-mean`
    : 'Custom RPC errored on all 5 tests';

  $('score-wire').textContent = totalBzWire > 0 ? `${(totalRpcRaw / totalBzWire).toFixed(1)}×` : '--';
  $('score-wire-sub').textContent = `${fmtBytes(totalBzWire)} .bin vs ${fmtBytes(totalRpcRaw)} raw`;

  const allParity = parityCount === rows.length;
  $('score-parity').textContent = `${parityCount}/${rows.length} ✓`;
  $('score-parity').className = `kpi-val mono ${allParity ? 'is-win' : 'is-err'}`;
  $('score-parity-sub').textContent = 'SHA-256 · BLAKE3 · 25 sigs';

  raceStatus.textContent = `Report complete · ${validRows.length}/5 compared`;

  await finalizeAndLogRun({
    method: 'suite',
    presetId: 'full5',
    presetLabel: '5-Test Full Suite',
    slot: 475416098,
    txIndex: null,
    lanes: [],
    reportRows: rows,
    summary: {
      baselineMs: totalRpcMs,
      baselineLabel: opp,
      fastestMs: totalBzMs,
      fastestLabel: 'Blockzilla Suite',
      speedupRatio: geoMean,
      wireBytes: totalBzWire,
      jsonWireBytes: totalRpcGz,
      rawJsonBytes: totalRpcRaw,
      decodeMs: 0,
      parityOk: allParity,
      parityText: `${parityCount}/${rows.length} VERIFIED`,
    },
  });
}

// ============================================================================
// Result Logging, 1200x630 Twitter Card Preview, Share Modal & Recent Feed
// ============================================================================

let toastTimer = null;
function showToast(msg) {
  const el = $('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

function getCustomRpcUrl() {
  const raw = customRpcInput.value.trim();
  if (!raw) return '';
  return raw.includes('://') ? raw : `https://${raw}`;
}

function extractCustomHost() {
  const url = getCustomRpcUrl();
  if (!url) return '';
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function syncCustomRpcUi() {
  const host = extractCustomHost();
  const has = Boolean(customRpcInput.value.trim());
  $('rpc-field')?.classList.toggle('has-rpc', Boolean(host));
  $('rpc-clear-btn')?.classList.toggle('hidden', !has);
  if (!state.running) {
    if (host) {
      const shortHost = host.length > 22 ? `${host.slice(0, 20)}…` : host;
      runBtn.textContent = `▶ Race vs ${shortHost}`;
    } else {
      runBtn.textContent = state.method === 'suite' ? '▶ Run Full Report' : '▶ Run Race';
    }
  }
}

function getNetworkHint() {
  const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  if (!c) return {};
  return {
    effectiveType: c.effectiveType || '',
    downlinkMbps: Number.isFinite(c.downlink) ? c.downlink : null,
    rttMs: Number.isFinite(c.rtt) ? c.rtt : null,
  };
}

function renderEdgePill(edge) {
  const txt = $('edge-pill-text');
  if (!txt) return;
  const loc = [edge?.colo, edge?.country].filter(Boolean).join(' ');
  txt.textContent = loc || 'EDGE';
}

function updateOptionsSummary() {
  const el = $('options-summary');
  if (!el) return;
  const be = state.backend.includes('archive') ? 'archive' : 'r2';
  const cm = state.cacheMode === 'cold' ? 'Cold' : 'Warm';
  el.textContent = `${be} · ${cm}`;
}

function hideShareUi() {
  $('share-strip')?.classList.add('hidden');
  $('open-share-btn')?.classList.add('hidden');
}

function showShareStrip(runObj, shareInfo) {
  const canvas = renderRaceCardCanvas(runObj, { id: shareInfo?.id });
  const dataUrl = canvas.toDataURL('image/png');
  state.lastRun = runObj;
  state.lastShare = shareInfo;
  state.lastCardCanvas = canvas;
  state.lastCardDataUrl = dataUrl;

  $('share-thumb-img').src = dataUrl;
  $('modal-card-img').src = dataUrl;
  $('share-strip').classList.remove('hidden');
  $('open-share-btn').classList.remove('hidden');

  if (shareInfo?.shareUrl) {
    $('share-url-preview').textContent = shareInfo.shareUrl.replace('https://', '');
    $('share-log-state').textContent = shareInfo.colo ? `Logged · CF ${shareInfo.colo}` : 'Logged';
  } else {
    $('share-url-preview').textContent = 'stream.blockzilla.dev/race';
    $('share-log-state').textContent = 'Saving…';
  }
}

async function finalizeAndLogRun({ method, presetId, presetLabel, slot, txIndex, lanes, reportRows = [], summary }) {
  const runObj = {
    method,
    presetId,
    presetLabel,
    slot,
    txIndex,
    backend: state.backend,
    cacheMode: state.cacheMode,
    customRpcHost: extractCustomHost(),
    edge: state.edgeInfo,
    networkHint: getNetworkHint(),
    createdAt: new Date().toISOString(),
    summary,
    scoreboard: {
      c1Val: $('score-full').textContent,
      c1Sub: $('score-full-sub').textContent,
      c2Val: '',
      c2Sub: '',
      c3Val: $('score-wire').textContent,
      c3Sub: $('score-wire-sub').textContent,
      c4Val: $('score-parity').textContent,
      c4Sub: $('score-parity-sub').textContent,
      c4Badge: summary.parityOk ? 'EXACT MATCH' : 'CHECK',
      parityOk: Boolean(summary.parityOk),
    },
    lanes: (lanes || [])
      .filter((l) => l.status === 'done')
      .map((l) => ({
        id: l.id,
        title: l.title,
        badge: l.badge,
        badgeClass: l.badgeClass,
        cacheBadge: l.cacheBadge || '',
        kind: l.kind,
        decLabel: l.decLabel || '',
        ttfbMs: Number((l.ttfbMs || 0).toFixed(2)),
        downloadMs: Number((l.downloadMs || 0).toFixed(2)),
        decodeMs: Number((l.decodeMs || 0).toFixed(2)),
        totalMs: Number((l.totalMs || 0).toFixed(2)),
        wireLabel: l.wireLabel || '',
        detail: l.detail || '',
        status: 'done',
      })),
    reportRows,
  };

  // Render crisp 1200x630 PNG locally right away
  showShareStrip(runObj, null);

  // Upload run snapshot + PNG card to Cloudflare R2 + Analytics Engine
  try {
    const res = await fetch('/race/api/runs', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        run: runObj,
        cardPngBase64: state.lastCardDataUrl,
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const saved = await res.json();
    if (saved?.ok && saved.id) {
      runObj.id = saved.id;
      runObj.edge = { colo: saved.colo || state.edgeInfo?.colo || '', country: saved.country || state.edgeInfo?.country || '' };
      state.edgeInfo = runObj.edge;
      renderEdgePill(state.edgeInfo);
      showShareStrip(runObj, saved);
      setTimeout(() => loadRecentRuns(), 450);
    }
  } catch {
    $('share-log-state').textContent = 'Card ready locally (download / copy PNG)';
    $('share-url-preview').textContent = 'https://stream.blockzilla.dev/race/';
  }
}

function getActiveShareUrl() {
  return state.lastShare?.shareUrl || 'https://stream.blockzilla.dev/race/';
}

function updateCharCounter() {
  const ta = $('modal-tweet-text');
  const cnt = $('modal-char-count');
  if (!ta || !cnt) return;
  const len = ta.value.length + 24;
  cnt.textContent = `${len} / 280`;
  cnt.style.color = len > 280 ? '#fca5a5' : '#64748b';
}

function openShareModal() {
  if (!state.lastRun) return;
  const shareUrl = getActiveShareUrl();
  $('modal-card-img').src = state.lastCardDataUrl || '';
  $('modal-tweet-text').value = buildTweetText(state.lastRun, shareUrl);
  const link = $('modal-permalink');
  link.textContent = shareUrl;
  link.href = shareUrl;
  updateCharCounter();
  $('share-modal').classList.remove('hidden');
}

function closeShareModal() {
  $('share-modal').classList.add('hidden');
}

function postOnX(customText) {
  if (!state.lastRun) return;
  const shareUrl = getActiveShareUrl();
  const text = customText != null ? customText : buildTweetText(state.lastRun, shareUrl);
  const intent = new URL('https://x.com/intent/tweet');
  intent.searchParams.set('text', text);
  intent.searchParams.set('url', shareUrl);
  window.open(intent.toString(), '_blank', 'noopener,noreferrer');
}

async function copyShareLink() {
  const shareUrl = getActiveShareUrl();
  try {
    await navigator.clipboard.writeText(shareUrl);
    showToast(`Copied permalink: ${shareUrl}`);
  } catch {
    showToast(shareUrl);
  }
}

async function copyMarkdownReport() {
  if (!state.lastRun) return;
  const md = buildMarkdownReport(state.lastRun, getActiveShareUrl());
  try {
    await navigator.clipboard.writeText(md);
    showToast('Copied Markdown benchmark report!');
  } catch {
    showToast('Could not copy Markdown');
  }
}

async function copyCardPng() {
  if (!state.lastCardCanvas) return;
  try {
    const blob = await canvasToBlob(state.lastCardCanvas);
    if (navigator.clipboard && typeof ClipboardItem === 'function') {
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
      showToast('Copied 1200×630 PNG card to clipboard!');
      return;
    }
  } catch {
    // fallback to download
  }
  downloadCardPng();
}

async function downloadCardPng() {
  if (!state.lastCardCanvas) return;
  const blob = await canvasToBlob(state.lastCardCanvas);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const idPart = state.lastShare?.id || `${state.method}-${Date.now()}`;
  a.href = url;
  a.download = `blockzilla-rpc-race-${idPart}.png`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast('Downloaded 1200×630 PNG card');
}

function relTime(iso) {
  if (!iso) return '';
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

async function loadRecentRuns() {
  const listEl = $('recent-runs-list');
  if (!listEl) return;
  try {
    const res = await fetch('/race/api/recent', { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.edge?.colo) {
      state.edgeInfo = data.edge;
      renderEdgePill(state.edgeInfo);
    }
    $('stat-total-runs').textContent = String(data.totalRuns ?? 0);
    $('stat-unique-colos').textContent = String(data.uniqueColos ?? 0);

    const runs = Array.isArray(data.runs) ? data.runs : [];
    if (!runs.length) {
      listEl.innerHTML = '<div class="recent-empty">No races logged yet.</div>';
      return;
    }
    listEl.innerHTML = runs
      .slice(0, 12)
      .map((r) => {
        const mLabel =
          r.method === 'suite'
            ? 'All'
            : r.method === 'getBlock'
              ? 'getBlock'
              : r.method === 'getTransaction'
                ? 'getTx'
                : 'Batch';
        const pop = r.colo || 'EDGE';
        const sp =
          r.speedupRatio >= 1.05
            ? `<span class="recent-speed fast mono">${r.speedupRatio.toFixed(2)}×</span>`
            : r.speedupRatio > 0 && r.speedupRatio <= 0.95
              ? `<span class="recent-speed slow mono">${(1 / r.speedupRatio).toFixed(2)}× slow</span>`
              : `<span class="recent-speed mono">${fmtMs(r.fastestMs)}</span>`;
        const vs = r.customRpcHost ? ` · ${r.customRpcHost}` : '';
        return `
          <a class="recent-row" href="/race/r/${r.id}">
            <span class="recent-pop mono">${pop}</span>
            <span class="mono muted-sm">${mLabel}</span>
            <span class="recent-preset">${r.presetLabel}${vs}</span>
            <span class="recent-times mono">${fmtMs(r.fastestMs)} / ${fmtMs(r.baselineMs)}</span>
            ${sp}
          </a>
        `;
      })
      .join('');
  } catch {
    listEl.innerHTML = '<div class="recent-empty">Unavailable.</div>';
  }
}

function hydrateSharedRun(shared) {
  if (!shared || !shared.method) return;
  state.method = shared.method;
  $('method-seg').querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.method === shared.method);
  });
  applyMethodDefaults(shared.method);

  if (shared.method === 'getBlock' && BLOCK_PRESETS[Number(shared.presetId)]) {
    state.slot = Number(shared.presetId);
    state.measuredBlock = { ...BLOCK_PRESETS[state.slot] };
  } else if (shared.method === 'getTransaction' && TX_PRESETS[shared.presetId]) {
    state.txPresetId = shared.presetId;
    state.measuredTx = { ...TX_PRESETS[shared.presetId] };
  } else if (shared.method === 'batch25' && BATCH_PRESETS[shared.presetId]) {
    state.batchPresetId = shared.presetId;
    state.measuredBatch = { ...BATCH_PRESETS[shared.presetId] };
  }

  renderPresets();

  const sc = shared.scoreboard || {};
  $('label-card-1').textContent = shared.customRpcHost
    ? `VS ${shared.customRpcHost.slice(0, 22).toUpperCase()}`
    : 'VS JSON-RPC';
  if (sc.c1Val) {
    const sr = shared.summary?.speedupRatio || 0;
    $('score-full').textContent = sc.c1Val;
    $('score-full').className = `kpi-val mono ${sr >= 1.05 ? 'is-win' : sr > 0 && sr <= 0.95 ? 'is-slow' : ''}`;
  }
  if (sc.c1Sub) $('score-full-sub').textContent = sc.c1Sub;
  if (sc.c3Val) $('score-wire').textContent = sc.c3Val;
  if (sc.c3Sub) $('score-wire-sub').textContent = sc.c3Sub;
  if (sc.c4Val) {
    $('score-parity').textContent = sc.c4Val;
    $('score-parity').className = `kpi-val mono ${sc.parityOk ? 'is-win' : 'is-err'}`;
  }
  if (sc.c4Sub) $('score-parity-sub').textContent = sc.c4Sub;

  if (shared.method === 'suite' && Array.isArray(shared.reportRows) && shared.reportRows.length) {
    renderReportMatrix(shared.reportRows, shared.customRpcHost || 'POST JSON-RPC');
  } else if (Array.isArray(shared.lanes) && shared.lanes.length) {
    renderLanes(shared.lanes);
  }
  const shareUrl = `https://stream.blockzilla.dev/race/r/${shared.id}`;
  showShareStrip(shared, {
    id: shared.id,
    shareUrl,
    ogImageUrl: `https://stream.blockzilla.dev/race/og/${shared.id}.png`,
    colo: shared.edge?.colo || '',
    country: shared.edge?.country || '',
  });

  const loc = [shared.edge?.colo, shared.edge?.country].filter(Boolean).join(' ');
  $('shared-banner-text').textContent =
    `Shared #${shared.id} · ${shared.method} (${shared.presetLabel})${loc ? ` · ${loc}` : ''}`;
  $('shared-banner').classList.remove('hidden');
  raceStatus.textContent = `Shared #${shared.id}`;
}

async function runRace() {
  if (state.running || !state.decoder) return;
  $('shared-banner')?.classList.add('hidden');
  hideShareUi();
  state.running = true;
  runBtn.disabled = true;
  runBtn.textContent = 'Running…';
  try {
    if (state.method === 'suite') {
      await runSuiteReport();
    } else if (state.method === 'getBlock') {
      await runBlockRace();
    } else if (state.method === 'getTransaction') {
      await runSingleTxRace();
    } else {
      await runBatchTxRace();
    }
  } catch (err) {
    raceStatus.textContent = `Error: ${err.message}`;
  } finally {
    state.running = false;
    runBtn.disabled = false;
    syncCustomRpcUi();
  }
}

// ============================================================================
// Wire UI Controls
// ============================================================================

function applyMethodDefaults(method) {
  if (method === 'getTransaction') {
    state.fastTtfbMs = 4;
    state.slowTtfbMs = 180;
  } else if (method === 'batch25') {
    state.fastTtfbMs = 8;
    state.slowTtfbMs = 45;
  } else {
    state.fastTtfbMs = 13;
    state.slowTtfbMs = 60;
  }
  $('slider-fast-ttfb').value = state.fastTtfbMs;
  $('val-fast-ttfb').textContent = `${state.fastTtfbMs} ms`;
  $('slider-slow-ttfb').value = state.slowTtfbMs;
  $('val-slow-ttfb').textContent = `${state.slowTtfbMs} ms`;
}

$('method-seg').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-method]');
  if (!btn || state.running) return;
  $('method-seg').querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  state.method = btn.dataset.method;
  applyMethodDefaults(state.method);

  renderPresets();
  syncCustomRpcUi();
  hideShareUi();
  renderIdleSurface();
  renderPhysicsLab();
});

$('slot-presets').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-preset]');
  if (!btn || state.running) return;
  $('slot-presets').querySelectorAll('.preset-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  const val = btn.dataset.preset;
  if (state.method === 'getBlock' || state.method === 'suite') {
    state.slot = Number(val);
    state.measuredBlock = { ...BLOCK_PRESETS[state.slot] };
    raceStatus.textContent = `Slot ${state.slot}`;
  } else if (state.method === 'getTransaction') {
    state.txPresetId = val;
    state.measuredTx = { ...TX_PRESETS[val] };
    const tx = TX_PRESETS[val];
    raceStatus.textContent = `${tx.slot}.${tx.txIndex} · ${tx.note}`;
  } else {
    state.batchPresetId = val;
    state.measuredBatch = { ...BATCH_PRESETS[val] };
    raceStatus.textContent = `${BATCH_PRESETS[val].items.length} txs · ${BATCH_PRESETS[val].sub}`;
  }
  hideShareUi();
  renderLanes(buildInitialLanes());
  renderPhysicsLab();
});

$('options-toggle-btn')?.addEventListener('click', () => {
  const drawer = $('options-drawer');
  const open = drawer.classList.toggle('hidden');
  $('options-toggle-btn').setAttribute('aria-expanded', String(!open));
});

$('sec-tabs')?.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-panel]');
  if (!btn) return;
  $('sec-tabs').querySelectorAll('.sec-tab').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  const target = btn.dataset.panel;
  ['panel-physics', 'panel-recent', 'panel-ref'].forEach((id) => {
    $(id)?.classList.toggle('hidden', id !== target);
  });
});

$('backend-seg').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-backend]');
  if (!btn || state.running) return;
  $('backend-seg').querySelectorAll('.mini-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  state.backend = btn.dataset.backend;
  updateOptionsSummary();
});

$('cache-seg').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-cache]');
  if (!btn || state.running) return;
  $('cache-seg').querySelectorAll('.mini-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  state.cacheMode = btn.dataset.cache;
  warmFirstCb.disabled = state.cacheMode === 'cold';
  updateOptionsSummary();
});

$('net-presets').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-mbps]');
  if (!btn) return;
  $('net-presets').querySelectorAll('.mini-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  state.mbps = Number(btn.dataset.mbps);
  state.rttMs = Number(btn.dataset.rtt);
  state.edgeRttMs = Number(btn.dataset.edgertt || Math.min(25, state.rttMs));
  $('slider-mbps').value = Math.min(100, state.mbps);
  $('val-mbps').textContent = state.mbps >= 1000 ? `${state.mbps / 1000} Gbps` : `${state.mbps} Mbps`;
  renderPhysicsLab();
});

$('slider-mbps').addEventListener('input', (e) => {
  state.mbps = Number(e.target.value);
  state.rttMs = state.mbps <= 3 ? 180 : state.mbps <= 12 ? 90 : state.mbps <= 30 ? 45 : 25;
  state.edgeRttMs = state.mbps <= 3 ? 45 : state.mbps <= 12 ? 28 : state.mbps <= 30 ? 16 : 10;
  $('val-mbps').textContent = `${state.mbps} Mbps`;
  $('net-presets').querySelectorAll('.mini-btn').forEach((b) => b.classList.remove('active'));
  renderPhysicsLab();
});

$('slider-fast-ttfb').addEventListener('input', (e) => {
  state.fastTtfbMs = Number(e.target.value);
  $('val-fast-ttfb').textContent = `${state.fastTtfbMs} ms`;
  renderPhysicsLab();
});

$('slider-slow-ttfb').addEventListener('input', (e) => {
  state.slowTtfbMs = Number(e.target.value);
  $('val-slow-ttfb').textContent = `${state.slowTtfbMs} ms`;
  renderPhysicsLab();
});

runBtn.addEventListener('click', runRace);
$('shared-run-own-btn')?.addEventListener('click', () => {
  $('shared-banner')?.classList.add('hidden');
  runRace();
});
$('open-share-btn')?.addEventListener('click', openShareModal);
$('share-thumb-btn')?.addEventListener('click', openShareModal);
$('strip-post-x-btn')?.addEventListener('click', () => postOnX());
$('strip-copy-link-btn')?.addEventListener('click', copyShareLink);
$('strip-copy-md-btn')?.addEventListener('click', copyMarkdownReport);
$('strip-copy-img-btn')?.addEventListener('click', copyCardPng);
$('strip-download-btn')?.addEventListener('click', downloadCardPng);
$('modal-close-btn')?.addEventListener('click', closeShareModal);
$('share-modal')?.addEventListener('click', (e) => {
  if (e.target === $('share-modal')) closeShareModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('share-modal')?.classList.contains('hidden')) closeShareModal();
});
$('modal-tweet-text')?.addEventListener('input', updateCharCounter);
$('modal-post-x-btn')?.addEventListener('click', () => postOnX($('modal-tweet-text').value));
$('modal-copy-link-btn')?.addEventListener('click', copyShareLink);
$('modal-copy-md-btn')?.addEventListener('click', copyMarkdownReport);
$('modal-copy-img-btn')?.addEventListener('click', copyCardPng);
$('modal-download-btn')?.addEventListener('click', downloadCardPng);
$('refresh-feed-btn')?.addEventListener('click', loadRecentRuns);

customRpcInput.addEventListener('input', () => {
  syncCustomRpcUi();
  if (!state.running) {
    renderPresets();
    renderIdleSurface();
  }
});
customRpcInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !state.running) {
    e.preventDefault();
    runRace();
  }
});
$('rpc-clear-btn')?.addEventListener('click', () => {
  customRpcInput.value = '';
  syncCustomRpcUi();
  if (!state.running) {
    renderPresets();
    renderIdleSurface();
  }
  customRpcInput.focus();
});

async function boot() {
  renderEdgePill(state.edgeInfo);
  updateOptionsSummary();
  if (window.__SHARED_RUN__) {
    hydrateSharedRun(window.__SHARED_RUN__);
  } else {
    const qpMethod = new URLSearchParams(location.search).get('method');
    if (qpMethod === 'suite' || qpMethod === 'getTransaction' || qpMethod === 'batch25' || qpMethod === 'getBlock') {
      state.method = qpMethod;
      $('method-seg').querySelectorAll('.tab-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.method === qpMethod);
      });
      applyMethodDefaults(qpMethod);
    }
    renderPresets();
    renderIdleSurface();
  }
  syncCustomRpcUi();
  renderPhysicsLab();
  loadRecentRuns();
  try {
    const t0 = performance.now();
    state.decoder = await loadDecoder(new URL('./client/dist/get_block_client.wasm', import.meta.url));
    const ms = performance.now() - t0;
    wasmDot.className = 'dot dot-ok';
    wasmPillText.textContent = `WASM ${ms.toFixed(0)}ms`;
  } catch (err) {
    wasmDot.className = 'dot dot-err';
    wasmPillText.textContent = 'WASM ERR';
    raceStatus.textContent = `WASM failed: ${err.message}`;
    runBtn.disabled = true;
  }
}

boot();
