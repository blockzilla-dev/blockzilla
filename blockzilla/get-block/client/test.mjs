import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import * as zlib from 'node:zlib';

import {
  BlockzillaHttpError,
  createClient,
  loadDecoder,
  parseBlockBundle,
  parseV3ResolveInfo,
  parseV3StoredFramesHeader,
  parseV3TxBundle,
} from './index.mjs';

function encodeLeb128U64(n) {
  let v = BigInt(n);
  const out = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) byte |= 0x80;
    out.push(byte);
  } while (v !== 0n);
  return Uint8Array.from(out);
}

function encodeLeb128I64(n) {
  // ZigZag encoding used by wincode LEB128 signed integers
  const v = BigInt(n);
  const zigzag = v >= 0n ? v << 1n : ((-v) << 1n) - 1n;
  return encodeLeb128U64(zigzag);
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function encodeVecBytes(bytes) {
  return concatBytes(encodeLeb128U64(bytes.length), bytes);
}

function u32le(v) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

/**
 * Build a valid 1-transaction Legacy `ArchiveV2HotBlockBlob` + `ArchiveV2BlockAccessBlob`
 * packaged in a `BlockzillaGetBlockBundleV1` frame (optionally zstd-compressed).
 */
function buildSyntheticBundle({ compressHot = false, compressAccess = false } = {}) {
  const slot = 475_000_000n;
  const parentSlot = 474_999_999n;
  const blockTime = 1_760_000_000n;
  const blockHeight = 450_000_000n;

  const payer = new Uint8Array(32).fill(1);
  const program = new Uint8Array(32).fill(2);
  const blockhash = new Uint8Array(32).fill(11);
  const prevBlockhash = new Uint8Array(32).fill(10);
  const recentBh = new Uint8Array(32).fill(7);
  const sig = new Uint8Array(64).fill(0x42);

  // ArchiveV2HotMessagePayload::Legacy (variant 0)
  const msgBytes = concatBytes(
    encodeLeb128U64(0), // variant Legacy
    Uint8Array.of(1, 0, 1), // CompactMessageHeader
    encodeLeb128U64(2), // account_keys len
    encodeLeb128U64(1), // CompactPubkey::Id(1)
    encodeLeb128U64(2), // CompactPubkey::Id(2)
    encodeLeb128U64(0), // OwnedCompactRecentBlockhash::Id
    encodeLeb128I64(1), // id = 1
    encodeLeb128U64(1), // instructions len
    Uint8Array.of(1), // program_id_index
    encodeVecBytes(Uint8Array.of(0)), // accounts
    encodeLeb128U64(0), // ArchiveV2HotInstructionData::Raw
    encodeVecBytes(Uint8Array.of(0xde, 0xad, 0xbe, 0xef)), // data
  );

  // CompactMetaV1
  const metaBytes = concatBytes(
    Uint8Array.of(0), // err: None
    encodeLeb128U64(5_000), // fee
    encodeLeb128U64(2), encodeLeb128U64(1_000_000), encodeLeb128U64(1), // pre_balances
    encodeLeb128U64(2), encodeLeb128U64(995_000), encodeLeb128U64(1), // post_balances
    Uint8Array.of(1), encodeLeb128U64(0), // inner_instructions: Some([])
    Uint8Array.of(0), // logs: None
    encodeLeb128U64(0), // pre_token_balances
    encodeLeb128U64(0), // post_token_balances
    encodeLeb128U64(0), // rewards
    encodeLeb128U64(0), // loaded_writable_addresses
    encodeLeb128U64(0), // loaded_readonly_addresses
    Uint8Array.of(0), // return_data: None
    Uint8Array.of(1), encodeLeb128U64(1_234), // compute_units_consumed: Some(1234)
    Uint8Array.of(1), encodeLeb128U64(4_567), // cost_units: Some(4567)
  );

  // ArchiveV2HotTxRowWire (28 bytes fixed-width LE)
  const txRow = concatBytes(
    u32le(0), // tx_index
    u32le(1), // ARCHIVE_V2_TX_FLAG_HAS_METADATA
    u32le(0), // message_offset
    u32le(msgBytes.length), // message_len
    u32le(0), // metadata_offset
    u32le(metaBytes.length), // metadata_len
    Uint8Array.of(1, 0, 0, 0), // signature_count + reserved[3]
  );

  // ArchiveV2HotBlockBlob
  const hotBlob = concatBytes(
    encodeLeb128U64(slot),
    encodeLeb128U64(parentSlot),
    encodeLeb128U64(1), // blockhash_id
    encodeLeb128U64(0), // previous_blockhash_id
    Uint8Array.of(1), encodeLeb128I64(blockTime), // block_time: Some
    Uint8Array.of(1), encodeLeb128U64(blockHeight), // block_height: Some
    Uint8Array.of(0), // rewards: None
    encodeLeb128U64(1), // tx_count
    encodeLeb128U64(1), txRow, // tx_rows
    encodeVecBytes(msgBytes),
    encodeVecBytes(metaBytes),
    Uint8Array.of(0), // consensus_block_id: None
    encodeLeb128U64(0), // block_markers: []
  );

  // ArchiveV2BlockAccessBlob
  const accessBlob = concatBytes(
    encodeLeb128U64(1), // version
    encodeLeb128U64(0), // flags
    blockhash,
    prevBlockhash,
    encodeVecBytes(Uint8Array.of(1)), // signature_counts
    encodeVecBytes(sig), // signatures
    encodeLeb128U64(2), // pubkeys len
    encodeLeb128U64(1), payer,
    encodeLeb128U64(2), program,
    encodeLeb128U64(1), // blockhashes len
    encodeLeb128I64(1), recentBh,
    encodeLeb128U64(0), // vote_hashes len
  );

  const hotPayload = compressHot ? new Uint8Array(zlib.zstdCompressSync(hotBlob)) : hotBlob;
  const accessPayload = compressAccess
    ? new Uint8Array(zlib.zstdCompressSync(accessBlob))
    : accessBlob;

  return concatBytes(
    encodeLeb128U64(1), // bundle version
    encodeLeb128U64(slot),
    Uint8Array.of(compressHot ? 1 : 0),
    encodeVecBytes(hotPayload),
    Uint8Array.of(compressAccess ? 1 : 0),
    Uint8Array.of(1), // Some(block_access)
    encodeVecBytes(accessPayload),
  );
}

test('parseBlockBundle validates header, views, and rejects corruption', () => {
  const raw = buildSyntheticBundle();
  const parsed = parseBlockBundle(raw);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.slot, 475_000_000);
  assert.equal(parsed.slotBigInt, 475_000_000n);
  assert.equal(parsed.hotBlockEncoding, 'wincode');
  assert.equal(parsed.blockAccessEncoding, 'wincode');
  assert.ok(parsed.blockAccess instanceof Uint8Array);

  assert.throws(() => parseBlockBundle(raw.subarray(0, 5)), /EOF|Invalid/);
  assert.throws(() => parseBlockBundle(concatBytes(raw, Uint8Array.of(0))), /trailing/);
  const badVer = raw.slice();
  badVer[0] = 2;
  assert.throws(() => parseBlockBundle(badVer), /Unsupported.*version/);
});

test('WASM SIMD128 decoder decodes synthetic bundle via both node:zlib and wasm:ruzstd', async () => {
  const hasNodeZstd = typeof zlib.zstdCompressSync === 'function';
  const rawBundle = buildSyntheticBundle({ compressHot: false, compressAccess: false });
  const zstdBundle = hasNodeZstd
    ? buildSyntheticBundle({ compressHot: true, compressAccess: true })
    : null;

  const nativeDecoder = await loadDecoder();
  const wasmZstdDecoder = await loadDecoder(undefined, { forceWasmZstd: true });
  assert.equal(wasmZstdDecoder.zstdBackend, 'wasm:ruzstd');
  if (hasNodeZstd) {
    assert.equal(nativeDecoder.zstdBackend, 'node:zlib');
  }

  for (const [label, decoder, bundle] of [
    ['uncompressed', nativeDecoder, rawBundle],
    ...(zstdBundle
      ? [
          ['zstd via node:zlib', nativeDecoder, zstdBundle],
          ['zstd via wasm:ruzstd', wasmZstdDecoder, zstdBundle],
        ]
      : []),
  ]) {
    const handle = decoder.openBlock(bundle);
    try {
      const header = handle.header();
      assert.equal(header.slot, 475_000_000, label);
      assert.equal(header.parentSlot, 474_999_999, label);
      assert.equal(header.transactionCount, 1, label);
      assert.equal(header.signatureCount, 1, label);

      const rpc = handle.toRpcBlock({ rewards: true, rpcEnvelope: true });
      assert.equal(rpc.jsonrpc, '2.0', label);
      assert.equal(rpc.id, 1, label);
      assert.equal(rpc.result.parentSlot, 474_999_999, label);
      assert.equal(rpc.result.transactions.length, 1, label);
      assert.equal(rpc.result.transactions[0].version, 'legacy', label);
      assert.equal(rpc.result.transactions[0].transaction[1], 'base64', label);
      assert.equal(rpc.result.transactions[0].meta.fee, 5000, label);
      assert.equal(rpc.result.transactions[0].meta.computeUnitsConsumed, 1234, label);

      const tx0 = handle.tx(0, { encoding: 'json' });
      assert.equal(tx0.version, 'legacy', label);
      assert.equal(tx0.transaction.signatures.length, 1, label);
      assert.equal(tx0.transaction.message.accountKeys.length, 2, label);

      const progId = tx0.transaction.message.accountKeys[1];
      const matched = handle.filterTxs({ programs: [progId], successfulOnly: true });
      assert.equal(matched.length, 1, label);
      assert.equal(matched[0].index, 0, label);

      const unmatched = handle.filterTxs({
        programs: ['11111111111111111111111111111111'],
      });
      assert.equal(unmatched.length, 0, label);
    } finally {
      handle.close();
    }
    assert.equal(handle.closed, true, label);
    assert.throws(() => handle.header(), /closed/);
  }
});

test('createClient fetches /block/:slot.bin, sends Bearer auth, and handles HTTP errors', async () => {
  const bundle = buildSyntheticBundle();
  const seenRequests = [];
  const mockFetch = async (url, init) => {
    seenRequests.push({ url, headers: init?.headers });
    if (String(url).endsWith('/475000000.bin')) {
      return new Response(bundle, {
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
      });
    }
    return new Response('{"error":"not found"}', { status: 404 });
  };

  const client = createClient({
    baseUrl: 'https://blockzilla.example.com/',
    apiKey: 'test-secret-key',
    fetch: mockFetch,
  });

  const { block, timings } = await client.getBlock(475_000_000, { rpcEnvelope: true });
  assert.equal(block.jsonrpc, '2.0');
  assert.equal(block.result.transactions.length, 1);
  assert.ok(timings.fetchMs >= 0);
  assert.ok(timings.endToEndMs >= timings.fetchMs);
  assert.equal(seenRequests[0].url, 'https://blockzilla.example.com/block/475000000.bin');
  assert.equal(seenRequests[0].headers.Authorization, 'Bearer test-secret-key');

  const { header } = await client.getBlockHeader(475_000_000);
  assert.equal(header.transactionCount, 1);

  await assert.rejects(
    () => client.getBlock(999_999_999),
    (err) => err instanceof BlockzillaHttpError && err.status === 404,
  );
});

test('parseV3TxBundle and decodeV3Tx decode flat V3TxResolveInfo without IDs', async () => {
  const payer = new Uint8Array(32).fill(1);
  const program = new Uint8Array(32).fill(2);
  const recentBh = new Uint8Array(32).fill(7);
  const sig = new Uint8Array(64).fill(0x42);

  // ArchiveV2HotMessagePayload::Legacy with dense tx-local IDs 1..=2 and recent_blockhash Id(1)
  const msgBytes = concatBytes(
    encodeLeb128U64(0), // Legacy
    Uint8Array.of(1, 0, 1),
    encodeLeb128U64(2),
    encodeLeb128U64(1),
    encodeLeb128U64(2),
    encodeLeb128U64(0),
    encodeLeb128I64(1),
    encodeLeb128U64(1),
    Uint8Array.of(1),
    encodeVecBytes(Uint8Array.of(0)),
    encodeLeb128U64(0),
    encodeVecBytes(Uint8Array.of(0xde, 0xad, 0xbe, 0xef)),
  );
  const metaBytes = concatBytes(
    Uint8Array.of(0),
    encodeLeb128U64(5_000),
    encodeLeb128U64(2), encodeLeb128U64(1_000_000), encodeLeb128U64(1),
    encodeLeb128U64(2), encodeLeb128U64(995_000), encodeLeb128U64(1),
    Uint8Array.of(1), encodeLeb128U64(0),
    Uint8Array.of(0),
    encodeLeb128U64(0),
    encodeLeb128U64(0),
    encodeLeb128U64(0),
    encodeLeb128U64(0),
    encodeLeb128U64(0),
    Uint8Array.of(0),
    Uint8Array.of(1), encodeLeb128U64(1_234),
    Uint8Array.of(1), encodeLeb128U64(4_567),
  );

  const header = new Uint8Array(40);
  header.set(new TextEncoder().encode('BZV3TX01'), 0);
  const dv = new DataView(header.buffer);
  // flags: HAS_METADATA(4) | HAS_RESOLVE_INFO(16) | HAS_BLOCK_TIME(32) | HAS_RECENT_BLOCKHASH(64)
  header[8] = 4 | 16 | 32 | 64;
  header[9] = 1; // signature_count
  dv.setUint16(10, 2, true); // static_account_count
  dv.setBigUint64(12, 475_000_000n, true); // slot
  dv.setBigInt64(20, 1_760_000_000n, true); // block_time
  dv.setUint32(28, 7, true); // tx_index
  dv.setUint32(32, msgBytes.length, true);
  dv.setUint32(36, metaBytes.length, true);

  const resolveHdr = new Uint8Array(6);
  const rdv = new DataView(resolveHdr.buffer);
  rdv.setUint32(0, 2, true); // pubkey_count
  rdv.setUint16(4, 0, true); // vote_hash_count

  const txBundle = concatBytes(header, sig, msgBytes, metaBytes, resolveHdr, payer, program, recentBh);
  const parsed = parseV3TxBundle(txBundle);
  assert.equal(parsed.magic, 'BZV3TX01');
  assert.equal(parsed.slot, 475_000_000);
  assert.equal(parsed.txIndex, 7);
  assert.equal(parsed.staticAccountCount, 2);
  assert.equal(parsed.version, 'legacy');
  assert.equal(parsed.resolveInfo.pubkeyCount, 2);
  assert.equal(parsed.resolveInfo.staticAccounts.length, 2);
  assert.deepEqual(parsed.resolveInfo.staticAccounts[0], payer);
  assert.deepEqual(parsed.resolveInfo.staticAccounts[1], program);
  assert.deepEqual(parsed.resolveInfo.recentBlockhash, recentBh);

  const decoder = await loadDecoder();
  const decodedJson = decoder.decodeV3Tx(txBundle, { encoding: 'json' });
  assert.equal(decodedJson.slot, 475_000_000);
  assert.equal(decodedJson.blockTime, 1_760_000_000);
  assert.equal(decodedJson.version, 'legacy');
  assert.equal(decodedJson.transaction.message.accountKeys.length, 2);
  assert.equal(decodedJson.meta.fee, 5_000);

  const decodedB64 = decoder.decodeV3Tx(txBundle, { encoding: 'base64' });
  assert.equal(decodedB64.transaction[1], 'base64');
  assert.equal(decodedB64.meta.computeUnitsConsumed, 1_234);
});

// Real 4-tx BZV3 v6 fixture (3 main-lane txs: Legacy/V0/V1 + 1 vote-lane tx in Frame C)
const V6_RAW_FRAMES = {
  f0: Buffer.from('QlpWMwYBwNm/4gEDAQYGAQEBAQEBAwIBAwEFAgYIAgcBAQIAAQMBAQEBCAA=', 'base64'),
  f1a: Buffer.from('AQABAgAAESABAiUBAwEEAQAFAQEGIgECAQABAQEAAQEBAAEB', 'base64'),
  f2: Buffer.from('KcAEwIQ9AdIJkiRbCAAZKpBOBAH0A2QBEQIAAaCNBgEB9AOikTwCAI9O', 'base64'),
  f1b: Buffer.from(
    'AAIBAAADqrvMAQcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAgACAAQBAgMEAAACAQAAAUI=',
    'base64',
  ),
  f3: Buffer.from('AQAAAQEAAQMCAAIECQgBAgA=', 'base64'),
  c: Buffer.from('BAEAGAABAggHAAIBAQAADA4AAAAAAAAAAAAAAAhABKDCHgG0EAEAAA==', 'base64'),
  rsv2: Buffer.from(
    'QlpWM1JTVjIDAAAACwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCggAAAABAAAAAAAAAMAAAABAAAAAAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQECAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGB2FIHTV0dLt8TXYk69O9s9g1XnPREEP8DaNTgAAAAACIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERESIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzRERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERA==',
    'base64',
  ),
  loadedW: 'LbUiWL3xVV8hTFYBVdbTNrpDo41NKS6o3LHHuDzjfcY',
  voteAcct: 'AByCTxLPRZPoyK22KdMxa3xkCbcNbeNWzVeEvh6UcJs9',
};

function deriveRsv2Variant({ includeVotes, includeRewards }) {
  const src = new Uint8Array(V6_RAW_FRAMES.rsv2);
  const parsed = parseV3ResolveInfo(src);
  const pks = includeVotes ? parsed.pubkeysRaw : parsed.pubkeysRaw.subarray(0, 6 * 32);
  const voteSigs = includeVotes ? parsed.voteSignatures : new Uint8Array(0);
  const hdr = src.slice(0, 96);
  const dv = new DataView(hdr.buffer, hdr.byteOffset, 96);
  const flags = (includeVotes ? 1 : 0) | (includeRewards ? 2 : 0);
  dv.setUint32(8, flags, true);
  dv.setUint32(76, pks.length / 32, true);
  dv.setUint32(92, voteSigs.length, true);
  return concatBytes(hdr, pks, parsed.blockhashesRaw, parsed.voteHashesRaw, parsed.mainSignatures, voteSigs);
}

function buildBzv3V6Bundle({ mode = 'full', rewards = true } = {}) {
  const z = (buf) => (buf.length > 0 ? new Uint8Array(zlib.zstdCompressSync(buf)) : new Uint8Array(0));
  const f0 = mode === 'consensus' ? new Uint8Array(0) : z(V6_RAW_FRAMES.f0);
  const f1a = mode === 'consensus' ? new Uint8Array(0) : z(V6_RAW_FRAMES.f1a);
  const f2 = mode === 'consensus' ? new Uint8Array(0) : z(V6_RAW_FRAMES.f2);
  const f1b = mode === 'full' || mode === 'no-votes' ? z(V6_RAW_FRAMES.f1b) : new Uint8Array(0);
  const f3 = mode === 'full' || mode === 'no-votes' ? z(V6_RAW_FRAMES.f3) : new Uint8Array(0);
  const c = mode === 'full' || mode === 'consensus' ? z(V6_RAW_FRAMES.c) : new Uint8Array(0);

  let flags = 1; // HAS_VOTE_LANE
  if (mode === 'no-votes') flags |= 8; // PARTIAL_NO_VOTES
  if (mode === 'state') flags |= 16; // PARTIAL_STATE_ONLY
  if (mode === 'consensus') flags |= 32; // PARTIAL_CONSENSUS_ONLY

  const hdr = new Uint8Array(64);
  hdr.set(new TextEncoder().encode('BZV3FRM2'), 0);
  const dv = new DataView(hdr.buffer);
  dv.setBigUint64(8, 475_000_000n, true);
  dv.setBigUint64(16, 474_999_999n, true);
  dv.setBigInt64(24, 1_760_000_000n, true);
  dv.setBigUint64(32, 450_000_000n, true);
  const f0AndFlags = (f0.length & 0x00ff_ffff) | (0 << 24) | ((flags & 0x3f) << 26);
  dv.setUint32(40, f0AndFlags >>> 0, true);
  dv.setUint32(44, f1a.length, true);
  dv.setUint32(48, f2.length, true);
  dv.setUint32(52, f1b.length, true);
  dv.setUint32(56, f3.length, true);
  dv.setUint32(60, c.length, true);

  const frm2 = concatBytes(hdr, f0, f1a, f2, f1b, f3, c);
  const rsv2 = deriveRsv2Variant({
    includeVotes: mode === 'full' || mode === 'consensus',
    includeRewards: rewards,
  });

  return concatBytes(
    encodeLeb128U64(1), // bundle version
    encodeLeb128U64(475_000_000n),
    Uint8Array.of(2), // V3StoredFrames
    encodeVecBytes(frm2),
    Uint8Array.of(3), // V3ResolveInfo
    Uint8Array.of(1), // Some
    encodeVecBytes(rsv2),
  );
}

test('BZV3 v6 (BZV3FRM2 + BZV3RSV2) decodes identically via native node:zlib and wasm:ruzstd across all modes', async () => {
  const fullBundle = buildBzv3V6Bundle({ mode: 'full', rewards: true });
  const noVotesBundle = buildBzv3V6Bundle({ mode: 'no-votes', rewards: true });
  const noRewardsBundle = buildBzv3V6Bundle({ mode: 'full', rewards: false });
  const stateBundle = buildBzv3V6Bundle({ mode: 'state', rewards: false });
  const consensusBundle = buildBzv3V6Bundle({ mode: 'consensus', rewards: false });

  // 1. Zero-copy JS header & resolveInfo parsers
  const parsedFull = parseBlockBundle(fullBundle);
  assert.equal(parsedFull.hotBlockEncoding, 'v3-stored-frames');
  assert.equal(parsedFull.resolveInfoEncoding, 'v3-resolve-info');
  const frmHdr = parseV3StoredFramesHeader(parsedFull.hotBlock);
  assert.equal(frmHdr.format, 'BZV3FRM2');
  assert.equal(frmHdr.slot, 475_000_000);
  assert.equal(frmHdr.hasVoteLane, true);
  assert.equal(frmHdr.partialNoVotes, false);
  assert.equal(frmHdr.frameCompressedBytes.length, 6);

  const rsvInfo = parseV3ResolveInfo(parsedFull.resolveInfo);
  assert.equal(rsvInfo.format, 'BZV3RSV2');
  assert.equal(rsvInfo.hasVotePubkeys, true);
  assert.equal(rsvInfo.hasRewardPubkeys, true);
  assert.equal(rsvInfo.pubkeyCount, 8);
  assert.equal(rsvInfo.mainSignatures.length, 3 * 64);
  assert.equal(rsvInfo.voteSignatures.length, 1 * 64);

  const nativeDecoder = await loadDecoder();
  const wasmDecoder = await loadDecoder(undefined, { forceWasmZstd: true });
  assert.equal(nativeDecoder.zstdBackend, 'node:zlib');
  assert.equal(wasmDecoder.zstdBackend, 'wasm:ruzstd');

  // 2. Full decode: native node:zlib vs wasm:ruzstd must be byte-for-byte identical!
  const hNative = nativeDecoder.openBlock(fullBundle);
  const hWasm = wasmDecoder.openBlock(fullBundle);
  try {
    assert.equal(hNative.timings.zstdBackend, 'node:zlib');
    assert.equal(hWasm.timings.zstdBackend, 'wasm:ruzstd');
    assert.ok(hNative.timings.hotUncompressedBytes > 0);
    const jsonNative = hNative.toRpcJsonBytes({ rewards: true, rpcEnvelope: true });
    const jsonWasm = hWasm.toRpcJsonBytes({ rewards: true, rpcEnvelope: true });
    assert.deepEqual(jsonNative, jsonWasm);
    const rpc = JSON.parse(new TextDecoder().decode(jsonNative));
    assert.equal(rpc.result.transactions.length, 4);
  } finally {
    hNative.close();
    hWasm.close();
  }

  // 3. No-votes (server ?votes=false AND local excludeVotes: true) parity across both backends
  const nvNative = nativeDecoder.decodeBlockRpcJsonBytes(noVotesBundle, {
    rewards: true,
    rpcEnvelope: true,
  });
  const nvWasm = wasmDecoder.decodeBlockRpcJsonBytes(noVotesBundle, {
    rewards: true,
    rpcEnvelope: true,
  });
  const nvLocalNative = nativeDecoder.decodeBlockRpcJsonBytes(fullBundle, {
    excludeVotes: true,
    rewards: true,
    rpcEnvelope: true,
  });
  assert.deepEqual(nvNative, nvWasm);
  assert.deepEqual(nvNative, nvLocalNative);
  assert.equal(JSON.parse(new TextDecoder().decode(nvNative)).result.transactions.length, 3);

  // 4. Selective modes (`state`, `ledger`) & `?rewards=false` auto-discard
  for (const dec of [nativeDecoder, wasmDecoder]) {
    const hState = dec.openBlock(fullBundle, { mode: 'state' });
    assert.equal(hState.header().transactionCount, 4);
    hState.close();

    const hLedger = dec.openBlock(fullBundle, { mode: 'ledger', excludeVotes: true });
    assert.equal(hLedger.header().transactionCount, 3);
    hLedger.close();

    const hNoRew = dec.openBlock(noRewardsBundle);
    assert.equal(hNoRew.header().transactionCount, 4);
    assert.equal(hNoRew.header().rewardCount, 0);
    hNoRew.close();

    const hCons = dec.openBlock(consensusBundle);
    assert.equal(hCons.header().slot, 475_000_000);
    assert.equal(hCons.header().transactionCount, 0);
    hCons.close();
  }

  // 5. inspectV3Frame0, matchesV3Frame0, and two-stage findV6MatchingTxs on full & StateOnly bundles
  const f0Full = nativeDecoder.inspectV3Frame0(fullBundle);
  assert.equal(f0Full.isV3, true);
  assert.equal(f0Full.blockVersion, 6);
  assert.equal(f0Full.mainTxCount, 3);
  assert.equal(f0Full.voteTxCount, 1);

  const f0Cons = nativeDecoder.inspectV3Frame0(consensusBundle);
  assert.equal(f0Cons.partialConsensusOnly, true);

  assert.equal(nativeDecoder.matchesV3Frame0(stateBundle, { accounts: [V6_RAW_FRAMES.loadedW] }), true);
  assert.equal(
    nativeDecoder.matchesV3Frame0(stateBundle, {
      accounts: ['11111111111111111111111111111111'],
    }),
    false,
  );
  assert.deepEqual(
    nativeDecoder.findV6MatchingTxs(stateBundle, {
      account: V6_RAW_FRAMES.loadedW,
      includeVotes: false,
    }),
    { matched: true, txIndices: [1] },
  );
  assert.deepEqual(
    nativeDecoder.findV6MatchingTxs(fullBundle, {
      account: V6_RAW_FRAMES.voteAcct,
      includeVotes: true,
    }),
    { matched: true, txIndices: [3] },
  );
  assert.deepEqual(
    nativeDecoder.findV6MatchingTxs(fullBundle, {
      account: V6_RAW_FRAMES.voteAcct,
      includeVotes: false,
    }),
    { matched: false, txIndices: [] },
  );
  assert.throws(() => nativeDecoder.openBlock(stateBundle), /state-only/);
});

test('createClient forwards BZV3 v6 query parameters and decodes inspectFrame0 / findV6MatchingTxs / getTransaction', async () => {
  const fullBundle = buildBzv3V6Bundle({ mode: 'full', rewards: true });
  const noVotesBundle = buildBzv3V6Bundle({ mode: 'no-votes', rewards: false });
  const stateBundle = buildBzv3V6Bundle({ mode: 'state', rewards: false });
  const seenUrls = [];

  const mockFetch = async (url) => {
    const s = String(url);
    seenUrls.push(s);
    if (s.includes('mode=state')) {
      return new Response(stateBundle, { status: 200 });
    }
    if (s.includes('votes=false')) {
      return new Response(noVotesBundle, { status: 200 });
    }
    return new Response(fullBundle, { status: 200 });
  };

  const client = createClient({
    baseUrl: 'https://v3-v6.example.com',
    fetch: mockFetch,
  });

  const nv = await client.getBlock(475_000_000, { votes: false, rewards: false, profile: true });
  assert.equal(nv.block.transactions.length, 3);
  assert.equal(
    seenUrls[0],
    'https://v3-v6.example.com/block/475000000.bin?votes=false&rewards=false&profile=1',
  );

  const f0 = await client.inspectFrame0(475_000_000, { binMode: 'state', rewards: false });
  assert.equal(f0.frame0.blockVersion, 6);
  assert.equal(
    seenUrls[1],
    'https://v3-v6.example.com/block/475000000.bin?mode=state&rewards=false',
  );

  const match = await client.findV6MatchingTxs(475_000_000, {
    account: V6_RAW_FRAMES.loadedW,
    includeVotes: false,
  });
  assert.equal(match.matched, true);
  assert.deepEqual(match.txIndices, [1]);
  assert.equal(
    seenUrls[2],
    'https://v3-v6.example.com/block/475000000.bin?mode=state&rewards=false',
  );
});

test(
  'optional real-block SHA-256 parity harness (set BLOCKZILLA_PARITY_DIR)',
  { skip: !process.env.BLOCKZILLA_PARITY_DIR },
  async () => {
    const dir = process.env.BLOCKZILLA_PARITY_DIR;
    assert.ok(existsSync(dir), `BLOCKZILLA_PARITY_DIR does not exist: ${dir}`);
    const binFiles = readdirSync(dir).filter((f) => f.endsWith('.bin')).sort();
    assert.ok(binFiles.length > 0, `no .bin files in ${dir}`);

    const nativeDecoder = await loadDecoder();
    const wasmDecoder = await loadDecoder(undefined, { forceWasmZstd: true });

    for (const file of binFiles) {
      const jsonFile = file.replace(/\.bin$/, '.json');
      const jsonPath = join(dir, jsonFile);
      if (!existsSync(jsonPath)) continue;

      const binBytes = readFileSync(join(dir, file));
      const expectedJson = readFileSync(jsonPath);
      const expectedSha = crypto.createHash('sha256').update(expectedJson).digest('hex');

      const gotNative = nativeDecoder.decodeBlockRpcJsonBytes(binBytes, {
        rewards: true,
        rpcEnvelope: true,
      });
      const gotWasm = wasmDecoder.decodeBlockRpcJsonBytes(binBytes, {
        rewards: true,
        rpcEnvelope: true,
      });

      const nativeSha = crypto.createHash('sha256').update(gotNative).digest('hex');
      const wasmSha = crypto.createHash('sha256').update(gotWasm).digest('hex');
      assert.equal(nativeSha, expectedSha, `native SHA-256 mismatch on ${file}`);
      assert.equal(wasmSha, expectedSha, `wasm:ruzstd SHA-256 mismatch on ${file}`);
    }
  },
);
