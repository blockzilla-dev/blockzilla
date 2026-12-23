const DEFAULT_WASM_URL = new URL('./dist/get_block_client.wasm', import.meta.url);
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Error thrown by {@link createClient} when the Worker returns a non-2xx HTTP response.
 */
export class BlockzillaHttpError extends Error {
  /**
   * @param {string} message
   * @param {{ status: number, url: string, body: string, headers: Headers }} details
   */
  constructor(message, { status, url, body, headers }) {
    super(message);
    this.name = 'BlockzillaHttpError';
    this.status = status;
    this.url = url;
    this.body = body;
    this.headers = headers;
  }
}

/**
 * Convert `ArrayBuffer | ArrayBufferView` to a `Uint8Array` view without copying.
 * @param {ArrayBuffer | ArrayBufferView} input
 * @returns {Uint8Array}
 */
function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or ArrayBufferView');
}

/**
 * Read an unsigned LEB128 varint (up to u64) from `bytes` starting at `offset`.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {{ value: bigint, nextOffset: number }}
 */
function readLeb128U64(bytes, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  for (let i = 0; i < 10; i++) {
    if (pos >= bytes.length) {
      throw new RangeError('Unexpected EOF while reading LEB128 varint');
    }
    const byte = bytes[pos++];
    if (i === 9 && byte > 1) {
      throw new RangeError('LEB128 u64 overflow');
    }
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
  }
  throw new RangeError('LEB128 u64 overflow');
}

/**
 * @param {number} tag
 * @param {string} field
 * @returns {'wincode' | 'zstd-wincode' | 'v3-stored-frames' | 'v3-resolve-info'}
 */
function decodePayloadEncoding(tag, field) {
  if (tag === 0) return 'wincode';
  if (tag === 1) return 'zstd-wincode';
  if (tag === 2) return 'v3-stored-frames';
  if (tag === 3) return 'v3-resolve-info';
  throw new Error(`Unsupported ${field} encoding tag: ${tag}`);
}

/**
 * Zero-copy parse of a `BlockzillaGetBlockBundleV1` (`GET /block/:slot.bin`) binary frame.
 *
 * @param {ArrayBuffer | ArrayBufferView} input
 * @returns {{
 *   version: number,
 *   slot: number,
 *   slotBigInt: bigint,
 *   hotBlockEncoding: 'wincode' | 'zstd-wincode',
 *   hotBlock: Uint8Array,
 *   blockAccessEncoding: 'wincode' | 'zstd-wincode',
 *   blockAccess: Uint8Array | null,
 *   wireBytes: number
 * }}
 */
export function parseBlockBundle(input) {
  const bytes = toUint8Array(input);
  let pos = 0;

  const ver = readLeb128U64(bytes, pos);
  pos = ver.nextOffset;
  if (ver.value !== 1n) {
    throw new Error(`Unsupported BlockzillaGetBlockBundle version: ${ver.value}`);
  }

  const slotVar = readLeb128U64(bytes, pos);
  pos = slotVar.nextOffset;
  const slotBigInt = slotVar.value;
  const slot = slotBigInt <= MAX_SAFE_BIGINT ? Number(slotBigInt) : Number.NaN;

  if (pos >= bytes.length) {
    throw new RangeError('Unexpected EOF reading hot_block_encoding');
  }
  const hotBlockEncoding = decodePayloadEncoding(bytes[pos++], 'hot_block');

  const hotLenVar = readLeb128U64(bytes, pos);
  pos = hotLenVar.nextOffset;
  const hotLen = Number(hotLenVar.value);
  if (!Number.isSafeInteger(hotLen) || pos + hotLen > bytes.length) {
    throw new RangeError(`Invalid hot_block length (${hotLenVar.value}) in bundle`);
  }
  const hotBlock = bytes.subarray(pos, pos + hotLen);
  pos += hotLen;

  if (pos >= bytes.length) {
    throw new RangeError('Unexpected EOF reading block_access_encoding');
  }
  const blockAccessEncoding = decodePayloadEncoding(bytes[pos++], 'block_access');

  if (pos >= bytes.length) {
    throw new RangeError('Unexpected EOF reading block_access option tag');
  }
  const hasAccess = bytes[pos++];
  let blockAccess = null;
  if (hasAccess === 1) {
    const accessLenVar = readLeb128U64(bytes, pos);
    pos = accessLenVar.nextOffset;
    const accessLen = Number(accessLenVar.value);
    if (!Number.isSafeInteger(accessLen) || pos + accessLen > bytes.length) {
      throw new RangeError(`Invalid block_access length (${accessLenVar.value}) in bundle`);
    }
    blockAccess = bytes.subarray(pos, pos + accessLen);
    pos += accessLen;
  } else if (hasAccess !== 0) {
    throw new Error(`Invalid block_access option tag: ${hasAccess}`);
  }

  if (pos !== bytes.length) {
    throw new Error(`Unexpected trailing bytes (${bytes.length - pos}) in BlockzillaGetBlockBundleV1`);
  }

  return {
    version: 1,
    slot,
    slotBigInt,
    hotBlockEncoding,
    hotBlock,
    blockAccessEncoding,
    blockAccess,
    resolveInfoEncoding: blockAccessEncoding,
    resolveInfo: blockAccess,
    wireBytes: bytes.byteLength,
  };
}

function readAscii8(bytes, offset = 0) {
  return String.fromCharCode(
    bytes[offset],
    bytes[offset + 1],
    bytes[offset + 2],
    bytes[offset + 3],
    bytes[offset + 4],
    bytes[offset + 5],
    bytes[offset + 6],
    bytes[offset + 7],
  );
}

const I64_MIN_BIGINT = -(1n << 63n);
const U64_MAX_BIGINT = (1n << 64n) - 1n;

/**
 * Zero-copy parse of a `BZV3FRM2` (`64 B`, BZV3 v6) or `BZV3FRM1` (`72 B`, BZV3 v4/v5)
 * stored-frames header. Returns `null` if `input` is not a stored-frames payload.
 *
 * @param {ArrayBuffer | ArrayBufferView} input
 */
export function parseV3StoredFramesHeader(input) {
  const bytes = toUint8Array(input);
  if (bytes.length < 64) return null;
  const magic = readAscii8(bytes, 0);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  if (magic === 'BZV3FRM2') {
    const slotBigInt = view.getBigUint64(8, true);
    const parentSlotBigInt = view.getBigUint64(16, true);
    const rawBt = view.getBigInt64(24, true);
    const rawBh = view.getBigUint64(32, true);
    const f0AndFlags = view.getUint32(40, true);
    const f0Len = f0AndFlags & 0x00ff_ffff;
    const rewardsKind = (f0AndFlags >>> 24) & 0x03;
    const flags = (f0AndFlags >>> 26) & 0x3f;
    const f1aLen = view.getUint32(44, true);
    const f2Len = view.getUint32(48, true);
    const f1bLen = view.getUint32(52, true);
    const f3Len = view.getUint32(56, true);
    const cZstdLen = view.getUint32(60, true);
    const expected = 64 + f0Len + f1aLen + f2Len + f1bLen + f3Len + cZstdLen;
    if (bytes.length !== expected) {
      throw new RangeError(`BZV3FRM2 length ${bytes.length} differs from expected ${expected}`);
    }
    return {
      format: 'BZV3FRM2',
      headerLen: 64,
      slot: slotBigInt <= MAX_SAFE_BIGINT ? Number(slotBigInt) : Number.NaN,
      slotBigInt,
      parentSlot: parentSlotBigInt <= MAX_SAFE_BIGINT ? Number(parentSlotBigInt) : Number.NaN,
      parentSlotBigInt,
      blockTime:
        rawBt === I64_MIN_BIGINT
          ? null
          : rawBt >= -MAX_SAFE_BIGINT && rawBt <= MAX_SAFE_BIGINT
            ? Number(rawBt)
            : Number.NaN,
      blockHeight:
        rawBh === U64_MAX_BIGINT
          ? null
          : rawBh <= MAX_SAFE_BIGINT
            ? Number(rawBh)
            : Number.NaN,
      rewardsKind,
      flags,
      hasVoteLane: (flags & 1) !== 0,
      hasConsensusMeta: (flags & 2) !== 0,
      incompleteMetadata: (flags & 4) !== 0,
      partialNoVotes: (flags & 8) !== 0,
      partialStateOnly: (flags & 16) !== 0,
      partialConsensusOnly: (flags & 32) !== 0,
      f0Len,
      f1aLen,
      f2Len,
      f1bLen,
      f3Len,
      cZstdLen,
      frameCompressedBytes: [f0Len, f1aLen, f2Len, f1bLen, f3Len, cZstdLen],
    };
  }

  if (magic === 'BZV3FRM1' && bytes.length >= 72) {
    const slotBigInt = view.getBigUint64(8, true);
    const parentSlotBigInt = view.getBigUint64(16, true);
    const blockhashId = view.getUint32(24, true);
    const previousBlockhashId = view.getUint32(28, true);
    const rawBt = view.getBigInt64(32, true);
    const rawBh = view.getBigUint64(40, true);
    const rewardCount = view.getUint32(48, true);
    const f0Len = view.getUint32(52, true);
    const f1Len = view.getUint32(56, true);
    const f2Len = view.getUint32(60, true);
    const f3Len = view.getUint32(64, true);
    const flags = view.getUint32(68, true);
    const expected = 72 + f0Len + f1Len + f2Len + f3Len;
    if (bytes.length !== expected) {
      throw new RangeError(`BZV3FRM1 length ${bytes.length} differs from expected ${expected}`);
    }
    return {
      format: 'BZV3FRM1',
      headerLen: 72,
      slot: slotBigInt <= MAX_SAFE_BIGINT ? Number(slotBigInt) : Number.NaN,
      slotBigInt,
      parentSlot: parentSlotBigInt <= MAX_SAFE_BIGINT ? Number(parentSlotBigInt) : Number.NaN,
      parentSlotBigInt,
      blockhashId,
      previousBlockhashId,
      blockTime:
        rawBt === I64_MIN_BIGINT
          ? null
          : rawBt >= -MAX_SAFE_BIGINT && rawBt <= MAX_SAFE_BIGINT
            ? Number(rawBt)
            : Number.NaN,
      blockHeight:
        rawBh === U64_MAX_BIGINT
          ? null
          : rawBh <= MAX_SAFE_BIGINT
            ? Number(rawBh)
            : Number.NaN,
      rewardCount: rewardCount === 0xffff_ffff ? null : rewardCount,
      flags,
      hasRewardsEnvelope: (flags & 1) !== 0,
      incompleteMetadata: (flags & 2) !== 0,
      f0Len,
      f1Len,
      f2Len,
      f3Len,
      frameCompressedBytes: [f0Len, f1Len, f2Len, f3Len],
    };
  }

  return null;
}

/**
 * Zero-copy parse of a `BZV3RSV2` (`96 B`, BZV3 v6) or `BZV3RSV1` (`92 B`, BZV3 v4/v5)
 * flat resolve-info sidecar. Returns `null` for legacy Wincode `ArchiveV2BlockAccessBlob`.
 *
 * @param {ArrayBuffer | ArrayBufferView} input
 */
export function parseV3ResolveInfo(input) {
  const bytes = toUint8Array(input);
  if (bytes.length < 92) return null;
  const magic = readAscii8(bytes, 0);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  if (magic === 'BZV3RSV2' && bytes.length >= 96) {
    const flags = view.getUint32(8, true);
    const blockhash = bytes.subarray(12, 44);
    const previousBlockhash = bytes.subarray(44, 76);
    const pubkeyCount = view.getUint32(76, true);
    const blockhashCount = view.getUint32(80, true);
    const voteHashCount = view.getUint32(84, true);
    const mainSigBytes = view.getUint32(88, true);
    const voteSigBytes = view.getUint32(92, true);
    const pkEnd = 96 + pubkeyCount * 32;
    const bhEnd = pkEnd + blockhashCount * 32;
    const vhEnd = bhEnd + voteHashCount * 32;
    const msEnd = vhEnd + mainSigBytes;
    const vsEnd = msEnd + voteSigBytes;
    if (vsEnd !== bytes.length) {
      throw new RangeError(`BZV3RSV2 length ${bytes.length} differs from expected ${vsEnd}`);
    }
    return {
      format: 'BZV3RSV2',
      flags,
      hasVotePubkeys: (flags & 1) !== 0,
      hasRewardPubkeys: (flags & 2) !== 0,
      blockhash,
      previousBlockhash,
      pubkeyCount,
      pubkeysRaw: bytes.subarray(96, pkEnd),
      blockhashCount,
      blockhashesRaw: bytes.subarray(pkEnd, bhEnd),
      voteHashCount,
      voteHashesRaw: bytes.subarray(bhEnd, vhEnd),
      mainSignatures: bytes.subarray(vhEnd, msEnd),
      voteSignatures: bytes.subarray(msEnd, vsEnd),
    };
  }

  if (magic === 'BZV3RSV1') {
    const flags = view.getUint32(8, true);
    const blockhash = bytes.subarray(12, 44);
    const previousBlockhash = bytes.subarray(44, 76);
    const pubkeyCount = view.getUint32(76, true);
    const blockhashCount = view.getUint32(80, true);
    const voteHashCount = view.getUint32(84, true);
    const sigBytes = view.getUint32(88, true);
    const pkEnd = 92 + pubkeyCount * 32;
    const bhEnd = pkEnd + blockhashCount * 32;
    const vhEnd = bhEnd + voteHashCount * 32;
    const sigEnd = vhEnd + sigBytes;
    if (sigEnd > bytes.length) {
      throw new RangeError(`BZV3RSV1 truncated (${bytes.length} < ${sigEnd})`);
    }
    let signatureCounts = null;
    if ((flags & 2) !== 0) {
      if (sigEnd + 4 > bytes.length) {
        throw new RangeError('BZV3RSV1 truncated signatureCounts header');
      }
      const txCount = view.getUint32(sigEnd, true);
      if (sigEnd + 4 + txCount !== bytes.length) {
        throw new RangeError('BZV3RSV1 signatureCounts length mismatch');
      }
      signatureCounts = bytes.subarray(sigEnd + 4, sigEnd + 4 + txCount);
    } else if (sigEnd !== bytes.length) {
      throw new RangeError(`BZV3RSV1 has ${bytes.length - sigEnd} trailing bytes`);
    }
    return {
      format: 'BZV3RSV1',
      flags,
      hasRewardPubkeys: (flags & 1) !== 0,
      hasSignatureCounts: (flags & 2) !== 0,
      blockhash,
      previousBlockhash,
      pubkeyCount,
      pubkeysRaw: bytes.subarray(92, pkEnd),
      blockhashCount,
      blockhashesRaw: bytes.subarray(pkEnd, bhEnd),
      voteHashCount,
      voteHashesRaw: bytes.subarray(bhEnd, vhEnd),
      signatures: bytes.subarray(vhEnd, sigEnd),
      signatureCounts,
    };
  }

  return null;
}

/**
 * Selectively decompress ONLY the required frames of a `BZV3FRM2` (`v6`) or `BZV3FRM1` (`v4/v5`)
 * payload using native C `node:zlib`, returning a new header+raw-frames buffer for WASM with
 * `hot_is_zstd = 0`. Returns `null` if fallback to WASM `ruzstd` is required.
 *
 * @param {Uint8Array} hotBytes
 * @param {(buf: Uint8Array) => Uint8Array} nodeZstd
 * @param {{ includeState: boolean, includeTrace: boolean, includeVotes: boolean }} opts
 * @returns {{ bytes: Uint8Array, uncompressedBytes: number } | null}
 */
function decompressStoredFramesWithNodeZstd(hotBytes, nodeZstd, { includeState, includeTrace, includeVotes }) {
  const hdr = parseV3StoredFramesHeader(hotBytes);
  if (!hdr) return null;

  if (hdr.format === 'BZV3FRM2') {
    if (hdr.partialStateOnly) return null;
    const frames = hotBytes.subarray(64);
    if (hdr.partialConsensusOnly) {
      const cRaw = hdr.cZstdLen > 0 ? nodeZstd(frames.subarray(0, hdr.cZstdLen)) : new Uint8Array(0);
      const out = new Uint8Array(64 + cRaw.byteLength);
      out.set(hotBytes.subarray(0, 64), 0);
      new DataView(out.buffer, out.byteOffset, 64).setUint32(60, cRaw.byteLength, true);
      out.set(cRaw, 64);
      return { bytes: out, uncompressedBytes: cRaw.byteLength };
    }
    const oF1a = hdr.f0Len;
    const oF2 = oF1a + hdr.f1aLen;
    const oF1b = oF2 + hdr.f2Len;
    const oF3 = oF1b + hdr.f1bLen;
    const oC = oF3 + hdr.f3Len;
    const oEnd = oC + hdr.cZstdLen;

    const dec = (start, end) => (end > start ? nodeZstd(frames.subarray(start, end)) : new Uint8Array(0));
    const f0Raw = dec(0, oF1a);
    // `BZV3FRM2` packs `f0_len` in 24 bits (`<= 16 MiB`); fall back to WASM zstd if ever exceeded.
    if (f0Raw.byteLength > 0x00ff_ffff) return null;
    const f1aRaw = dec(oF1a, oF2);
    const f2Raw = includeState ? dec(oF2, oF1b) : new Uint8Array(0);
    const f1bRaw = dec(oF1b, oF3);
    const f3Raw = includeTrace ? dec(oF3, oC) : new Uint8Array(0);
    const needC = ((includeVotes && !hdr.partialNoVotes && hdr.hasVoteLane) || hdr.hasConsensusMeta) && hdr.cZstdLen > 0;
    const cRaw = needC ? dec(oC, oEnd) : new Uint8Array(0);

    const payloadBytes =
      f0Raw.byteLength +
      f1aRaw.byteLength +
      f2Raw.byteLength +
      f1bRaw.byteLength +
      f3Raw.byteLength +
      cRaw.byteLength;
    const out = new Uint8Array(64 + payloadBytes);
    out.set(hotBytes.subarray(0, 40), 0);
    const dv = new DataView(out.buffer, out.byteOffset, 64);
    const f0AndFlags =
      (f0Raw.byteLength & 0x00ff_ffff) |
      ((hdr.rewardsKind & 0x03) << 24) |
      ((hdr.flags & 0x3f) << 26);
    dv.setUint32(40, f0AndFlags >>> 0, true);
    dv.setUint32(44, f1aRaw.byteLength, true);
    dv.setUint32(48, f2Raw.byteLength, true);
    dv.setUint32(52, f1bRaw.byteLength, true);
    dv.setUint32(56, f3Raw.byteLength, true);
    dv.setUint32(60, cRaw.byteLength, true);

    let off = 64;
    for (const part of [f0Raw, f1aRaw, f2Raw, f1bRaw, f3Raw, cRaw]) {
      if (part.byteLength > 0) {
        out.set(part, off);
        off += part.byteLength;
      }
    }
    return { bytes: out, uncompressedBytes: payloadBytes };
  }

  if (hdr.format === 'BZV3FRM1') {
    const frames = hotBytes.subarray(72);
    const o1 = hdr.f0Len;
    const o2 = o1 + hdr.f1Len;
    const o3 = o2 + hdr.f2Len;
    const end = o3 + hdr.f3Len;
    const dec = (start, stop) => (stop > start ? nodeZstd(frames.subarray(start, stop)) : new Uint8Array(0));
    const f0Raw = dec(0, o1);
    const f1Raw = dec(o1, o2);
    const f2Raw = includeState ? dec(o2, o3) : new Uint8Array(0);
    const f3Raw = includeTrace ? dec(o3, end) : new Uint8Array(0);
    const payloadBytes = f0Raw.byteLength + f1Raw.byteLength + f2Raw.byteLength + f3Raw.byteLength;
    const out = new Uint8Array(72 + payloadBytes);
    out.set(hotBytes.subarray(0, 72), 0);
    const dv = new DataView(out.buffer, out.byteOffset, 72);
    dv.setUint32(52, f0Raw.byteLength, true);
    dv.setUint32(56, f1Raw.byteLength, true);
    dv.setUint32(60, f2Raw.byteLength, true);
    dv.setUint32(64, f3Raw.byteLength, true);
    let off = 72;
    for (const part of [f0Raw, f1Raw, f2Raw, f3Raw]) {
      if (part.byteLength > 0) {
        out.set(part, off);
        off += part.byteLength;
      }
    }
    return { bytes: out, uncompressedBytes: payloadBytes };
  }

  return null;
}

/**
 * Zero-copy parse of a V3 unresolved single-transaction bundle (`BZV3TX01`,
 * `GET /v1/block/:slot/:txIndex.bin` and live transaction streams).
 *
 * Exposes `staticAccounts` (`resolveInfo.pubkeys.slice(0, staticAccountCount)`) and the full
 * flat `resolveInfo.pubkeys` array without needing WASM or decoding `messageBytes`/`metadataBytes`.
 *
 * @param {ArrayBuffer | ArrayBufferView} input
 */
export function parseV3TxBundle(input) {
  const bytes = toUint8Array(input);
  if (bytes.length < 40) {
    throw new RangeError(`BZV3TX01 bundle too short (${bytes.length} < 40)`);
  }
  const magic =
    String.fromCharCode(
      bytes[0],
      bytes[1],
      bytes[2],
      bytes[3],
      bytes[4],
      bytes[5],
      bytes[6],
      bytes[7],
    );
  if (magic !== 'BZV3TX01') {
    throw new Error(`Invalid BZV3TX01 magic: ${JSON.stringify(magic)}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = bytes[8];
  const signatureCount = bytes[9];
  const staticAccountCount = view.getUint16(10, true);
  const slotBigInt = view.getBigUint64(12, true);
  const slot = slotBigInt <= MAX_SAFE_BIGINT ? Number(slotBigInt) : Number.NaN;
  const hasBlockTime = (flags & (1 << 5)) !== 0;
  const blockTimeBigInt = hasBlockTime ? view.getBigInt64(20, true) : null;
  const blockTime =
    blockTimeBigInt === null
      ? null
      : blockTimeBigInt >= -MAX_SAFE_BIGINT && blockTimeBigInt <= MAX_SAFE_BIGINT
        ? Number(blockTimeBigInt)
        : Number.NaN;
  const txIndex = view.getUint32(28, true);
  const messageLen = view.getUint32(32, true);
  const metadataLen = view.getUint32(36, true);

  let pos = 40;
  const sigLen = signatureCount * 64;
  if (pos + sigLen + messageLen + metadataLen > bytes.length) {
    throw new RangeError('BZV3TX01 truncated body');
  }
  const signatures = bytes.subarray(pos, pos + sigLen);
  pos += sigLen;
  const messageBytes = bytes.subarray(pos, pos + messageLen);
  pos += messageLen;
  const metadataBytes = bytes.subarray(pos, pos + metadataLen);
  pos += metadataLen;

  const hasResolveInfo = (flags & (1 << 4)) !== 0;
  const hasRecentBlockhash = (flags & (1 << 6)) !== 0;
  let resolveInfo = null;
  if (hasResolveInfo) {
    if (pos + 6 > bytes.length) {
      throw new RangeError('BZV3TX01 truncated resolveInfo header');
    }
    const pubkeyCount = view.getUint32(pos, true);
    const voteHashCount = view.getUint16(pos + 4, true);
    pos += 6;
    const pkBytes = pubkeyCount * 32;
    if (pos + pkBytes > bytes.length) {
      throw new RangeError('BZV3TX01 truncated pubkeys');
    }
    const pubkeysRaw = bytes.subarray(pos, pos + pkBytes);
    pos += pkBytes;
    const pubkeys = new Array(pubkeyCount);
    for (let i = 0; i < pubkeyCount; i++) {
      pubkeys[i] = pubkeysRaw.subarray(i * 32, (i + 1) * 32);
    }
    let recentBlockhash = null;
    if (hasRecentBlockhash) {
      if (pos + 32 > bytes.length) {
        throw new RangeError('BZV3TX01 truncated recentBlockhash');
      }
      recentBlockhash = bytes.subarray(pos, pos + 32);
      pos += 32;
    }
    const voteHashes = new Array(voteHashCount);
    for (let i = 0; i < voteHashCount; i++) {
      if (pos >= bytes.length) {
        throw new RangeError('BZV3TX01 truncated voteHash mask');
      }
      const mask = bytes[pos++];
      let bankHash = null;
      let blockIdHash = null;
      if ((mask & 1) !== 0) {
        if (pos + 32 > bytes.length) throw new RangeError('BZV3TX01 truncated vote bankHash');
        bankHash = bytes.subarray(pos, pos + 32);
        pos += 32;
      }
      if ((mask & 2) !== 0) {
        if (pos + 32 > bytes.length) throw new RangeError('BZV3TX01 truncated vote blockIdHash');
        blockIdHash = bytes.subarray(pos, pos + 32);
        pos += 32;
      }
      voteHashes[i] = { bankHash, blockIdHash };
    }
    resolveInfo = {
      pubkeyCount,
      pubkeysRaw,
      pubkeys,
      staticAccounts: pubkeys.slice(0, staticAccountCount),
      recentBlockhash,
      voteHashes,
    };
  }
  if (pos !== bytes.length) {
    throw new Error(`Unexpected trailing bytes (${bytes.length - pos}) in BZV3TX01`);
  }

  return {
    magic: 'BZV3TX01',
    flags,
    version: (flags & 2) !== 0 ? 1 : (flags & 1) !== 0 ? 0 : 'legacy',
    hasMetadata: (flags & 4) !== 0,
    hasError: (flags & 8) !== 0,
    signatureCount,
    staticAccountCount,
    slot,
    slotBigInt,
    blockTime,
    blockTimeBigInt,
    txIndex,
    signatures,
    messageBytes,
    metadataBytes,
    resolveInfo,
    wireBytes: bytes.byteLength,
  };
}

/**
 * Detect native `node:zlib` `zstdDecompressSync` if running on Node >= 22.15.
 * @returns {Promise<((buf: Uint8Array) => Uint8Array) | null>}
 */
async function detectNodeZstd() {
  if (typeof process === 'undefined' || !process.versions?.node) {
    return null;
  }
  try {
    const zlib = await import('node:zlib');
    if (typeof zlib.zstdDecompressSync === 'function') {
      return (buf) => {
        const out = zlib.zstdDecompressSync(buf);
        return out instanceof Uint8Array
          ? out
          : new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
      };
    }
  } catch {
    // Fall back to WASM ruzstd.
  }
  return null;
}

/**
 * Instantiate the WASM module from a URL, path, bytes, or precompiled `WebAssembly.Module`.
 * @param {URL | string | Uint8Array | ArrayBuffer | WebAssembly.Module | Promise<unknown>} source
 * @returns {Promise<WebAssembly.Instance>}
 */
async function instantiateWasm(source) {
  const resolved = await source;
  if (resolved instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(resolved, {});
  }
  if (resolved instanceof Uint8Array || resolved instanceof ArrayBuffer || ArrayBuffer.isView(resolved)) {
    const bytes = toUint8Array(resolved);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return instance;
  }

  const url = resolved instanceof URL ? resolved : new URL(String(resolved), import.meta.url);
  if (url.protocol === 'file:') {
    const { readFile } = await import('node:fs/promises');
    const bytes = await readFile(url);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return instance;
  }

  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`Failed to fetch WASM decoder from ${url}: HTTP ${response.status}`);
  }
  if (typeof WebAssembly.instantiateStreaming === 'function') {
    try {
      const { instance } = await WebAssembly.instantiateStreaming(response.clone(), {});
      return instance;
    } catch {
      // Fallback if server did not send `Content-Type: application/wasm`.
    }
  }
  const bytes = await response.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return instance;
}

/**
 * An opened block resident in WASM memory. Call `.close()` (or use `using`) when finished.
 */
export class BlockHandle {
  /**
   * @param {BlockDecoder} decoder
   * @param {number} handleId
   * @param {{
   *   slot: number,
   *   slotBigInt: bigint,
   *   wireBytes: number,
   *   timings: {
   *     parseMs: number,
   *     decompressMs: number,
   *     openMs: number,
   *     totalMs: number,
   *     zstdBackend: 'node:zlib' | 'wasm:ruzstd' | 'none',
   *     wireBytes: number,
   *     hotWireBytes: number,
   *     hotUncompressedBytes: number | null,
   *     accessWireBytes: number
   *   }
   * }} meta
   */
  constructor(decoder, handleId, meta) {
    this._decoder = decoder;
    this._handleId = handleId;
    this._closed = false;
    this._headerCache = null;
    this.slot = meta.slot;
    this.slotBigInt = meta.slotBigInt;
    this.wireBytes = meta.wireBytes;
    this.timings = meta.timings;
  }

  _assertOpen() {
    if (this._closed) {
      throw new Error('BlockHandle is already closed');
    }
  }

  /** @returns {boolean} */
  get closed() {
    return this._closed;
  }

  /**
   * Instant block header JSON bytes (no transactions are decoded).
   * @returns {Uint8Array}
   */
  headerJsonBytes() {
    this._assertOpen();
    return this._decoder._takePackedBytes(
      this._decoder._exports.bz_block_header_json(this._handleId),
      'bz_block_header_json',
    );
  }

  /**
   * Instant parsed block header metadata (cached on the handle).
   * @returns {{
   *   slot: number,
   *   parentSlot: number,
   *   blockhash: string,
   *   previousBlockhash: string,
   *   blockTime: number | null,
   *   blockHeight: number | null,
   *   transactionCount: number,
   *   signatureCount: number,
   *   rewardCount: number,
   *   uncompressedBytes: number
   * }}
   */
  header() {
    this._assertOpen();
    if (!this._headerCache) {
      this._headerCache = JSON.parse(textDecoder.decode(this.headerJsonBytes()));
    }
    return this._headerCache;
  }

  /**
   * Render full Solana `getBlock` (`encoding: "base64"`) UTF-8 JSON bytes.
   * @param {{ rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {Uint8Array}
   */
  toRpcJsonBytes(options = {}) {
    this._assertOpen();
    const rewards = options.rewards !== false;
    const rpcEnvelope = options.rpcEnvelope === true;
    const flags = (rewards ? 1 : 0) | (rpcEnvelope ? 2 : 0);
    return this._decoder._takePackedBytes(
      this._decoder._exports.bz_render_rpc_json(this._handleId, flags),
      'bz_render_rpc_json',
    );
  }

  /**
   * Render full Solana `getBlock` (`encoding: "base64"`) JSON string.
   * @param {{ rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {string}
   */
  toRpcJson(options = {}) {
    return textDecoder.decode(this.toRpcJsonBytes(options));
  }

  /**
   * Render and parse full Solana `getBlock` (`encoding: "base64"`) object.
   * @param {{ rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {any}
   */
  toRpcBlock(options = {}) {
    return JSON.parse(this.toRpcJson(options));
  }

  /**
   * Lazily decode a single transaction by index as UTF-8 JSON bytes.
   * @param {number} txIndex
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {Uint8Array}
   */
  txJsonBytes(txIndex, options = {}) {
    this._assertOpen();
    if (!Number.isInteger(txIndex) || txIndex < 0) {
      throw new RangeError(`txIndex must be a non-negative integer, got ${txIndex}`);
    }
    const encodingJson = (options.encoding ?? 'json') !== 'base64';
    const includeRewards = options.rewards === true;
    const flags = (encodingJson ? 1 : 0) | (includeRewards ? 2 : 0);
    return this._decoder._takePackedBytes(
      this._decoder._exports.bz_render_tx_json(this._handleId, txIndex >>> 0, flags),
      'bz_render_tx_json',
    );
  }

  /**
   * Lazily decode a single transaction by index as a JSON string.
   * @param {number} txIndex
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {string}
   */
  txJson(txIndex, options = {}) {
    return textDecoder.decode(this.txJsonBytes(txIndex, options));
  }

  /**
   * Lazily decode a single transaction by index into a JS object.
   * @param {number} txIndex
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {any}
   */
  tx(txIndex, options = {}) {
    return JSON.parse(this.txJson(txIndex, options));
  }

  /**
   * Filter transactions inside WASM and return matching entries as UTF-8 JSON bytes.
   * @param {{
   *   programs?: string[],
   *   accounts?: string[],
   *   successfulOnly?: boolean,
   *   includeMeta?: boolean,
   *   includeRewards?: boolean,
   *   encoding?: 'json' | 'base64'
   * }} [options]
   * @returns {Uint8Array}
   */
  filterTxsJsonBytes(options = {}) {
    this._assertOpen();
    const payload = textEncoder.encode(
      JSON.stringify({
        programs: options.programs ?? [],
        accounts: options.accounts ?? [],
        successfulOnly: options.successfulOnly === true,
        includeMeta: options.includeMeta !== false,
        includeRewards: options.includeRewards === true,
        encoding: options.encoding ?? 'json',
      }),
    );
    const { ptr, len } = this._decoder._writeBytes(payload);
    try {
      return this._decoder._takePackedBytes(
        this._decoder._exports.bz_filter_txs_json(this._handleId, ptr, len),
        'bz_filter_txs_json',
      );
    } finally {
      this._decoder._exports.bz_free(ptr, len);
    }
  }

  /**
   * Filter transactions inside WASM and return matching entries as a JSON string.
   * @param {{
   *   programs?: string[],
   *   accounts?: string[],
   *   successfulOnly?: boolean,
   *   includeMeta?: boolean,
   *   includeRewards?: boolean,
   *   encoding?: 'json' | 'base64'
   * }} [options]
   * @returns {string}
   */
  filterTxsJson(options = {}) {
    return textDecoder.decode(this.filterTxsJsonBytes(options));
  }

  /**
   * Filter transactions inside WASM and parse only the matching transactions.
   * @param {{
   *   programs?: string[],
   *   accounts?: string[],
   *   successfulOnly?: boolean,
   *   includeMeta?: boolean,
   *   includeRewards?: boolean,
   *   encoding?: 'json' | 'base64'
   * }} [options]
   * @returns {any[]}
   */
  filterTxs(options = {}) {
    return JSON.parse(this.filterTxsJson(options));
  }

  /** Release the in-WASM block memory. Idempotent. */
  close() {
    if (!this._closed) {
      this._closed = true;
      this._decoder._exports.bz_close_block(this._handleId);
    }
  }

  [Symbol.dispose]() {
    this.close();
  }
}

/**
 * Reusable WASM SIMD128 Compact V2 block decoder.
 */
export class BlockDecoder {
  /**
   * @param {WebAssembly.Instance} instance
   * @param {((buf: Uint8Array) => Uint8Array) | null} nodeZstd
   */
  constructor(instance, nodeZstd) {
    /** @type {any} */
    this._exports = instance.exports;
    this._nodeZstd = nodeZstd;
    /** @type {'node:zlib' | 'wasm:ruzstd'} */
    this.zstdBackend = nodeZstd ? 'node:zlib' : 'wasm:ruzstd';
  }

  _memoryBytes() {
    return new Uint8Array(this._exports.memory.buffer);
  }

  /**
   * @param {Uint8Array} bytes
   * @returns {{ ptr: number, len: number }}
   */
  _writeBytes(bytes) {
    const len = bytes.byteLength;
    if (len === 0) return { ptr: 0, len: 0 };
    const ptr = this._exports.bz_alloc(len) >>> 0;
    this._memoryBytes().set(bytes, ptr);
    return { ptr, len };
  }

  /**
   * Read the last UTF-8 error message from WASM.
   * @returns {string}
   */
  _lastError() {
    const packed = BigInt(this._exports.bz_last_error());
    const ptr = Number(packed & 0xffffffffn);
    const len = Number(packed >> 32n);
    if (len === 0) return 'unknown WASM decoder error';
    return textDecoder.decode(this._memoryBytes().subarray(ptr, ptr + len));
  }

  /**
   * Copy an owned `(ptr | (len << 32))` buffer out of WASM memory and free it.
   * @param {bigint | number} packedRaw
   * @param {string} op
   * @returns {Uint8Array}
   */
  _takePackedBytes(packedRaw, op) {
    const packed = BigInt(packedRaw);
    if (packed === 0n) {
      throw new Error(`${op} failed: ${this._lastError()}`);
    }
    const ptr = Number(packed & 0xffffffffn);
    const len = Number(packed >> 32n);
    try {
      return this._memoryBytes().slice(ptr, ptr + len);
    } finally {
      this._exports.bz_free(ptr, len);
    }
  }

  /**
   * Register an epoch's immutable 65k hot-prefix pubkey dictionary (`GET /v3/epoch/:epoch/prefix-65k.bin`)
   * in the WASM decoder so `.bin?dict=65536` bundles expand locally with zero extra wire bytes.
   * @param {number | bigint} epoch
   * @param {ArrayBuffer | ArrayBufferView} prefixInput
   */
  registerEpochPrefix(epoch, prefixInput) {
    const bytes = toUint8Array(prefixInput);
    const alloc = this._writeBytes(bytes);
    try {
      const ok = this._exports.bz_register_epoch_prefix(BigInt(epoch), alloc.ptr, alloc.len);
      if (ok === 0) {
        throw new Error(`bz_register_epoch_prefix failed: ${this._lastError()}`);
      }
    } finally {
      if (alloc.len > 0) this._exports.bz_free(alloc.ptr, alloc.len);
    }
  }

  /**
   * Returns `true` if `epoch` has a registered 65k hot-prefix pubkey dictionary.
   * @param {number | bigint} epoch
   * @returns {boolean}
   */
  hasEpochPrefix(epoch) {
    return this._exports.bz_has_epoch_prefix(BigInt(epoch)) !== 0;
  }

  /**
   * Decompress a Zstd frame using native `node:zlib` (when available) or WASM `ruzstd`.
   * @param {ArrayBuffer | ArrayBufferView} input
   * @returns {Uint8Array}
   */
  decompressZstd(input) {
    const bytes = toUint8Array(input);
    if (this._nodeZstd) {
      return this._nodeZstd(bytes);
    }
    const { ptr, len } = this._writeBytes(bytes);
    try {
      return this._takePackedBytes(
        this._exports.bz_decompress_zstd(ptr, len),
        'bz_decompress_zstd',
      );
    } finally {
      if (len > 0) this._exports.bz_free(ptr, len);
    }
  }

  /**
   * Inspect ONLY Frame 0 of a 4-frame V3 bundle (`~3 KB`, `~0.04 ms`) without touching Frames 1..=3.
   * Returns `{ isV3: false }` on V2 bundles.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   */
  inspectV3Frame0(bundleInput) {
    const bundle = parseBlockBundle(bundleInput);
    const isZstd =
      bundle.hotBlockEncoding === 'zstd-wincode' ||
      bundle.hotBlockEncoding === 'v3-stored-frames'
        ? 1
        : 0;
    const alloc = this._writeBytes(bundle.hotBlock);
    try {
      const bytes = this._takePackedBytes(
        this._exports.bz_v3_inspect_frame0(alloc.ptr, alloc.len, isZstd),
        'bz_v3_inspect_frame0',
      );
      return JSON.parse(textDecoder.decode(bytes));
    } finally {
      if (alloc.len > 0) this._exports.bz_free(alloc.ptr, alloc.len);
    }
  }

  /**
   * 0%-false-positive block-level filter using ONLY V3 Frame 0 (`~3 KB`, `~0.04 ms`) + `block_access`.
   * Returns `false` when the block is guaranteed NOT to match (skipping Frames 1..=3 completely!),
   * or `true` when it matches (or is a V2 block without Frame 0).
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ accounts?: string[], programs?: string[], mints?: string[] }} [options]
   * @returns {boolean}
   */
  matchesV3Frame0(bundleInput, options = {}) {
    const bundle = parseBlockBundle(bundleInput);
    if (!bundle.blockAccess) return true;
    const accounts = options.accounts ?? [];
    const programs = options.programs ?? [];
    const mints = options.mints ?? [];
    if (accounts.length === 0 && programs.length === 0 && mints.length === 0) {
      return true;
    }

    let accessBytes = bundle.blockAccess;
    let flags =
      bundle.hotBlockEncoding === 'zstd-wincode' ||
      bundle.hotBlockEncoding === 'v3-stored-frames'
        ? 1
        : 0;
    if (bundle.blockAccessEncoding === 'zstd-wincode') {
      if (this._nodeZstd) {
        accessBytes = this._nodeZstd(accessBytes);
      } else {
        flags |= 2;
      }
    }

    const optsBytes = textEncoder.encode(JSON.stringify({ accounts, programs, mints }));
    const hotAlloc = this._writeBytes(bundle.hotBlock);
    const accessAlloc = this._writeBytes(accessBytes);
    const optsAlloc = this._writeBytes(optsBytes);
    try {
      const res = this._exports.bz_v3_match_frame0(
        hotAlloc.ptr,
        hotAlloc.len,
        flags,
        accessAlloc.ptr,
        accessAlloc.len,
        optsAlloc.ptr,
        optsAlloc.len,
      );
      if (res < 0) {
        throw new Error(`bz_v3_match_frame0 failed: ${this._lastError()}`);
      }
      return res !== 0;
    } finally {
      if (hotAlloc.len > 0) this._exports.bz_free(hotAlloc.ptr, hotAlloc.len);
      if (accessAlloc.len > 0) this._exports.bz_free(accessAlloc.ptr, accessAlloc.len);
      if (optsAlloc.len > 0) this._exports.bz_free(optsAlloc.ptr, optsAlloc.len);
    }
  }

  /**
   * Two-stage `BZV3 v6` account transaction finder (`Stage 1: F0` -> `Stage 2: F1a` SoA + optional `C` vote lane).
   * Never decompresses `F1b`, `F2`, or `F3`!
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ account: string, includeVotes?: boolean, excludeFailed?: boolean }} options
   * @returns {{ matched: boolean, txIndices: number[] }}
   */
  findV6MatchingTxs(bundleInput, options) {
    const bundle = parseBlockBundle(bundleInput);
    if (!bundle.blockAccess) {
      throw new Error('findV6MatchingTxs requires resolveInfo sidecar');
    }
    let accessBytes = bundle.blockAccess;
    let flags = 1;
    if (bundle.blockAccessEncoding === 'zstd-wincode') {
      if (this._nodeZstd) {
        accessBytes = this._nodeZstd(accessBytes);
      } else {
        flags |= 2;
      }
    }
    const optsBytes = textEncoder.encode(
      JSON.stringify({
        account: options.account,
        includeVotes: options.includeVotes !== false,
        excludeFailed: options.excludeFailed === true,
      }),
    );
    const hotAlloc = this._writeBytes(bundle.hotBlock);
    const accessAlloc = this._writeBytes(accessBytes);
    const optsAlloc = this._writeBytes(optsBytes);
    try {
      const bytes = this._takePackedBytes(
        this._exports.bz_v6_find_matching_txs(
          hotAlloc.ptr,
          hotAlloc.len,
          flags,
          accessAlloc.ptr,
          accessAlloc.len,
          optsAlloc.ptr,
          optsAlloc.len,
        ),
        'bz_v6_find_matching_txs',
      );
      return JSON.parse(textDecoder.decode(bytes));
    } finally {
      if (hotAlloc.len > 0) this._exports.bz_free(hotAlloc.ptr, hotAlloc.len);
      if (accessAlloc.len > 0) this._exports.bz_free(accessAlloc.ptr, accessAlloc.len);
      if (optsAlloc.len > 0) this._exports.bz_free(optsAlloc.ptr, optsAlloc.len);
    }
  }

  /**
   * Open a `BlockzillaGetBlockBundleV1` binary payload (Compact V2, 4-Frame V3, or Lean V3 v6)
   * into a reusable {@link BlockHandle}.
   * Remember to call `handle.close()` (or use `using handle = decoder.openBlock(bytes)`).
   *
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ mode?: 'full' | 'state' | 'ledger', excludeVotes?: boolean, rewards?: boolean }} [options]
   * @returns {BlockHandle}
   */
  openBlock(bundleInput, options = {}) {
    const t0 = performance.now();
    const bundle = parseBlockBundle(bundleInput);
    if (!bundle.blockAccess) {
      throw new Error('Block bundle does not contain block_access sidecar required for decoding');
    }
    const mode = options.mode ?? 'full';
    const modeFlag =
      (mode === 'ledger' ? 4 : mode === 'state' ? 8 : 0) |
      (options.excludeVotes === true ? 16 : 0) |
      (options.rewards === false ? 32 : 0);
    const tParse = performance.now();

    let hotBytes = bundle.hotBlock;
    let accessBytes = bundle.blockAccess;
    let wasmFlags = modeFlag;
    /** @type {'node:zlib' | 'wasm:ruzstd' | 'none'} */
    let usedBackend = 'none';
    let hotUncompressedBytes = bundle.hotBlockEncoding === 'wincode' ? hotBytes.byteLength : null;

    if (bundle.hotBlockEncoding === 'v3-stored-frames') {
      // `O4` Definitive V3 `BZV3FRM1` / `BZV3FRM2` (`v6`) envelope:
      // In Node.js >= 22.15, selectively decompress ONLY the requested frames with native C
      // `node:zlib` (~3.5-4x faster than WASM `ruzstd`) and pass `hot_is_zstd = 0` to WASM;
      // in browsers (or when `forceWasmZstd: true`), WASM selectively decompresses via `ruzstd`.
      if (this._nodeZstd) {
        const decomp = decompressStoredFramesWithNodeZstd(hotBytes, this._nodeZstd, {
          includeState: mode !== 'ledger',
          includeTrace: mode === 'full',
          includeVotes: options.excludeVotes !== true,
        });
        if (decomp) {
          hotBytes = decomp.bytes;
          hotUncompressedBytes = decomp.uncompressedBytes;
          usedBackend = 'node:zlib';
        } else {
          wasmFlags |= 1;
          usedBackend = 'wasm:ruzstd';
        }
      } else {
        wasmFlags |= 1;
        usedBackend = 'wasm:ruzstd';
      }
    } else if (bundle.hotBlockEncoding === 'zstd-wincode') {
      if (this._nodeZstd) {
        if (modeFlag !== 0) {
          // Selective V3 decompression in Node: inspect Frame 0 (~0.04 ms) and decompress ONLY needed frames!
          const hotAllocTmp = this._writeBytes(hotBytes);
          let f0Info;
          try {
            const bytes = this._takePackedBytes(
              this._exports.bz_v3_inspect_frame0(hotAllocTmp.ptr, hotAllocTmp.len, 1),
              'bz_v3_inspect_frame0',
            );
            f0Info = JSON.parse(textDecoder.decode(bytes));
          } finally {
            if (hotAllocTmp.len > 0) this._exports.bz_free(hotAllocTmp.ptr, hotAllocTmp.len);
          }
          if (f0Info.isV3) {
            const o1 = f0Info.f0CompressedLen;
            const o2 = o1 + f0Info.slotStoredLens[0];
            const o3 = o2 + f0Info.slotStoredLens[1];
            const sliceEnd = mode === 'ledger' ? o2 : o3;
            hotBytes = this._nodeZstd(hotBytes.subarray(0, sliceEnd));
          } else {
            hotBytes = this._nodeZstd(hotBytes);
          }
        } else {
          hotBytes = this._nodeZstd(hotBytes);
        }
        hotUncompressedBytes = hotBytes.byteLength;
        usedBackend = 'node:zlib';
      } else {
        wasmFlags |= 1;
        usedBackend = 'wasm:ruzstd';
      }
    }
    if (bundle.blockAccessEncoding === 'zstd-wincode') {
      if (this._nodeZstd) {
        accessBytes = this._nodeZstd(accessBytes);
        if (usedBackend === 'none') usedBackend = 'node:zlib';
      } else {
        wasmFlags |= 2;
        if (usedBackend === 'none') usedBackend = 'wasm:ruzstd';
      }
    }
    const tDecomp = performance.now();

    const hotAlloc = this._writeBytes(hotBytes);
    const accessAlloc = this._writeBytes(accessBytes);
    let handleId = 0;
    try {
      handleId = this._exports.bz_open_block(
        bundle.slotBigInt,
        hotAlloc.ptr,
        hotAlloc.len,
        wasmFlags,
        accessAlloc.ptr,
        accessAlloc.len,
      ) >>> 0;
      if (handleId === 0) {
        throw new Error(`bz_open_block failed: ${this._lastError()}`);
      }
    } finally {
      if (hotAlloc.len > 0) this._exports.bz_free(hotAlloc.ptr, hotAlloc.len);
      if (accessAlloc.len > 0) this._exports.bz_free(accessAlloc.ptr, accessAlloc.len);
    }
    const tOpen = performance.now();

    return new BlockHandle(this, handleId, {
      slot: bundle.slot,
      slotBigInt: bundle.slotBigInt,
      wireBytes: bundle.wireBytes,
      timings: {
        parseMs: tParse - t0,
        decompressMs: tDecomp - tParse,
        openMs: tOpen - tDecomp,
        totalMs: tOpen - t0,
        zstdBackend: usedBackend,
        wireBytes: bundle.wireBytes,
        hotWireBytes: bundle.hotBlock.byteLength,
        hotUncompressedBytes,
        accessWireBytes: bundle.blockAccess.byteLength,
      },
    });
  }

  /**
   * One-shot header decode without decoding any transactions.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ mode?: 'full' | 'state' | 'ledger', excludeVotes?: boolean, rewards?: boolean }} [options]
   */
  decodeBlockHeader(bundleInput, options = {}) {
    const handle = this.openBlock(bundleInput, options);
    try {
      return handle.header();
    } finally {
      handle.close();
    }
  }

  /**
   * One-shot full Solana `getBlock` (`encoding: "base64"`) JSON bytes.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ mode?: 'full' | 'state' | 'ledger', excludeVotes?: boolean, rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {Uint8Array}
   */
  decodeBlockRpcJsonBytes(bundleInput, options = {}) {
    const handle = this.openBlock(bundleInput, options);
    try {
      return handle.toRpcJsonBytes(options);
    } finally {
      handle.close();
    }
  }

  /**
   * One-shot full Solana `getBlock` (`encoding: "base64"`) JSON string.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ mode?: 'full' | 'state' | 'ledger', excludeVotes?: boolean, rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {string}
   */
  decodeBlockRpcJson(bundleInput, options = {}) {
    const handle = this.openBlock(bundleInput, options);
    try {
      return handle.toRpcJson(options);
    } finally {
      handle.close();
    }
  }

  /**
   * One-shot full Solana `getBlock` (`encoding: "base64"`) parsed JS object.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ mode?: 'full' | 'state' | 'ledger', excludeVotes?: boolean, rewards?: boolean, rpcEnvelope?: boolean }} [options]
   * @returns {any}
   */
  decodeBlockRpc(bundleInput, options = {}) {
    const handle = this.openBlock(bundleInput, options);
    try {
      return handle.toRpcBlock(options);
    } finally {
      handle.close();
    }
  }

  /**
   * Decode a V3 unresolved single-transaction bundle (`BZV3TX01` + `V3TxResolveInfo`) into
   * canonical Solana `getTransaction` JSON bytes.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {Uint8Array}
   */
  decodeV3TxJsonBytes(bundleInput, options = {}) {
    const bytes = toUint8Array(bundleInput);
    const flags =
      (options.encoding === 'base64' ? 1 : 0) | (options.rewards === true ? 2 : 0);
    const alloc = this._writeBytes(bytes);
    try {
      return this._takePackedBytes(
        this._exports.bz_decode_v3_tx_json(alloc.ptr, alloc.len, flags),
        'bz_decode_v3_tx_json',
      );
    } finally {
      if (alloc.len > 0) this._exports.bz_free(alloc.ptr, alloc.len);
    }
  }

  /**
   * Decode a V3 unresolved single-transaction bundle (`BZV3TX01`) into a JSON string.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {string}
   */
  decodeV3TxJson(bundleInput, options = {}) {
    return textDecoder.decode(this.decodeV3TxJsonBytes(bundleInput, options));
  }

  /**
   * Decode a V3 unresolved single-transaction bundle (`BZV3TX01`) into a parsed JS object.
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean }} [options]
   * @returns {any}
   */
  decodeV3Tx(bundleInput, options = {}) {
    return JSON.parse(this.decodeV3TxJson(bundleInput, options));
  }

  /**
   * One-shot in-WASM transaction filtering (avoids JS parsing of non-matching transactions).
   * @param {ArrayBuffer | ArrayBufferView} bundleInput
   * @param {{
   *   programs?: string[],
   *   accounts?: string[],
   *   successfulOnly?: boolean,
   *   includeMeta?: boolean,
   *   includeRewards?: boolean,
   *   encoding?: 'json' | 'base64'
   * }} [options]
   * @returns {any[]}
   */
  filterBlockTxs(bundleInput, options = {}) {
    if (
      (options.programs && options.programs.length > 0) ||
      (options.accounts && options.accounts.length > 0)
    ) {
      if (!this.matchesV3Frame0(bundleInput, options)) {
        return [];
      }
    }
    const handle = this.openBlock(bundleInput);
    try {
      return handle.filterTxs(options);
    } finally {
      handle.close();
    }
  }
}

/**
 * Load and instantiate the standalone WASM SIMD128 Compact V2 block decoder.
 *
 * @param {URL | string | Uint8Array | ArrayBuffer | WebAssembly.Module | Promise<unknown>} [wasm]
 * @param {{ forceWasmZstd?: boolean }} [options]
 * @returns {Promise<BlockDecoder>}
 */
export async function loadDecoder(wasm = DEFAULT_WASM_URL, options = {}) {
  const [instance, nodeZstd] = await Promise.all([
    instantiateWasm(wasm),
    options.forceWasmZstd ? Promise.resolve(null) : detectNodeZstd(),
  ]);
  return new BlockDecoder(instance, nodeZstd);
}

/**
 * Create a high-speed HTTP client that fetches `GET /block/:slot.bin` and decodes locally in WASM.
 *
 * @param {{
 *   baseUrl: string,
 *   apiKey?: string,
 *   routePrefix?: string,
 *   decoder?: BlockDecoder | Promise<BlockDecoder>,
 *   wasm?: URL | string | Uint8Array | ArrayBuffer | WebAssembly.Module,
 *   forceWasmZstd?: boolean,
 *   fetch?: typeof globalThis.fetch,
 *   headers?: Record<string, string>
 * }} config
 */
export function createClient(config) {
  if (!config || !config.baseUrl) {
    throw new Error('createClient requires a non-empty baseUrl');
  }
  const baseUrl = config.baseUrl.replace(/\/+$/, '');
  const routePrefix = (config.routePrefix ?? '/block').replace(/\/+$/, '');
  const fetchImpl = config.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('No fetch implementation available');
  }
  const defaultHeaders = { ...(config.headers ?? {}) };
  if (config.apiKey && !defaultHeaders.Authorization && !defaultHeaders.authorization) {
    defaultHeaders.Authorization = `Bearer ${config.apiKey}`;
  }

  /** @type {Promise<BlockDecoder> | null} */
  let decoderPromise = config.decoder ? Promise.resolve(config.decoder) : null;
  function getDecoder() {
    if (!decoderPromise) {
      decoderPromise = loadDecoder(config.wasm ?? DEFAULT_WASM_URL, {
        forceWasmZstd: config.forceWasmZstd === true,
      });
    }
    return decoderPromise;
  }

  const defaultDict =
    config.dict === 65536 || config.dict === '65k' || config.usePrefixDict === true ? 65536 : 0;

  /** @type {Map<number, Promise<Uint8Array>>} */
  const epochPrefixPromises = new Map();

  /**
   * Fetch and register an epoch's immutable 65k hot-prefix pubkey dictionary
   * (`GET /v3/epoch/:epoch/prefix-65k.bin`, 2 MiB max, CDN-cached forever).
   * Concurrent calls for the same epoch share a single HTTP request.
   * @param {number | bigint} epochInput
   * @param {{ signal?: AbortSignal, headers?: Record<string, string> }} [options]
   * @returns {Promise<Uint8Array>}
   */
  async function ensureEpochPrefix(epochInput, options = {}) {
    const epoch = Number(epochInput);
    const existing = epochPrefixPromises.get(epoch);
    if (existing) {
      const bytes = await existing;
      const decoder = await getDecoder();
      if (!decoder.hasEpochPrefix(epoch)) {
        decoder.registerEpochPrefix(epoch, bytes);
      }
      return bytes;
    }
    const promise = (async () => {
      const url = `${baseUrl}/v3/epoch/${epoch}/prefix-65k.bin`;
      const headers = { ...defaultHeaders, ...(options.headers ?? {}) };
      const [decoder, response] = await Promise.all([
        getDecoder(),
        fetchImpl(url, { method: 'GET', headers, signal: options.signal }),
      ]);
      if (!response.ok) {
        const body = await response.text().catch(() => '');
        throw new BlockzillaHttpError(`GET ${url} failed with HTTP ${response.status}`, {
          status: response.status,
          url,
          body,
          headers: response.headers,
        });
      }
      const bytes = new Uint8Array(await response.arrayBuffer());
      decoder.registerEpochPrefix(epoch, bytes);
      return bytes;
    })();
    epochPrefixPromises.set(epoch, promise);
    try {
      return await promise;
    } catch (err) {
      epochPrefixPromises.delete(epoch);
      throw err;
    }
  }

  function effectiveDict(options) {
    if (options.dict === 0 || options.dict === false || options.usePrefixDict === false) return 0;
    if (options.dict === 65536 || options.dict === '65k' || options.usePrefixDict === true) {
      return 65536;
    }
    return defaultDict;
  }

  /**
   * Build the query string for V3 v6 `.bin` Worker options (`votes`, `rewards`, `mode`, `access`, `dict`, `profile`).
   * @param {{
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   access?: 'include' | 'none' | 'skip',
   *   dict?: 0 | 65536 | '65k' | false,
   *   usePrefixDict?: boolean,
   *   profile?: boolean | '1' | 'source'
   * }} options
   */
  function buildBlockQuery(options) {
    const params = [];
    const binMode = options.binMode;
    if (binMode) {
      params.push(`mode=${encodeURIComponent(binMode)}`);
    }
    if (options.excludeVotes === true || options.votes === false) {
      params.push('votes=false');
    } else if (options.votes === true) {
      params.push('votes=true');
    }
    if (options.consensus === true) {
      params.push('consensus=true');
    } else if (options.consensus === false) {
      params.push('consensus=false');
    }
    if (options.rewards === true) {
      params.push('rewards=true');
    } else if (options.rewards === false) {
      params.push('rewards=false');
    }
    if (options.access && options.access !== 'include') {
      params.push(`access=${encodeURIComponent(options.access)}`);
    }
    if (effectiveDict(options) === 65536) {
      params.push('dict=65536');
    }
    if (options.profile === true || options.profile === '1') {
      params.push('profile=1');
    } else if (options.profile === 'source') {
      params.push('profile=source');
    }
    return params.length > 0 ? `?${params.join('&')}` : '';
  }

  /**
   * Fetch raw `BlockzillaGetBlockBundleV1` bytes for `slot`.
   * @param {number | bigint} slot
   * @param {{
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   access?: 'include' | 'none' | 'skip',
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function fetchBundle(slot, options = {}) {
    const qs = buildBlockQuery(options);
    const url = `${baseUrl}${routePrefix}/${slot}.bin${qs}`;
    const headers = { ...defaultHeaders, ...(options.headers ?? {}) };
    const t0 = performance.now();
    const response = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options.signal,
    });
    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new BlockzillaHttpError(`GET ${url} failed with HTTP ${response.status}`, {
        status: response.status,
        url,
        body,
        headers: response.headers,
      });
    }
    const buf = new Uint8Array(await response.arrayBuffer());
    const fetchMs = performance.now() - t0;
    return {
      slot: typeof slot === 'bigint' ? slot : Number(slot),
      bytes: buf,
      status: response.status,
      fetchMs,
      headers: response.headers,
      url,
    };
  }

  /**
   * Fetch `GET /block/:slot.bin` and open a reusable {@link BlockHandle}.
   * Forwards both Worker query parameters (`votes`/`excludeVotes`, `rewards`, `binMode`, `access`, `profile`)
   * and local WASM selective-decode options (`mode`, `excludeVotes`, `rewards`).
   *
   * @param {number | bigint} slot
   * @param {{
   *   mode?: 'full' | 'state' | 'ledger',
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   access?: 'include' | 'none' | 'skip',
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function openBlock(slot, options = {}) {
    const useDict = effectiveDict(options) === 65536;
    const epoch = Number(BigInt(slot) / 432000n);
    const [decoder, fetched] = await Promise.all([
      getDecoder(),
      fetchBundle(slot, options),
      useDict ? ensureEpochPrefix(epoch, options) : Promise.resolve(null),
    ]);
    const handle = decoder.openBlock(fetched.bytes, {
      mode: options.mode,
      excludeVotes:
        options.excludeVotes === true ||
        options.votes === false ||
        options.binMode === 'no-votes',
      rewards: options.rewards,
    });
    const timings = {
      ...handle.timings,
      fetchMs: fetched.fetchMs,
      endToEndMs: fetched.fetchMs + handle.timings.totalMs,
    };
    return { handle, timings, headers: fetched.headers };
  }

  /**
   * Fetch a block bundle and inspect ONLY Frame 0 (`~3 KB`, `~0.04 ms`) without opening Frames 1..3.
   * Works on all `BZV3 v6` modes including `binMode: 'state'` and `binMode: 'consensus'`.
   *
   * @param {number | bigint} slot
   * @param {{
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function inspectFrame0(slot, options = {}) {
    const [decoder, fetched] = await Promise.all([getDecoder(), fetchBundle(slot, options)]);
    const t0 = performance.now();
    const frame0 = decoder.inspectV3Frame0(fetched.bytes);
    const inspectMs = performance.now() - t0;
    return {
      frame0,
      timings: {
        fetchMs: fetched.fetchMs,
        inspectMs,
        endToEndMs: fetched.fetchMs + inspectMs,
        wireBytes: fetched.bytes.byteLength,
      },
      headers: fetched.headers,
    };
  }

  /**
   * Two-stage `BZV3 v6` account transaction finder (`Stage 1: F0` -> `Stage 2: F1a` SoA + optional `C`).
   * Automatically requests `?mode=state` when `includeVotes === false` (unless `binMode` is set),
   * transferring ONLY `[F0][F1a][F2]` and never decompressing `F1b`, `F2`, or `F3`.
   *
   * @param {number | bigint} slot
   * @param {{
   *   account: string,
   *   includeVotes?: boolean,
   *   excludeFailed?: boolean,
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   rewards?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} options
   */
  async function findV6MatchingTxs(slot, options) {
    const includeVotes = options.includeVotes !== false;
    const fetchOpts = {
      ...options,
      binMode: options.binMode ?? (includeVotes ? 'full' : 'state'),
      rewards: options.rewards ?? false,
    };
    const useDict = effectiveDict(fetchOpts) === 65536;
    const epoch = Number(BigInt(slot) / 432000n);
    const [decoder, fetched] = await Promise.all([
      getDecoder(),
      fetchBundle(slot, fetchOpts),
      useDict ? ensureEpochPrefix(epoch, fetchOpts) : Promise.resolve(null),
    ]);
    const t0 = performance.now();
    const result = decoder.findV6MatchingTxs(fetched.bytes, {
      account: options.account,
      includeVotes,
      excludeFailed: options.excludeFailed === true,
    });
    const filterMs = performance.now() - t0;
    return {
      ...result,
      timings: {
        fetchMs: fetched.fetchMs,
        filterMs,
        endToEndMs: fetched.fetchMs + filterMs,
        wireBytes: fetched.bytes.byteLength,
      },
      headers: fetched.headers,
    };
  }

  /**
   * Fetch raw `BZV3TX01` single-transaction bundle bytes from `GET /v1/block/:slot/:txIndex.bin`.
   * @param {number | bigint} slot
   * @param {number} txIndex
   * @param {{ resolve?: 'include' | 'skip', profile?: boolean | '1' | 'source', signal?: AbortSignal, headers?: Record<string, string> }} [options]
   */
  async function fetchTxBundle(slot, txIndex, options = {}) {
    if (!Number.isInteger(txIndex) || txIndex < 0) {
      throw new RangeError(`txIndex must be a non-negative integer, got ${txIndex}`);
    }
    const params = [];
    if (options.resolve === 'skip') params.push('resolve=skip');
    if (options.profile === true || options.profile === '1') params.push('profile=1');
    else if (options.profile === 'source') params.push('profile=source');
    const qs = params.length > 0 ? `?${params.join('&')}` : '';
    const url = `${baseUrl}/v1/block/${slot}/${txIndex}.bin${qs}`;
    const headers = { ...defaultHeaders, ...(options.headers ?? {}) };
    const t0 = performance.now();
    const response = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: options.signal,
    });
    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new BlockzillaHttpError(`GET ${url} failed with HTTP ${response.status}`, {
        status: response.status,
        url,
        body,
        headers: response.headers,
      });
    }
    const buf = new Uint8Array(await response.arrayBuffer());
    const fetchMs = performance.now() - t0;
    return {
      slot: typeof slot === 'bigint' ? slot : Number(slot),
      txIndex,
      bytes: buf,
      status: response.status,
      fetchMs,
      headers: response.headers,
      url,
    };
  }

  /**
   * Fetch `GET /v1/block/:slot/:txIndex.bin` (`BZV3TX01`) and decode locally in WASM.
   * @param {number | bigint} slot
   * @param {number} txIndex
   * @param {{ encoding?: 'json' | 'base64', rewards?: boolean, profile?: boolean | '1' | 'source', signal?: AbortSignal, headers?: Record<string, string> }} [options]
   */
  async function getTransaction(slot, txIndex, options = {}) {
    const [decoder, fetched] = await Promise.all([getDecoder(), fetchTxBundle(slot, txIndex, options)]);
    const t0 = performance.now();
    const transaction = decoder.decodeV3Tx(fetched.bytes, {
      encoding: options.encoding,
      rewards: options.rewards,
    });
    const decodeMs = performance.now() - t0;
    return {
      transaction,
      timings: {
        fetchMs: fetched.fetchMs,
        decodeMs,
        endToEndMs: fetched.fetchMs + decodeMs,
        wireBytes: fetched.bytes.byteLength,
      },
      headers: fetched.headers,
    };
  }

  /**
   * Fetch `GET /block/:slot.bin` and return only the block header (zero tx decoding).
   * @param {number | bigint} slot
   * @param {{
   *   mode?: 'full' | 'state' | 'ledger',
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function getBlockHeader(slot, options = {}) {
    const { handle, timings, headers } = await openBlock(slot, options);
    try {
      const t0 = performance.now();
      const header = handle.header();
      const renderMs = performance.now() - t0;
      return {
        header,
        timings: { ...timings, renderMs, endToEndMs: timings.endToEndMs + renderMs },
        headers,
      };
    } finally {
      handle.close();
    }
  }

  /**
   * Fetch `GET /block/:slot.bin` and render the exact Solana `getBlock` (`encoding: "base64"`) JSON string.
   * @param {number | bigint} slot
   * @param {{
   *   mode?: 'full' | 'state' | 'ledger',
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   rpcEnvelope?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function getBlockJson(slot, options = {}) {
    const { handle, timings, headers } = await openBlock(slot, options);
    try {
      const t0 = performance.now();
      const json = handle.toRpcJson(options);
      const renderMs = performance.now() - t0;
      return {
        json,
        timings: { ...timings, renderMs, endToEndMs: timings.endToEndMs + renderMs },
        headers,
      };
    } finally {
      handle.close();
    }
  }

  /**
   * Drop-in `getBlock` client: fetches `.bin` and returns parsed Solana `getBlock` (`encoding: "base64"`).
   * @param {number | bigint} slot
   * @param {{
   *   mode?: 'full' | 'state' | 'ledger',
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   rpcEnvelope?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function getBlock(slot, options = {}) {
    const { json, timings, headers } = await getBlockJson(slot, options);
    const t0 = performance.now();
    const block = JSON.parse(json);
    const jsonParseMs = performance.now() - t0;
    return {
      block,
      timings: { ...timings, jsonParseMs, endToEndMs: timings.endToEndMs + jsonParseMs },
      headers,
    };
  }

  /**
   * Fetch `GET /block/:slot.bin` and filter matching transactions directly in WASM.
   * @param {number | bigint} slot
   * @param {{
   *   programs?: string[],
   *   accounts?: string[],
   *   successfulOnly?: boolean,
   *   includeMeta?: boolean,
   *   includeRewards?: boolean,
   *   encoding?: 'json' | 'base64',
   *   mode?: 'full' | 'state' | 'ledger',
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function filterTransactions(slot, options = {}) {
    const { handle, timings, headers } = await openBlock(slot, options);
    try {
      const t0 = performance.now();
      const header = handle.header();
      const transactions = handle.filterTxs(options);
      const filterMs = performance.now() - t0;
      return {
        header,
        transactions,
        timings: { ...timings, filterMs, endToEndMs: timings.endToEndMs + filterMs },
        headers,
      };
    } finally {
      handle.close();
    }
  }

  /**
   * Stream `1..=64` consecutive produced slots in a single HTTP request (`GET /v3/range/:start/:count.bin`),
   * yielding each self-contained `BlockzillaGetBlockBundleV1` as soon as its bytes arrive!
   *
   * Automatically fetches & registers `/v3/epoch/:epoch/prefix-65k.bin` in parallel when `dict: 65536`
   * is active. Use `headers.get('x-blockzilla-range-next-slot')` (also exposed as `item.nextSlot`) to
   * continue seamlessly across shard/epoch boundaries.
   *
   * @param {number | bigint} startSlot
   * @param {number} [count=64]
   * @param {{
   *   votes?: boolean,
   *   excludeVotes?: boolean,
   *   rewards?: boolean,
   *   binMode?: 'full' | 'no-votes' | 'state' | 'consensus',
   *   dict?: 0 | 65536 | '65k' | false,
   *   usePrefixDict?: boolean,
   *   profile?: boolean | '1' | 'source',
   *   signal?: AbortSignal,
   *   headers?: Record<string, string>
   * }} [options]
   */
  async function* streamBlockRange(startSlot, count = 64, options = {}) {
    const startBig = BigInt(startSlot);
    const epoch = Number(startBig / 432000n);
    const useDict = effectiveDict(options) === 65536;
    const qs = buildBlockQuery(options);
    const url = `${baseUrl}/v3/range/${startBig}/${count}.bin${qs}`;
    const headers = { ...defaultHeaders, ...(options.headers ?? {}) };
    const [response] = await Promise.all([
      fetchImpl(url, { method: 'GET', headers, signal: options.signal }),
      useDict ? ensureEpochPrefix(epoch, options) : Promise.resolve(null),
    ]);
    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new BlockzillaHttpError(`GET ${url} failed with HTTP ${response.status}`, {
        status: response.status,
        url,
        body,
        headers: response.headers,
      });
    }
    const nextSlotHdr = response.headers.get('x-blockzilla-range-next-slot');
    const nextSlot = nextSlotHdr !== null ? Number(nextSlotHdr) : Number(startBig) + Number(count);
    const reader = response.body.getReader();
    let buf = new Uint8Array(0);
    let pos = 0;
    async function ensureBytes(need) {
      while (buf.byteLength - pos < need) {
        const next = await reader.read();
        if (next.done) {
          throw new RangeError('Unexpected EOF in BZRNG1 block range stream');
        }
        const chunk = next.value;
        if (!chunk || chunk.byteLength === 0) continue;
        const rem = buf.byteLength - pos;
        const merged = new Uint8Array(rem + chunk.byteLength);
        if (rem > 0) merged.set(buf.subarray(pos), 0);
        merged.set(chunk, rem);
        buf = merged;
        pos = 0;
      }
    }
    try {
      await ensureBytes(8);
      if (
        buf[pos] !== 0x42 ||
        buf[pos + 1] !== 0x5a ||
        buf[pos + 2] !== 0x52 ||
        buf[pos + 3] !== 0x4e ||
        buf[pos + 4] !== 0x47 ||
        buf[pos + 5] !== 0x31 ||
        buf[pos + 6] !== 0x01 ||
        buf[pos + 7] !== 0x00
      ) {
        throw new Error('Invalid BZRNG1 range stream magic header');
      }
      pos += 8;
      while (true) {
        await ensureBytes(12);
        const dv = new DataView(buf.buffer, buf.byteOffset + pos, 12);
        const slotBigInt = dv.getBigUint64(0, true);
        const bundleLen = dv.getUint32(8, true);
        pos += 12;
        if (slotBigInt === U64_MAX_BIGINT && bundleLen === 0) {
          return;
        }
        await ensureBytes(bundleLen);
        const bundleBytes = buf.slice(pos, pos + bundleLen);
        pos += bundleLen;
        if (pos === buf.byteLength) {
          buf = new Uint8Array(0);
          pos = 0;
        }
        yield {
          slot: slotBigInt <= MAX_SAFE_BIGINT ? Number(slotBigInt) : Number.NaN,
          slotBigInt,
          bytes: bundleBytes,
          nextSlot,
          headers: response.headers,
        };
      }
    } finally {
      try {
        await reader.cancel();
      } catch (_) {}
      try {
        reader.releaseLock();
      } catch (_) {}
    }
  }

  return {
    getDecoder,
    ensureEpochPrefix,
    fetchBundle,
    streamBlockRange,
    fetchTxBundle,
    openBlock,
    inspectFrame0,
    findV6MatchingTxs,
    getBlockHeader,
    getBlockJson,
    getBlock,
    getTransaction,
    filterTransactions,
  };
}
