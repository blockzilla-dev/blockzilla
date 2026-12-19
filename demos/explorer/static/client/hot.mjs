const DEFAULT_HOT_WASM_URL = new URL('./dist/hot_block_decoder.wasm', import.meta.url);
const textDecoder = new TextDecoder();

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or ArrayBufferView');
}

async function instantiateWasm(source) {
  const resolved = await source;
  if (resolved instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(resolved, {});
  }
  if (resolved instanceof Uint8Array || resolved instanceof ArrayBuffer || ArrayBuffer.isView(resolved)) {
    const { instance } = await WebAssembly.instantiate(toUint8Array(resolved), {});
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
    throw new Error(`Failed to fetch hot WASM decoder from ${url}: HTTP ${response.status}`);
  }
  if (typeof WebAssembly.instantiateStreaming === 'function') {
    try {
      const { instance } = await WebAssembly.instantiateStreaming(response.clone(), {});
      return instance;
    } catch {
      // Fallback when Content-Type is not application/wasm
    }
  }
  const bytes = await response.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return instance;
}

export class HotBlockHandle {
  constructor(decoder, handleId, slot) {
    this._decoder = decoder;
    this._handleId = handleId;
    this._closed = false;
    this.slot = slot;
  }

  _assertOpen() {
    if (this._closed) throw new Error('HotBlockHandle is already closed');
  }

  summary() {
    this._assertOpen();
    return JSON.parse(
      textDecoder.decode(
        this._decoder._takePackedBytes(
          this._decoder._exports.bz_hot_summary_json(this._handleId),
          'bz_hot_summary_json',
        ),
      ),
    );
  }

  txMeta(txIndex) {
    this._assertOpen();
    return JSON.parse(
      textDecoder.decode(
        this._decoder._takePackedBytes(
          this._decoder._exports.bz_hot_tx_meta_json(this._handleId, txIndex >>> 0),
          'bz_hot_tx_meta_json',
        ),
      ),
    );
  }

  close() {
    if (!this._closed) {
      this._closed = true;
      this._decoder._exports.bz_close_hot_block(this._handleId);
    }
  }
}

export class HotBlockDecoder {
  constructor(instance) {
    this._exports = instance.exports;
  }

  _memoryBytes() {
    return new Uint8Array(this._exports.memory.buffer);
  }

  _writeBytes(bytes) {
    const len = bytes.byteLength;
    if (len === 0) return { ptr: 0, len: 0 };
    const ptr = this._exports.bz_alloc(len) >>> 0;
    this._memoryBytes().set(bytes, ptr);
    return { ptr, len };
  }

  _lastError() {
    const packed = BigInt(this._exports.bz_last_error());
    const ptr = Number(packed & 0xffffffffn);
    const len = Number(packed >> 32n);
    if (len === 0) return 'unknown WASM hot decoder error';
    return textDecoder.decode(this._memoryBytes().subarray(ptr, ptr + len));
  }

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
   * Open a raw `archive-v2-blocks.zstd` slice (+ optional raw `signatures.bin` slice) directly in WASM.
   * Zero `registry.bin`, zero `block_access`, zero Cloudflare Worker, zero resolver VM.
   */
  openHotBlock(hotBytesInput, options = {}) {
    const hotBytes = toUint8Array(hotBytesInput);
    const sigsBytes = options.signatures ? toUint8Array(options.signatures) : new Uint8Array(0);
    const slotBigInt = BigInt(options.slot ?? 0);
    const isZstd = options.compressed !== false ? 1 : 0;

    const hotAlloc = this._writeBytes(hotBytes);
    const sigsAlloc = this._writeBytes(sigsBytes);
    let handleId = 0;
    try {
      handleId = this._exports.bz_open_hot_block(
        slotBigInt,
        hotAlloc.ptr,
        hotAlloc.len,
        isZstd,
        sigsAlloc.ptr,
        sigsAlloc.len,
      ) >>> 0;
      if (handleId === 0) {
        throw new Error(`bz_open_hot_block failed: ${this._lastError()}`);
      }
    } finally {
      if (hotAlloc.len > 0) this._exports.bz_free(hotAlloc.ptr, hotAlloc.len);
      if (sigsAlloc.len > 0) this._exports.bz_free(sigsAlloc.ptr, sigsAlloc.len);
    }
    return new HotBlockHandle(this, handleId, Number(slotBigInt));
  }
}

export async function loadHotDecoder(wasm = DEFAULT_HOT_WASM_URL) {
  const instance = await instantiateWasm(wasm);
  return new HotBlockDecoder(instance);
}
