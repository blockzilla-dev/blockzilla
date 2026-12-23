//! Join small Wincode framing buffers and native network body streams.
//!
//! Network chunks stay in JavaScript. Do not use `Response::stream`,
//! `ByteStream`, or `Response::bytes` here: those copy network bytes into WASM.
//! This does not claim zero-copy JSON conversion or zero copies inside the
//! platform. Framing buffers cross from WASM to JS once, with an explicit cap.

use js_sys::{Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};
use worker::{Error, Response, ResponseBody, web_sys::ReadableStream};

// A retained native frame can add up to 64 KiB of metadata and a 16-byte
// envelope to its 16 MiB payload. Archive callers retain their source caps.
const MAX_BODY_PART_BYTES: u64 = 16 + 65_536 + 16 * 1024 * 1024;
const MAX_FRAMING_BYTES: usize = 16 * 1024 * 1024;

#[wasm_bindgen(inline_js = r#"
// Static module code. There is no eval or per-chunk WASM callback.
export function bzStreamParts(prefix, hot, hotLength, middle, signatures, signatureLength, trailer) {
    const framingLimit = 16 * 1024 * 1024;
    const bodyLimit = 16 + 65536 + 16 * 1024 * 1024;
    if (![prefix, middle, trailer].every(value => value instanceof Uint8Array)
        || prefix.byteLength + middle.byteLength + trailer.byteLength > framingLimit) {
        throw new RangeError('Blockzilla framing exceeds its byte limit');
    }
    for (const [stream, length] of [[hot, hotLength], [signatures, signatureLength]]) {
        if (!Number.isSafeInteger(length) || length < 0 || length > bodyLimit) {
            throw new RangeError('Blockzilla stream length exceeds its byte limit');
        }
        if (stream === null) {
            if (length !== 0) throw new TypeError('Blockzilla body stream is missing');
        } else if (typeof stream.getReader !== 'function' || stream.locked) {
            throw new TypeError('Blockzilla requires an unlocked native body stream');
        }
    }

    const hotPart = { body: hot, expected: hotLength, received: 0, reader: null, done: hot === null };
    const signaturePart = { body: signatures, expected: signatureLength, received: 0, reader: null, done: signatures === null };
    const bodies = [hotPart, signaturePart];
    const parts = [{ bytes: prefix }, hotPart, { bytes: middle }, signaturePart, { bytes: trailer }];
    const totalBytes = prefix.byteLength + hotLength + middle.byteLength + signatureLength + trailer.byteLength;
    let position = 0;
    let cancelled = false;
    let cancellation = null;

    function cancelSources(reason) {
        if (cancellation !== null) return cancellation;
        cancelled = true;
        cancellation = Promise.allSettled(bodies.map(async part => {
            if (part.done) return;
            try {
                if (part.reader !== null) await part.reader.cancel(reason);
                else if (part.body !== null) await part.body.cancel(reason);
            } finally {
                if (part.reader !== null) {
                    try { part.reader.releaseLock(); } catch (_) { /* A pending read can already be rejected. */ }
                    part.reader = null;
                }
                part.body = null;
                part.done = true;
            }
        })).then(() => undefined);
        return cancellation;
    }

    const joined = new ReadableStream({
        async pull(controller) {
            let emptyChunks = 0;
            try {
                while (!cancelled && position < parts.length) {
                    const part = parts[position];
                    if (Object.prototype.hasOwnProperty.call(part, 'bytes')) {
                        const bytes = part.bytes;
                        part.bytes = null;
                        position += 1;
                        if (bytes.byteLength !== 0) {
                            controller.enqueue(bytes);
                            return;
                        }
                        continue;
                    }
                    if (part.done) {
                        position += 1;
                        continue;
                    }
                    if (part.reader === null) part.reader = part.body.getReader();
                    const next = await part.reader.read();
                    if (cancelled) return;
                    if (next.done) {
                        if (part.received !== part.expected) {
                            throw new RangeError('Blockzilla upstream body ended before its declared length');
                        }
                        part.reader.releaseLock();
                        part.reader = null;
                        part.body = null;
                        part.done = true;
                        position += 1;
                        continue;
                    }
                    if (!(next.value instanceof Uint8Array)) {
                        throw new TypeError('Blockzilla upstream body yielded a non-byte chunk');
                    }
                    if (next.value.byteLength > part.expected - part.received) {
                        throw new RangeError('Blockzilla upstream body exceeded its declared length');
                    }
                    part.received += next.value.byteLength;
                    if (next.value.byteLength === 0) {
                        if (++emptyChunks > 1024) throw new Error('Blockzilla upstream body made no byte progress');
                        continue;
                    }
                    // Enqueue the original JS Uint8Array. Do not slice, copy,
                    // buffer the complete body, or send it through WASM.
                    controller.enqueue(next.value);
                    return;
                }
                if (!cancelled) controller.close();
            } catch (error) {
                if (!cancelled) controller.error(error);
                await cancelSources(error);
            }
        },
        cancel(reason) { return cancelSources(reason); }
    }, { highWaterMark: 0 });

    // Only a native FixedLengthStream supplies an authoritative Content-Length
    // in Workers. Setting a header on an arbitrary JS ReadableStream does not.
    // pipeTo keeps native backpressure and cancellation; it does not tee.
    const fixed = new FixedLengthStream(totalBytes);
    const completion = joined.pipeTo(fixed.writable).then(() => ({
        hotBytes: hotPart.received,
        signatureBytes: signaturePart.received,
        totalBytes
    }));
    // The readable still fails on any pipe error. Mark the promise handled
    // even when the caller only needs the HTTP response, not completion data.
    void completion.catch(() => {});
    return { body: fixed.readable, completion };
}

// Read ONLY the leading `prefixLen` bytes (~3 KiB Frame 0) from a native R2 ReadableStream
// so WASM can verify `refs_sha256` before HTTP 200 headers are sent, while keeping the rest
// of the R2 stream (up to 15+ MiB on reward blocks) entirely in native JS memory!
export async function bzPeekStreamPrefix(stream, prefixLen) {
    if (!Number.isSafeInteger(prefixLen) || prefixLen <= 0 || prefixLen > 16 * 1024 * 1024) {
        throw new RangeError('Blockzilla peek prefix length out of bounds');
    }
    if (stream === null || typeof stream.getReader !== 'function' || stream.locked) {
        throw new TypeError('Blockzilla peek requires an unlocked native ReadableStream');
    }
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    try {
        while (total < prefixLen) {
            const next = await reader.read();
            if (next.done) {
                throw new RangeError('Blockzilla R2 stream ended before Frame 0 prefix');
            }
            if (!(next.value instanceof Uint8Array)) {
                throw new TypeError('Blockzilla R2 stream yielded a non-byte chunk');
            }
            if (next.value.byteLength === 0) continue;
            chunks.push(next.value);
            total += next.value.byteLength;
        }
    } catch (err) {
        try { await reader.cancel(err); } catch (_) {}
        try { reader.releaseLock(); } catch (_) {}
        throw err;
    }
    let prefix;
    let leftover;
    if (chunks.length === 1) {
        const only = chunks[0];
        if (only.byteLength === prefixLen) {
            prefix = only;
            leftover = new Uint8Array(0);
        } else {
            prefix = only.slice(0, prefixLen);
            leftover = only.subarray(prefixLen);
        }
    } else {
        prefix = new Uint8Array(prefixLen);
        let pos = 0;
        for (let i = 0; i < chunks.length - 1; i++) {
            prefix.set(chunks[i], pos);
            pos += chunks[i].byteLength;
        }
        const last = chunks[chunks.length - 1];
        const take = prefixLen - pos;
        prefix.set(last.subarray(0, take), pos);
        leftover = last.subarray(take);
    }
    return { prefix, leftover, reader };
}

export function bzCancelPeekedReader(reader) {
    if (reader === null || reader === undefined) return;
    try {
        void Promise.resolve(reader.cancel('verification failed')).catch(() => {}).finally(() => {
            try { reader.releaseLock(); } catch (_) {}
        });
    } catch (_) {
        try { reader.releaseLock(); } catch (_) {}
    }
}

// Zero-WASM-copy native JS FixedLengthStream splicer for V3/V6 `.bin` bundles:
// Emits:
//   [prefix] -> [r2FramesRem bytes] -> (hold r2HoldLen main_sigs in JS) -> [r2CZstdLen bytes]
//   -> [resolvePrefix | resolvePk | resolveBh | resolveVh] -> [held main_sigs] -> [r2TailSigsLen bytes]
// Streams arbitrarily large blocks (including 15+ MiB 1.3M-reward blocks) with O(main_sigs) JS memory
// and ZERO copies of F1a..F3, C_zstd, or signatures through WASM RAM!
export function bzStreamV6Bundle(
    prefix,
    leftover,
    r2Source,
    isReader,
    r2FramesRem,
    r2HoldLen,
    r2CZstdLen,
    resolvePrefix,
    resolvePk,
    resolveBh,
    resolveVh,
    r2TailSigsLen,
) {
    const bodyLimit = 64 * 1024 * 1024;
    for (const len of [r2FramesRem, r2HoldLen, r2CZstdLen, r2TailSigsLen]) {
        if (!Number.isSafeInteger(len) || len < 0 || len > bodyLimit) {
            throw new RangeError('Blockzilla v6 stream segment length out of bounds');
        }
    }
    const r2Expected = r2FramesRem + r2HoldLen + r2CZstdLen + r2TailSigsLen;
    let reader = null;
    if (r2Source !== null && r2Source !== undefined) {
        if (isReader) {
            reader = r2Source;
        } else {
            if (typeof r2Source.getReader !== 'function' || r2Source.locked) {
                throw new TypeError('Blockzilla v6 stream requires an unlocked ReadableStream');
            }
            reader = r2Source.getReader();
        }
    } else if (r2Expected !== 0) {
        throw new TypeError('Blockzilla v6 stream source is missing');
    }

    const totalBytes =
        prefix.byteLength
        + r2FramesRem
        + r2CZstdLen
        + resolvePrefix.byteLength
        + resolvePk.byteLength
        + resolveBh.byteLength
        + resolveVh.byteLength
        + r2HoldLen
        + r2TailSigsLen;

    let pendingBuf = (leftover && leftover.byteLength > 0) ? leftover : null;
    let framesLeft = r2FramesRem;
    let holdLeft = r2HoldLen;
    let cZstdLeft = r2CZstdLen;
    let tailSigsLeft = r2TailSigsLen;
    let heldChunks = [];
    let heldIdx = 0;
    const resolveParts = [resolvePrefix, resolvePk, resolveBh, resolveVh];
    let resolveIdx = 0;
    let phase = 0;
    let cancelled = false;
    let cancellation = null;

    function cancelSource(reason) {
        if (cancellation !== null) return cancellation;
        cancelled = true;
        pendingBuf = null;
        heldChunks = [];
        const r = reader;
        reader = null;
        cancellation = (async () => {
            if (r === null) return;
            try { await r.cancel(reason); } catch (_) {}
            try { r.releaseLock(); } catch (_) {}
        })();
        return cancellation;
    }

    async function nextNonEmptyChunk() {
        if (pendingBuf !== null) {
            const b = pendingBuf;
            pendingBuf = null;
            if (b.byteLength > 0) return b;
        }
        if (reader === null) {
            throw new RangeError('Blockzilla R2 stream ended before its declared length');
        }
        let emptyChunks = 0;
        while (true) {
            const next = await reader.read();
            if (cancelled) return null;
            if (next.done) {
                throw new RangeError('Blockzilla R2 stream ended before its declared length');
            }
            if (!(next.value instanceof Uint8Array)) {
                throw new TypeError('Blockzilla R2 stream yielded a non-byte chunk');
            }
            if (next.value.byteLength === 0) {
                if (++emptyChunks > 1024) throw new Error('Blockzilla R2 stream made no byte progress');
                continue;
            }
            return next.value;
        }
    }

    async function takeAtMost(limit) {
        const chunk = await nextNonEmptyChunk();
        if (chunk === null) return null;
        if (chunk.byteLength > limit) {
            pendingBuf = chunk.subarray(limit);
            return chunk.subarray(0, limit);
        }
        return chunk;
    }

    const joined = new ReadableStream({
        async pull(controller) {
            try {
                while (!cancelled) {
                    if (phase === 0) {
                        phase = 1;
                        if (prefix.byteLength > 0) {
                            controller.enqueue(prefix);
                            return;
                        }
                        continue;
                    }
                    if (phase === 1) {
                        if (framesLeft > 0) {
                            const c = await takeAtMost(framesLeft);
                            if (c === null) return;
                            framesLeft -= c.byteLength;
                            controller.enqueue(c);
                            return;
                        }
                        phase = 2;
                        continue;
                    }
                    if (phase === 2) {
                        while (holdLeft > 0) {
                            const c = await takeAtMost(holdLeft);
                            if (c === null) return;
                            holdLeft -= c.byteLength;
                            heldChunks.push(c);
                        }
                        phase = 3;
                        continue;
                    }
                    if (phase === 3) {
                        if (cZstdLeft > 0) {
                            const c = await takeAtMost(cZstdLeft);
                            if (c === null) return;
                            cZstdLeft -= c.byteLength;
                            controller.enqueue(c);
                            return;
                        }
                        phase = 4;
                        continue;
                    }
                    if (phase === 4) {
                        while (resolveIdx < resolveParts.length) {
                            const part = resolveParts[resolveIdx];
                            resolveParts[resolveIdx] = null;
                            resolveIdx += 1;
                            if (part && part.byteLength > 0) {
                                controller.enqueue(part);
                                return;
                            }
                        }
                        phase = 5;
                        continue;
                    }
                    if (phase === 5) {
                        if (heldIdx < heldChunks.length) {
                            const c = heldChunks[heldIdx];
                            heldChunks[heldIdx] = null;
                            heldIdx += 1;
                            controller.enqueue(c);
                            return;
                        }
                        heldChunks = [];
                        phase = 6;
                        continue;
                    }
                    if (phase === 6) {
                        if (tailSigsLeft > 0) {
                            const c = await takeAtMost(tailSigsLeft);
                            if (c === null) return;
                            tailSigsLeft -= c.byteLength;
                            controller.enqueue(c);
                            return;
                        }
                        phase = 7;
                        continue;
                    }
                    // Phase 7: Verify exact EOF on R2 source stream.
                    if (pendingBuf !== null && pendingBuf.byteLength > 0) {
                        throw new RangeError('Blockzilla R2 stream exceeded its declared length');
                    }
                    if (reader !== null) {
                        let empty = 0;
                        while (true) {
                            const next = await reader.read();
                            if (cancelled) return;
                            if (next.done) break;
                            if (next.value instanceof Uint8Array && next.value.byteLength === 0) {
                                if (++empty > 1024) throw new Error('Blockzilla R2 stream stalled at EOF');
                                continue;
                            }
                            throw new RangeError('Blockzilla R2 stream exceeded its declared length');
                        }
                        try { reader.releaseLock(); } catch (_) {}
                        reader = null;
                    }
                    if (!cancelled) controller.close();
                    return;
                }
            } catch (error) {
                if (!cancelled) controller.error(error);
                await cancelSource(error);
            }
        },
        cancel(reason) { return cancelSource(reason); }
    }, { highWaterMark: 0 });

    const fixed = new FixedLengthStream(totalBytes);
    const completion = joined.pipeTo(fixed.writable).then(() => ({ totalBytes }));
    void completion.catch(() => {});
    return { body: fixed.readable, completion, totalBytes };
}

// Slice [skipBytes .. skipBytes + takeBytes) from a native JS ReadableStream (e.g. a cached
// 2 MiB PoP R2 slab) into a FixedLengthStream(takeBytes) with ZERO WASM copies.
export function bzSliceStream(stream, skipBytes, takeBytes) {
    if (stream === null || typeof stream.getReader !== 'function' || stream.locked) {
        throw new TypeError('Blockzilla slice requires an unlocked ReadableStream');
    }
    if (!Number.isSafeInteger(skipBytes) || skipBytes < 0 || !Number.isSafeInteger(takeBytes) || takeBytes <= 0) {
        throw new RangeError('Blockzilla slice bounds invalid');
    }
    const reader = stream.getReader();
    let toSkip = skipBytes;
    let toTake = takeBytes;
    let cancelled = false;
    let cancellation = null;
    function cancelReader(reason) {
        if (cancellation !== null) return cancellation;
        cancelled = true;
        cancellation = (async () => {
            try { await reader.cancel(reason); } catch (_) {}
            try { reader.releaseLock(); } catch (_) {}
        })();
        return cancellation;
    }
    const sliced = new ReadableStream({
        async pull(controller) {
            try {
                while (!cancelled && toTake > 0) {
                    const next = await reader.read();
                    if (cancelled) return;
                    if (next.done) {
                        throw new RangeError('Blockzilla slab stream ended before slice end');
                    }
                    let chunk = next.value;
                    if (!(chunk instanceof Uint8Array)) {
                        throw new TypeError('Blockzilla slab stream yielded non-byte chunk');
                    }
                    if (chunk.byteLength === 0) continue;
                    if (toSkip > 0) {
                        if (chunk.byteLength <= toSkip) {
                            toSkip -= chunk.byteLength;
                            continue;
                        }
                        chunk = chunk.subarray(toSkip);
                        toSkip = 0;
                    }
                    if (chunk.byteLength >= toTake) {
                        const out = chunk.byteLength === toTake ? chunk : chunk.subarray(0, toTake);
                        toTake = 0;
                        controller.enqueue(out);
                        controller.close();
                        // Done with remaining slab tail; cancel cleanly in background.
                        void cancelReader('slice complete');
                        return;
                    }
                    toTake -= chunk.byteLength;
                    controller.enqueue(chunk);
                    return;
                }
                if (!cancelled) {
                    controller.close();
                    void cancelReader('slice complete');
                }
            } catch (error) {
                if (!cancelled) controller.error(error);
                await cancelReader(error);
            }
        },
        cancel(reason) { return cancelReader(reason); }
    }, { highWaterMark: 0 });
    const fixed = new FixedLengthStream(takeBytes);
    void sliced.pipeTo(fixed.writable).catch(() => {});
    return fixed.readable;
}

// Zero-WASM-copy streaming JSON-RPC `"id"` trailer rewriter:
// Holds only the trailing 8 bytes (`,"id":1}`) in JS while passing every preceding
// chunk straight through untouched, so `POST /` `getBlock` streams zero-copy for ANY
// JSON-RPC `id` (not just `id === 1`) with O(8 bytes) memory instead of buffering 3–15 MiB!
export function bzRewriteRpcIdStream(stream, replacementSuffix) {
    if (stream === null || typeof stream.getReader !== 'function' || stream.locked) {
        throw new TypeError('Blockzilla RPC id rewriter requires an unlocked ReadableStream');
    }
    if (!(replacementSuffix instanceof Uint8Array)) {
        throw new TypeError('Blockzilla RPC id replacement must be a Uint8Array');
    }
    // ASCII: ,"id":1}
    const EXPECT = [44, 34, 105, 100, 34, 58, 49, 125];
    const TAIL = 8;
    const reader = stream.getReader();
    let tail = new Uint8Array(0);
    let cancelled = false;
    let cancellation = null;
    function cancelReader(reason) {
        if (cancellation !== null) return cancellation;
        cancelled = true;
        tail = null;
        cancellation = (async () => {
            try { await reader.cancel(reason); } catch (_) {}
            try { reader.releaseLock(); } catch (_) {}
        })();
        return cancellation;
    }
    return new ReadableStream({
        async pull(controller) {
            try {
                while (!cancelled) {
                    const next = await reader.read();
                    if (cancelled) return;
                    if (next.done) {
                        if (tail && tail.byteLength === TAIL) {
                            let match = true;
                            for (let i = 0; i < TAIL; i++) {
                                if (tail[i] !== EXPECT[i]) { match = false; break; }
                            }
                            controller.enqueue(match ? replacementSuffix : tail);
                        } else if (tail && tail.byteLength > 0) {
                            controller.enqueue(tail);
                        }
                        tail = null;
                        controller.close();
                        try { reader.releaseLock(); } catch (_) {}
                        return;
                    }
                    const chunk = next.value;
                    if (!(chunk instanceof Uint8Array)) {
                        throw new TypeError('Blockzilla RPC id stream yielded non-byte chunk');
                    }
                    if (chunk.byteLength === 0) continue;
                    if (chunk.byteLength >= TAIL) {
                        const prevTail = tail;
                        const prefixLen = chunk.byteLength - TAIL;
                        tail = chunk.slice(prefixLen);
                        if (prevTail.byteLength > 0) controller.enqueue(prevTail);
                        if (prefixLen > 0) controller.enqueue(chunk.subarray(0, prefixLen));
                        if (prevTail.byteLength > 0 || prefixLen > 0) return;
                        continue;
                    }
                    const combined = new Uint8Array(tail.byteLength + chunk.byteLength);
                    combined.set(tail, 0);
                    combined.set(chunk, tail.byteLength);
                    if (combined.byteLength > TAIL) {
                        const emitLen = combined.byteLength - TAIL;
                        tail = combined.subarray(emitLen);
                        controller.enqueue(combined.subarray(0, emitLen));
                        return;
                    }
                    tail = combined;
                }
            } catch (error) {
                if (!cancelled) controller.error(error);
                await cancelReader(error);
            }
        },
        cancel(reason) { return cancelReader(reason); }
    }, { highWaterMark: 0 });
}
"#)]
extern "C" {
    #[wasm_bindgen(catch, js_name = bzStreamParts)]
    fn native_parts(
        prefix: &Uint8Array,
        hot: &JsValue,
        hot_length: f64,
        middle: &Uint8Array,
        signatures: &JsValue,
        signature_length: f64,
        trailer: &Uint8Array,
    ) -> std::result::Result<Object, JsValue>;

    #[wasm_bindgen(js_name = bzPeekStreamPrefix)]
    fn native_peek_prefix(stream: &JsValue, prefix_len: f64) -> Promise;

    #[wasm_bindgen(js_name = bzCancelPeekedReader)]
    fn native_cancel_peeked_reader(reader: &JsValue);

    #[wasm_bindgen(catch, js_name = bzStreamV6Bundle)]
    #[allow(clippy::too_many_arguments)]
    fn native_stream_v6_bundle(
        prefix: &Uint8Array,
        leftover: &Uint8Array,
        r2_source: &JsValue,
        is_reader: bool,
        r2_frames_rem: f64,
        r2_hold_len: f64,
        r2_c_zstd_len: f64,
        resolve_prefix: &Uint8Array,
        resolve_pk: &Uint8Array,
        resolve_bh: &Uint8Array,
        resolve_vh: &Uint8Array,
        r2_tail_sigs_len: f64,
    ) -> std::result::Result<Object, JsValue>;

    #[wasm_bindgen(catch, js_name = bzSliceStream)]
    fn native_slice_stream(
        stream: &JsValue,
        skip_bytes: f64,
        take_bytes: f64,
    ) -> std::result::Result<ReadableStream, JsValue>;

    #[wasm_bindgen(catch, js_name = bzRewriteRpcIdStream)]
    fn native_rewrite_rpc_id_stream(
        stream: &JsValue,
        replacement_suffix: &Uint8Array,
    ) -> std::result::Result<ReadableStream, JsValue>;
}

/// `completion` resolves only after both exact upstream windows and all
/// framing were transferred. It rejects on upstream error or cancellation.
/// Use it for deferred byte accounting, never for pre-transfer receipt claims.
pub(super) struct StreamedParts {
    pub(super) response: Response,
    pub(super) completion: Promise,
}

/// No body clone or tee is performed. The caller owns any cache-write tee and
/// its byte limit. Stream errors occur after headers and cannot become JSON.
pub(super) fn response_from_parts(
    prefix: Vec<u8>,
    hot: ResponseBody,
    hot_length: u64,
    middle: Vec<u8>,
    signatures: ResponseBody,
    signature_length: u64,
    trailer: Vec<u8>,
) -> worker::Result<Response> {
    Ok(response_and_completion_from_parts(
        prefix,
        hot,
        hot_length,
        middle,
        signatures,
        signature_length,
        trailer,
    )?
    .response)
}

pub(super) fn response_and_completion_from_parts(
    prefix: Vec<u8>,
    hot: ResponseBody,
    hot_length: u64,
    middle: Vec<u8>,
    signatures: ResponseBody,
    signature_length: u64,
    trailer: Vec<u8>,
) -> worker::Result<StreamedParts> {
    let total = checked_length(
        prefix.len(),
        hot_length,
        middle.len(),
        signature_length,
        trailer.len(),
    )
    .map_err(|message| Error::RustError(message.into()))?;
    let hot = native_body(hot, hot_length)?;
    let signatures = native_body(signatures, signature_length)?;
    // Uint8Array::from copies only these bounded framing buffers. A WASM view
    // would become invalid when Rust drops the Vec or grows linear memory.
    let prefix = Uint8Array::from(prefix.as_slice());
    let middle = Uint8Array::from(middle.as_slice());
    let trailer = Uint8Array::from(trailer.as_slice());
    let joined = native_parts(
        &prefix,
        &hot,
        hot_length as f64,
        &middle,
        &signatures,
        signature_length as f64,
        &trailer,
    )
    .map_err(Error::from)?;
    let body = Reflect::get(&joined, &JsValue::from_str("body"))
        .map_err(Error::from)?
        .dyn_into::<ReadableStream>()
        .map_err(Error::from)?;
    let completion = Reflect::get(&joined, &JsValue::from_str("completion"))
        .map_err(Error::from)?
        .dyn_into::<Promise>()
        .map_err(Error::from)?;
    let mut response = Response::from_body(ResponseBody::Stream(body))?;
    // The native FixedLengthStream is the authority; this mirrors its size
    // for local callers before the response reaches the Workers runtime.
    response
        .headers_mut()
        .set("Content-Length", &total.to_string())?;
    Ok(StreamedParts {
        response,
        completion,
    })
}

/// Result of reading only the leading `prefix_len` bytes (~3 KiB Frame 0) from a native
/// R2 `ReadableStream` while keeping the remainder of the stream in JS memory.
#[cfg(target_arch = "wasm32")]
pub(super) struct PeekedR2Stream {
    pub(super) prefix: Vec<u8>,
    pub(super) leftover: Uint8Array,
    pub(super) reader: JsValue,
}

#[cfg(target_arch = "wasm32")]
impl PeekedR2Stream {
    pub(super) fn cancel(self) {
        native_cancel_peeked_reader(&self.reader);
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn cancel_peeked_reader(reader: &JsValue) {
    native_cancel_peeked_reader(reader);
}

/// Slice `[skip..skip + take)` out of a native JS `ReadableStream` (e.g. a cached 2 MiB PoP slab)
/// with zero WASM copies.
#[cfg(target_arch = "wasm32")]
pub(super) fn slice_native_stream(
    body: ResponseBody,
    skip: usize,
    take: usize,
) -> std::result::Result<Response, String> {
    let stream = match body {
        ResponseBody::Stream(s) => JsValue::from(s),
        _ => return Err("slice_native_stream requires a native ReadableStream".into()),
    };
    let readable = native_slice_stream(&stream, skip as f64, take as f64)
        .map_err(|e| format!("bzSliceStream failed: {e:?}"))?;
    let mut response =
        Response::from_body(ResponseBody::Stream(readable)).map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("Content-Length", &take.to_string())
        .map_err(|e| e.to_string())?;
    Ok(response)
}

/// Zero-WASM-copy streaming rewrite of the trailing `,"id":1}` JSON-RPC envelope suffix
/// to `,"id":<id_raw>}` for arbitrary caller JSON-RPC IDs.
#[cfg(target_arch = "wasm32")]
pub(super) fn rewrite_rpc_id_stream(
    response: Response,
    id_raw: &str,
) -> std::result::Result<Response, String> {
    if id_raw == "1" {
        return Ok(response);
    }
    let headers = response.headers().clone();
    let (_, body) = response.into_parts();
    let stream = match body {
        ResponseBody::Stream(s) => JsValue::from(s),
        ResponseBody::Body(mut bytes) => {
            const SUFFIX: &[u8] = b",\"id\":1}";
            if bytes.ends_with(SUFFIX) {
                bytes.truncate(bytes.len() - SUFFIX.len());
                bytes.extend_from_slice(b",\"id\":");
                bytes.extend_from_slice(id_raw.as_bytes());
                bytes.push(b'}');
            }
            let _ = headers.delete("Content-Length");
            return Response::from_bytes(bytes)
                .map(|r| r.with_status(200).with_headers(headers))
                .map_err(|e| e.to_string());
        }
        ResponseBody::Empty => {
            return Response::empty()
                .map(|r| r.with_status(200).with_headers(headers))
                .map_err(|e| e.to_string());
        }
    };
    let mut suffix = Vec::with_capacity(7 + id_raw.len());
    suffix.extend_from_slice(b",\"id\":");
    suffix.extend_from_slice(id_raw.as_bytes());
    suffix.push(b'}');
    let js_suffix = Uint8Array::from(suffix.as_slice());
    let readable = native_rewrite_rpc_id_stream(&stream, &js_suffix)
        .map_err(|e| format!("bzRewriteRpcIdStream failed: {e:?}"))?;
    let _ = headers.delete("Content-Length");
    Response::from_body(ResponseBody::Stream(readable))
        .map(|r| r.with_status(200).with_headers(headers))
        .map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn peek_r2_stream_prefix(
    body: ResponseBody,
    prefix_len: usize,
) -> std::result::Result<PeekedR2Stream, String> {
    let stream = match body {
        ResponseBody::Stream(s) => JsValue::from(s),
        _ => return Err("R2 stream peek requires a native ReadableStream body".into()),
    };
    let res = wasm_bindgen_futures::JsFuture::from(native_peek_prefix(&stream, prefix_len as f64))
        .await
        .map_err(|e| format!("R2 Frame 0 peek failed: {e:?}"))?;
    let prefix_arr = Reflect::get(&res, &JsValue::from_str("prefix"))
        .map_err(|e| format!("peek prefix missing: {e:?}"))?
        .dyn_into::<Uint8Array>()
        .map_err(|_| "peek prefix is not a Uint8Array".to_string())?;
    let leftover = Reflect::get(&res, &JsValue::from_str("leftover"))
        .map_err(|e| format!("peek leftover missing: {e:?}"))?
        .dyn_into::<Uint8Array>()
        .map_err(|_| "peek leftover is not a Uint8Array".to_string())?;
    let reader = Reflect::get(&res, &JsValue::from_str("reader"))
        .map_err(|e| format!("peek reader missing: {e:?}"))?;
    Ok(PeekedR2Stream {
        prefix: prefix_arr.to_vec(),
        leftover,
        reader,
    })
}

/// Build a zero-WASM-copy `FixedLengthStream` HTTP response for V3/V6 `.bin` bundles.
#[cfg(target_arch = "wasm32")]
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_v6_bundle_response(
    prefix: &[u8],
    leftover: Option<&Uint8Array>,
    r2_source: JsValue,
    is_reader: bool,
    r2_frames_rem: usize,
    r2_hold_len: usize,
    r2_c_zstd_len: usize,
    resolve_prefix: &[u8],
    resolve_pk: &[u8],
    resolve_bh: &[u8],
    resolve_vh: &[u8],
    r2_tail_sigs_len: usize,
) -> std::result::Result<(Response, usize), String> {
    let total = prefix
        .len()
        .checked_add(r2_frames_rem)
        .and_then(|n| n.checked_add(r2_c_zstd_len))
        .and_then(|n| n.checked_add(resolve_prefix.len()))
        .and_then(|n| n.checked_add(resolve_pk.len()))
        .and_then(|n| n.checked_add(resolve_bh.len()))
        .and_then(|n| n.checked_add(resolve_vh.len()))
        .and_then(|n| n.checked_add(r2_hold_len))
        .and_then(|n| n.checked_add(r2_tail_sigs_len))
        .ok_or("v6 streamed bundle total length overflow")?;

    let js_prefix = Uint8Array::from(prefix);
    let empty_leftover = Uint8Array::new_with_length(0);
    let js_leftover = leftover.unwrap_or(&empty_leftover);
    let js_rsv_prefix = Uint8Array::from(resolve_prefix);
    let js_pk = Uint8Array::from(resolve_pk);
    let js_bh = Uint8Array::from(resolve_bh);
    let js_vh = Uint8Array::from(resolve_vh);

    let obj = native_stream_v6_bundle(
        &js_prefix,
        js_leftover,
        &r2_source,
        is_reader,
        r2_frames_rem as f64,
        r2_hold_len as f64,
        r2_c_zstd_len as f64,
        &js_rsv_prefix,
        &js_pk,
        &js_bh,
        &js_vh,
        r2_tail_sigs_len as f64,
    )
    .map_err(|e| format!("bzStreamV6Bundle failed: {e:?}"))?;
    let body = Reflect::get(&obj, &JsValue::from_str("body"))
        .map_err(|e| format!("bzStreamV6Bundle body missing: {e:?}"))?
        .dyn_into::<ReadableStream>()
        .map_err(|_| "bzStreamV6Bundle body is not a ReadableStream".to_string())?;
    let mut response =
        Response::from_body(ResponseBody::Stream(body)).map_err(|e| e.to_string())?;
    response
        .headers_mut()
        .set("Content-Length", &total.to_string())
        .map_err(|e| e.to_string())?;
    Ok((response, total))
}

fn native_body(body: ResponseBody, expected: u64) -> worker::Result<JsValue> {
    match body {
        ResponseBody::Stream(stream) => Ok(stream.into()),
        ResponseBody::Empty if expected == 0 => Ok(JsValue::NULL),
        ResponseBody::Body(bytes) if expected == 0 && bytes.is_empty() => Ok(JsValue::NULL),
        _ => Err(Error::RustError(
            "stream parts require native body streams; buffered bodies are not accepted".into(),
        )),
    }
}

fn checked_length(
    prefix: usize,
    hot: u64,
    middle: usize,
    signatures: u64,
    trailer: usize,
) -> std::result::Result<u64, &'static str> {
    let framing = prefix
        .checked_add(middle)
        .and_then(|value| value.checked_add(trailer))
        .filter(|value| *value <= MAX_FRAMING_BYTES)
        .ok_or("stream framing exceeds its 16 MiB byte limit")?;
    if hot > MAX_BODY_PART_BYTES || signatures > MAX_BODY_PART_BYTES {
        return Err("native body part exceeds its Compact V2 transport bound");
    }
    (framing as u64)
        .checked_add(hot)
        .and_then(|value| value.checked_add(signatures))
        .ok_or("stream total length overflow")
}
