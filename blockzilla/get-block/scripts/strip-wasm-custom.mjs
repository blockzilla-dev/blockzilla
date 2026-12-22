#!/usr/bin/env node
// Strips non-runtime WASM custom sections (`name`, `producers`) from a built
// `.wasm` module while preserving `target_features` and every code/data byte verbatim.
import fs from "node:fs";

const target = process.argv[2] || "build/index_bg.wasm";
const src = fs.readFileSync(target);
if (src.length < 8 || src[0] !== 0x00 || src[1] !== 0x61 || src[2] !== 0x73 || src[3] !== 0x6d) {
  throw new Error(`not a valid wasm module: ${target}`);
}

const DROP_CUSTOM = new Set(["name", "producers"]);

function readUleb(buf, off) {
  let val = 0;
  let shift = 0;
  while (true) {
    const b = buf[off++];
    val |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [val, off];
    shift += 7;
  }
}

const chunks = [src.subarray(0, 8)];
let off = 8;
let strippedBytes = 0;
const dropped = [];

while (off < src.length) {
  const secStart = off;
  const secId = src[off++];
  const [secLen, bodyStart] = readUleb(src, off);
  const secEnd = bodyStart + secLen;
  if (secId === 0) {
    const [nameLen, nameStart] = readUleb(src, bodyStart);
    const name = src.subarray(nameStart, nameStart + nameLen).toString("utf8");
    if (DROP_CUSTOM.has(name)) {
      strippedBytes += secEnd - secStart;
      dropped.push(`${name}(${secEnd - secStart}B)`);
      off = secEnd;
      continue;
    }
  }
  chunks.push(src.subarray(secStart, secEnd));
  off = secEnd;
}

if (strippedBytes > 0) {
  const out = Buffer.concat(chunks);
  fs.writeFileSync(target, out);
  console.log(
    `strip-wasm-custom: ${target} ${src.length} -> ${out.length} bytes (-${strippedBytes} B: ${dropped.join(", ")})`,
  );
} else {
  console.log(`strip-wasm-custom: ${target} already clean (${src.length} bytes)`);
}
