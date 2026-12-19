export const SLOTS_PER_EPOCH = 432_000;
export const GRID_COLS = 864;
export const GRID_ROWS = 500;

export const CU_TOTAL = 40_000;
export const CU_SIDE = 200;

export const GENESIS_UTC_MS = Date.UTC(2020, 2, 16);
export const SECONDS_PER_SLOT_APPROX = 0.4;
export const MS_PER_EPOCH_APPROX = SLOTS_PER_EPOCH * SECONDS_PER_SLOT_APPROX * 1000;

const MONTH_NAMES = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

export function epochToApproxDate(epoch: number) {
  return new Date(GENESIS_UTC_MS + epoch * MS_PER_EPOCH_APPROX);
}

export function monthLabelForEpoch(epoch: number) {
  const d = epochToApproxDate(epoch);
  return `${MONTH_NAMES[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

export function clamp(n: number, lo: number, hi: number) {
  return Math.max(lo, Math.min(hi, n));
}

export function lerp(a: number, b: number, t: number) {
  return a + (b - a) * t;
}

export function mulberry32(seed: number) {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let x = Math.imul(t ^ (t >>> 15), 1 | t);
    x ^= x + Math.imul(x ^ (x >>> 7), 61 | x);
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

export function hash32(str: string) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function activityToRGBA(v: number) {
  const r = Math.floor(lerp(20, 80, v));
  const g = Math.floor(lerp(25, 220, Math.pow(v, 0.7)));
  const b = Math.floor(lerp(30, 120, v));
  return [r, g, b, 255] as const;
}

export function txColor(signature: string) {
  const h = hash32(signature);
  const r = 50 + (h & 0xff) * 0.8;
  const g = 50 + ((h >>> 8) & 0xff) * 0.8;
  const b = 50 + ((h >>> 16) & 0xff) * 0.8;
  return [Math.floor(r), Math.floor(g), Math.floor(b), 255] as const;
}
