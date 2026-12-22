<script lang="ts">
  import { explorer } from "$lib/stores/explorer.svelte";
  import { GRID_COLS, GRID_ROWS, SLOTS_PER_EPOCH, activityToRGBA, clamp } from "$lib/mock/math";

  // Must match the block grid in EpochView.
  const VIEW_COLS = 18;
  const VIEW_ROWS = 12;

  const MINI_COLS = 220;
  const MINI_ROWS = 128;

  const PX = 1;

  let canvas = $state<HTMLCanvasElement>();
  let dragging = $state(false);
  let { interactive = true } = $props<{ interactive?: boolean }>();

  function viewOrigin(slotInEpoch: number) {
    const selX = slotInEpoch % GRID_COLS;
    const selY = Math.floor(slotInEpoch / GRID_COLS);

    const ox = clamp(selX - Math.floor(VIEW_COLS / 2), 0, GRID_COLS - VIEW_COLS);
    const oy = clamp(selY - Math.floor(VIEW_ROWS / 2), 0, GRID_ROWS - VIEW_ROWS);
    return { ox, oy, selX, selY };
  }

  function draw() {
    if (!canvas) return;

    const sel = explorer.selectedSlotInEpoch;
    const vo = viewOrigin(sel);
    const hm = explorer.hasRealHeatmapForEpoch ? explorer.epochHeatmap : null;

    const dpr = window.devicePixelRatio || 1;
    const w = MINI_COLS * PX;
    const h = MINI_ROWS * PX;

    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const img = ctx.createImageData(MINI_COLS, MINI_ROWS);
    const data = img.data;

    if (hm) {
      const levels = hm.levels;
      const slotsLen = hm.slotsInEpoch;
      for (let y = 0; y < MINI_ROWS; y++) {
        const gy0 = Math.floor((y / MINI_ROWS) * GRID_ROWS);
        const gy1 = Math.max(gy0 + 1, Math.floor(((y + 1) / MINI_ROWS) * GRID_ROWS));
        for (let x = 0; x < MINI_COLS; x++) {
          const gx0 = Math.floor((x / MINI_COLS) * GRID_COLS);
          const gx1 = Math.max(gx0 + 1, Math.floor(((x + 1) / MINI_COLS) * GRID_COLS));

          // Average real BHM2 nibble levels across the slots mapped to this minimap pixel
          let sum = 0;
          let count = 0;
          let landed = 0;
          for (let gy = gy0; gy < gy1; gy++) {
            const rowBase = gy * GRID_COLS;
            for (let gx = gx0; gx < gx1; gx++) {
              const s = rowBase + gx;
              if (s < slotsLen) {
                const lvl = levels[s];
                if (lvl > 0) {
                  sum += lvl;
                  landed++;
                }
                count++;
              }
            }
          }

          const o = (y * MINI_COLS + x) * 4;
          if (landed === 0 || count === 0) {
            // Pure skipped region
            data[o + 0] = 28;
            data[o + 1] = 33;
            data[o + 2] = 43;
            data[o + 3] = 255;
          } else {
            // Blend average tx density with landed ratio so skipped streaks visibly darken
            const avgLvl = sum / (count * 15);
            const [r, g, b, a] = activityToRGBA(clamp(avgLvl, 0.04, 1));
            data[o + 0] = r;
            data[o + 1] = g;
            data[o + 2] = b;
            data[o + 3] = a;
          }
        }
      }
    } else {
      // No precomputed heatmap for this epoch (outside 21-epoch R2 sample) — neutral slate, no fake noise
      for (let i = 0; i < MINI_COLS * MINI_ROWS; i++) {
        const o = i * 4;
        data[o + 0] = 20;
        data[o + 1] = 26;
        data[o + 2] = 35;
        data[o + 3] = 255;
      }
    }

    const off = document.createElement("canvas");
    off.width = MINI_COLS;
    off.height = MINI_ROWS;
    const octx = off.getContext("2d");
    if (!octx) return;
    octx.putImageData(img, 0, 0);

    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(off, 0, 0, w, h);

    const viewX = (vo.ox / GRID_COLS) * w;
    const viewY = (vo.oy / GRID_ROWS) * h;
    const viewW = (VIEW_COLS / GRID_COLS) * w;
    const viewH = (VIEW_ROWS / GRID_ROWS) * h;

    const minViewW = 16;
    const minViewH = 12;
    const ww = Math.max(minViewW, Math.round(viewW));
    const hh = Math.max(minViewH, Math.round(viewH));
    const centerX = viewX + viewW / 2;
    const centerY = viewY + viewH / 2;
    const x0 = Math.round(clamp(centerX - ww / 2, 0, w - ww)) + 0.5;
    const y0 = Math.round(clamp(centerY - hh / 2, 0, h - hh)) + 0.5;

    ctx.strokeStyle = "rgba(56,189,248,0.96)";
    ctx.lineWidth = 1;
    ctx.strokeRect(x0, y0, ww, hh);

    ctx.strokeStyle = "rgba(7,10,15,0.72)";
    ctx.lineWidth = 1;
    ctx.strokeRect(x0 + 1, y0 + 1, Math.max(0, ww - 2), Math.max(0, hh - 2));

    const selMiniX = Math.floor((vo.selX / GRID_COLS) * MINI_COLS) * PX;
    const selMiniY = Math.floor((vo.selY / GRID_ROWS) * MINI_ROWS) * PX;
    ctx.fillStyle = "#38bdf8";
    ctx.fillRect(selMiniX - 1, selMiniY - 1, 3, 3);
  }

  function pick(clientX: number, clientY: number) {
    if (!canvas) return;

    const rect = canvas.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;

    const gx = Math.floor((x / rect.width) * MINI_COLS);
    const gy = Math.floor((y / rect.height) * MINI_ROWS);
    if (gx < 0 || gx >= MINI_COLS || gy < 0 || gy >= MINI_ROWS) return;

    const gridX = Math.floor((gx / MINI_COLS) * GRID_COLS);
    const gridY = Math.floor((gy / MINI_ROWS) * GRID_ROWS);
    const slotInEpoch = gridY * GRID_COLS + gridX;

    explorer.selectSlot(Math.min(SLOTS_PER_EPOCH - 1, slotInEpoch));
  }

  function onPointerDown(ev: PointerEvent) {
    if (!canvas) return;
    if (!interactive) return;
    dragging = true;
    canvas.setPointerCapture(ev.pointerId);
    pick(ev.clientX, ev.clientY);
  }

  function onPointerMove(ev: PointerEvent) {
    if (!interactive) return;
    if (!dragging) return;
    pick(ev.clientX, ev.clientY);
  }

  function onPointerUp(ev: PointerEvent) {
    if (!interactive) return;
    dragging = false;
    try {
      canvas?.releasePointerCapture(ev.pointerId);
    } catch {}

    void explorer.loadSelectedBlock();
  }

  $effect(() => {
    explorer.selectedEpoch;
    explorer.selectedSlotInEpoch;
    explorer.epochHeatmap;
    draw();
  });
</script>

<canvas
  class:interactive
  bind:this={canvas}
  onpointerdown={onPointerDown}
  onpointermove={onPointerMove}
  onpointerup={onPointerUp}
  onpointercancel={onPointerUp}
></canvas>

<style>
  canvas {
    display: block;
    width: 100% !important;
    max-width: 220px;
    height: auto !important;
    image-rendering: pixelated;
    cursor: default;
  }

  canvas.interactive {
    cursor: crosshair;
    touch-action: none;
  }
</style>
