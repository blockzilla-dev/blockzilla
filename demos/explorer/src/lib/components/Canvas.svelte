<script lang="ts">
  import { onMount } from "svelte";

  type Props = {
    width?: number;
    height?: number;
    draw: (ctx: CanvasRenderingContext2D, dpr: number) => void;
    onReady?: ((canvas: HTMLCanvasElement) => void) | null;
  };

  let { width = 300, height = 150, draw, onReady = null }: Props = $props();
  let canvas = $state<HTMLCanvasElement>();

  function resizeAndDraw() {
    if (!canvas) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    draw(ctx, dpr);
  }

  onMount(() => {
    if (canvas) onReady?.(canvas);
  });

  $effect(() => {
    resizeAndDraw();
  });
</script>

<canvas bind:this={canvas}></canvas>
