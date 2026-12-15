<script lang="ts">
  import { studio } from './store.svelte';

  let {
    values = [],
    color = 'var(--accent-ink)',
    label = '',
    readout = '',
    sub = '',
    onclick,
  }: {
    values: number[];
    color?: string;
    label: string;
    readout: string;
    sub?: string;
    onclick?: () => void;
  } = $props();

  let canvas = $state<HTMLCanvasElement>();
  let measuredWidth = $state(200);
  let systemLight = $state(false);

  $effect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const query = window.matchMedia('(prefers-color-scheme: light)');
    systemLight = query.matches;
    const onChange = (event: MediaQueryListEvent) => { systemLight = event.matches; };
    query.addEventListener('change', onChange);
    return () => query.removeEventListener('change', onChange);
  });

  function resolveStroke(el: HTMLElement, raw: string): string {
    const match = raw.match(/^var\(\s*(--[^,\s)]+)/);
    if (!match) return raw;
    const value = getComputedStyle(el).getPropertyValue(match[1]!).trim();
    return value || '#22c55e';
  }

  $effect(() => {
    const el = canvas;
    if (!el) return;
    measuredWidth = el.clientWidth || 200;
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(entries => {
      const next = Math.round(entries[0]?.contentRect.width ?? el.clientWidth);
      if (next > 0 && next !== measuredWidth) measuredWidth = next;
    });
    observer.observe(el);
    return () => observer.disconnect();
  });

  $effect(() => {
    const el = canvas;
    const data = values.length >= 2 ? values : [0, 0];
    const width = measuredWidth || 200;
    // Track theme changes so CSS custom properties re-resolve cleanly on theme switch.
    void studio.prefs.theme;
    void systemLight;
    if (!el) return;
    const stroke = resolveStroke(el, color);
    const dpr = window.devicePixelRatio || 1;
    const height = 42;
    el.width = width * dpr;
    el.height = height * dpr;
    const ctx = el.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const isFlatZero = data.every(v => v <= 0.01);
    const max = isFlatZero ? 1 : Math.max(...data) * 1.12;
    const min = isFlatZero ? 0 : Math.max(0, Math.min(...data) * 0.72);
    const span = max - min || 1;
    const pts = data.map((v, i) => [
      (i / (data.length - 1)) * (width - 8) + 4,
      height - 5 - ((v - min) / span) * (height - 12),
    ]);

    const traceCurve = () => {
      ctx.moveTo(pts[0]![0]!, pts[0]![1]!);
      for (let i = 1; i < pts.length; i++) {
        const prev = pts[i - 1]!;
        const curr = pts[i]!;
        const mx = (prev[0]! + curr[0]!) / 2;
        const my = (prev[1]! + curr[1]!) / 2;
        ctx.quadraticCurveTo(prev[0]!, prev[1]!, mx, my);
      }
      const tail = pts[pts.length - 1]!;
      ctx.lineTo(tail[0]!, tail[1]!);
    };

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0]![0]!, height);
    ctx.lineTo(pts[0]![0]!, pts[0]![1]!);
    for (let i = 1; i < pts.length; i++) {
      const prev = pts[i - 1]!;
      const curr = pts[i]!;
      const mx = (prev[0]! + curr[0]!) / 2;
      const my = (prev[1]! + curr[1]!) / 2;
      ctx.quadraticCurveTo(prev[0]!, prev[1]!, mx, my);
    }
    const tailPt = pts[pts.length - 1]!;
    ctx.lineTo(tailPt[0]!, tailPt[1]!);
    ctx.lineTo(tailPt[0]!, height);
    ctx.closePath();
    if (/^#[0-9a-fA-F]{6}$/.test(stroke)) {
      const grad = ctx.createLinearGradient(0, 0, 0, height);
      grad.addColorStop(0, `${stroke}47`);
      grad.addColorStop(1, `${stroke}00`);
      ctx.fillStyle = grad;
    } else {
      ctx.globalAlpha = 0.18;
      ctx.fillStyle = stroke;
    }
    ctx.fill();
    ctx.restore();

    ctx.beginPath();
    traceCurve();
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2.1;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();

    const last = pts[pts.length - 1]!;
    ctx.beginPath();
    ctx.arc(last[0]!, last[1]!, 3.2, 0, Math.PI * 2);
    ctx.fillStyle = stroke;
    ctx.fill();
  });
</script>

{#if onclick}
  <button type="button" class="spark-card" onclick={onclick}>
    <div class="spark-head">
      <span class="spark-label">{label}</span>
      <span class="spark-val tnum" style="color:{color}">{readout}</span>
    </div>
    <canvas bind:this={canvas} class="spark-canvas" height="42" aria-hidden="true"></canvas>
    {#if sub}<div class="spark-sub">{sub}</div>{/if}
  </button>
{:else}
  <div class="spark-card static">
    <div class="spark-head">
      <span class="spark-label">{label}</span>
      <span class="spark-val tnum" style="color:{color}">{readout}</span>
    </div>
    <canvas bind:this={canvas} class="spark-canvas" height="42" aria-hidden="true"></canvas>
    {#if sub}<div class="spark-sub">{sub}</div>{/if}
  </div>
{/if}
