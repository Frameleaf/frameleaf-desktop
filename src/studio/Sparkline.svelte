<script lang="ts">
  let {
    values = [],
    color = '#22c55e',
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
    if (!el) return;
    const dpr = window.devicePixelRatio || 1;
    const height = 42;
    el.width = width * dpr;
    el.height = height * dpr;
    const ctx = el.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const max = Math.max(...data, 1);
    const min = Math.min(...data, 0);
    const span = max - min || 1;
    const pts = data.map((v, i) => [
      (i / (data.length - 1)) * (width - 6) + 3,
      height - 5 - ((v - min) / span) * (height - 12),
    ]);

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0]![0]!, height);
    for (const [x, y] of pts) ctx.lineTo(x!, y!);
    ctx.lineTo(pts[pts.length - 1]![0]!, height);
    ctx.closePath();
    if (/^#[0-9a-fA-F]{6}$/.test(color)) {
      const grad = ctx.createLinearGradient(0, 0, 0, height);
      grad.addColorStop(0, `${color}3d`);
      grad.addColorStop(1, `${color}00`);
      ctx.fillStyle = grad;
    } else {
      ctx.globalAlpha = 0.16;
      ctx.fillStyle = color;
    }
    ctx.fill();
    ctx.restore();

    ctx.beginPath();
    pts.forEach(([x, y], idx) => (idx ? ctx.lineTo(x!, y!) : ctx.moveTo(x!, y!)));
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.stroke();

    const last = pts[pts.length - 1]!;
    ctx.beginPath();
    ctx.arc(last[0]!, last[1]!, 3, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
  });
</script>

<button type="button" class="spark-card" onclick={onclick}>
  <div class="spark-head">
    <span class="spark-label">{label}</span>
    <span class="spark-val tnum" style="color:{color}">{readout}</span>
  </div>
  <canvas bind:this={canvas} class="spark-canvas" height="42" aria-hidden="true"></canvas>
  {#if sub}<div class="spark-sub">{sub}</div>{/if}
</button>
