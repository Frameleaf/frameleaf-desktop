<script lang="ts">
  import { formatBytes } from '../ui-state';
  import type { ServerStorage } from '../server-types';
  import { studio } from './store.svelte';

  let {
    storage,
    onopen,
  }: {
    storage: ServerStorage | null | undefined;
    onopen?: (page: string) => void;
  } = $props();

  type Segment = { id: string; label: string; bytes: number; color: string; pct: number; barWidth: number; note: string; page?: string };

  const total = $derived(storage?.diskSizeRaw ?? 0);
  const used = $derived(storage?.diskUseRaw ?? 0);
  const avail = $derived(storage?.diskAvailableRaw ?? Math.max(0, total - used));
  const usedPct = $derived(total > 0 ? Math.min(100, Math.round((used / total) * 100)) : (storage?.diskUsagePercentage ?? null));
  const freePct = $derived(
    total > 0 && storage?.diskAvailableRaw !== undefined
      ? Math.max(0, Math.min(100, Math.round((avail / total) * 100)))
      : usedPct !== null
        ? Math.max(0, 100 - usedPct)
        : null,
  );

  const segments = $derived.by<Segment[]>(() => {
    if (total <= 0) return [];
    const b = storage?.breakdown;
    const list: Omit<Segment, 'barWidth'>[] = [];
    if (b && (b.originalsBytes || b.encodedVideosBytes || b.thumbnailsBytes || b.backupsBytes)) {
      const orig = Math.max(0, b.originalsBytes ?? 0);
      const vid = Math.max(0, b.encodedVideosBytes ?? 0);
      const thumb = Math.max(0, b.thumbnailsBytes ?? 0);
      const bak = Math.max(0, b.backupsBytes ?? 0);
      const accounted = orig + vid + thumb + bak;
      const other = Math.max(0, used - accounted);
      if (orig > 0) list.push({ id: 'originals', label: 'Original photos', bytes: orig, color: 'var(--accent)', pct: (orig / total) * 100, note: 'Unmodified originals stored on your library drive.' });
      if (vid > 0) list.push({ id: 'videos', label: 'Encoded videos', bytes: vid, color: 'var(--teal)', pct: (vid / total) * 100, note: 'Hardware-transcoded streams for fast playback.' });
      if (thumb > 0) list.push({ id: 'thumbs', label: 'Thumbnails', bytes: thumb, color: 'var(--blue)', pct: (thumb / total) * 100, note: 'Cached previews that can be regenerated safely.' });
      if (bak > 0) list.push({ id: 'backups', label: 'Recovery points', bytes: bak, color: 'var(--warning-dot)', pct: (bak / total) * 100, note: 'Verified database recovery snapshots.', page: 'backups' });
      if (other > 0) list.push({ id: 'other', label: 'Other drive data', bytes: other, color: 'var(--border-strong)', pct: (other / total) * 100, note: 'System and non-library files sharing the same drive.' });
    } else if (used > 0) {
      list.push({ id: 'used', label: 'Library drive used', bytes: used, color: 'var(--accent)', pct: (used / total) * 100, note: 'Total space in use on the drive holding your Frameleaf library.', page: 'manager' });
    }
    const rawWidths = list.map(seg => Math.max(seg.pct, 1.5));
    const widthSum = rawWidths.reduce((acc, w) => acc + w, 0);
    const scale = widthSum > 100 ? 100 / widthSum : 1;
    return list.map((seg, idx) => ({ ...seg, barWidth: rawWidths[idx]! * scale }));
  });

  function inspectSegment(seg: Segment) {
    const pctText = seg.pct > 0 && seg.pct < 0.1 ? '<0.1%' : `${Math.round(seg.pct * 10) / 10}%`;
    studio.inspect({
      id: `storage-${seg.id}`,
      eyebrow: 'Storage category',
      title: seg.label,
      subtitle: `${formatBytes(seg.bytes)} (${pctText} of drive)`,
      tone: 'accent',
      facts: [
        { label: 'Category size', value: formatBytes(seg.bytes) },
        { label: 'Library drive total', value: formatBytes(total) },
        { label: 'Drive available', value: formatBytes(avail), tone: 'ok' },
      ],
      note: seg.note,
      actions: seg.page && onopen ? [{ label: `Open ${seg.page === 'backups' ? 'Recovery points' : 'Manager'}`, primary: true, run: () => onopen!(seg.page!) }] : undefined,
    }, true);
  }
</script>

{#if total > 0 && segments.length}
  <div class="storage-map">
    <div class="storage-bar" role="group" aria-label="Library drive storage breakdown">
      {#each segments as seg (seg.id)}
        <button
          type="button"
          class="storage-seg"
          style="width:{seg.barWidth}%;background:{seg.color}"
          aria-label="{seg.label}: {formatBytes(seg.bytes)}"
          title="{seg.label}: {formatBytes(seg.bytes)}"
          onclick={() => inspectSegment(seg)}
        ></button>
      {/each}
    </div>
    <div class="storage-legend">
      {#each segments as seg (seg.id)}
        <button type="button" class="storage-tile" onclick={() => inspectSegment(seg)}>
          <span class="storage-dot" style="background:{seg.color}"></span>
          <span class="storage-meta">
            <b>{seg.label}</b>
            <small class="tnum">{formatBytes(seg.bytes)}</small>
          </span>
        </button>
      {/each}
      <div class="storage-tile static">
        <span class="storage-dot avail"></span>
        <span class="storage-meta">
          <b>Available</b>
          <small class="tnum">{formatBytes(avail)}{freePct !== null ? ` · ${freePct}% free` : ''}</small>
        </span>
      </div>
    </div>
  </div>
{/if}
