<script lang="ts">
  import Icon from '../Icon.svelte';
  import { formatBytes, hostOf } from '../ui-state';
  import type { Connection, ServerSummary, SetupStatus } from '../server-types';
  import { studio } from './store.svelte';

  let {
    connection,
    setup,
    summary,
    mac = false,
    onopen,
    ontoggleActivity,
  }: {
    connection: Connection;
    setup: SetupStatus | null;
    summary: ServerSummary | null;
    mac?: boolean;
    onopen: (page: string) => void;
    ontoggleActivity: () => void;
  } = $props();

  const host = $derived(hostOf(connection.server));
  const aiPace = $derived.by(() => {
    if (setup?.control === 'paused') return 'Paused';
    if (setup?.control === 'stopped') return 'Off';
    const p = setup?.pace;
    if (p && p.seconds > 0) return `${Math.round((p.tasks * 60) / p.seconds)} / min`;
    if (setup?.state === 'working') return 'Working';
    return 'Idle';
  });
  const storageText = $derived.by(() => {
    const s = summary?.storage;
    if (!s?.diskSizeRaw || s.diskUseRaw === undefined) return '';
    return `${formatBytes(s.diskUseRaw)} / ${formatBytes(s.diskSizeRaw)}`;
  });

  async function copyServerUrl() {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard_unavailable');
      await navigator.clipboard.writeText(connection.server);
      studio.toast(`Copied ${host}`, 'accent');
    } catch {
      studio.toast('Could not copy address', 'warn');
    }
  }
</script>

<footer class="status-bar" aria-label="Status bar">
  <div class="status-group">
    <button class="status-btn" type="button" onclick={copyServerUrl} title="Copy server address">
      <span class="status-dot" class:ok={connection.state === 'ready'} class:bad={connection.state === 'identity-changed'}></span>
      <span class="status-strong">{connection.state === 'ready' ? 'Connected' : connection.state === 'offline' ? 'Offline' : connection.state === 'identity-changed' ? 'Server identity changed' : 'Checking'}</span>
      <span class="status-muted tnum">{host}</span>
    </button>
    <span class="status-sep" aria-hidden="true"></span>
    <button class="status-btn" type="button" onclick={() => onopen('ai')}>
      <span class="status-dot ai" class:live={setup?.state === 'working'}></span>
      <span>AI</span>
      <span class="status-muted tnum">{aiPace}</span>
    </button>
  </div>
  <div class="status-group">
    {#if storageText}
      <span class="status-muted tnum status-storage">{storageText}</span>
    {/if}
    <button class="status-pill" class:on={studio.activityOpen} aria-pressed={studio.activityOpen} type="button" onclick={ontoggleActivity}>
      <Icon name="activity" size={12} />
      <span>Activity</span>
      <kbd>{mac ? '⌘J' : 'Ctrl+J'}</kbd>
    </button>
  </div>
</footer>
