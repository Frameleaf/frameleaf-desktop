<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import Icon from '../Icon.svelte';
  import { studio } from './store.svelte';

  let { open = false, onclose }: { open?: boolean; onclose: () => void } = $props();
  let filter = $state<'all' | 'ai' | 'import' | 'backup' | 'server' | 'app'>('all');
  let copying = $state(false);

  const visible = $derived(
    filter === 'all'
      ? studio.activityLogs
      : studio.activityLogs.filter(entry => entry.category === filter),
  );

  function fmtTime(ms: number): string {
    try {
      return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return '—';
    }
  }

  async function copyBundle() {
    if (copying) return;
    copying = true;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard_unavailable');
      const text = isTauri()
        ? await invoke<string>('diagnostic_bundle_text')
        : studio.activityLogs.map(e => `[${fmtTime(e.timestampMs)}] [${e.category}] ${e.message}`).join('\n');
      await navigator.clipboard.writeText(text);
      studio.toast('Sanitized diagnostic summary copied', 'accent');
    } catch {
      studio.toast('Could not copy diagnostics', 'warn');
    } finally {
      copying = false;
    }
  }
</script>

{#if open}
  <section class="activity-drawer" aria-label="Live activity and diagnostics">
    <div class="activity-head">
      <div class="activity-left">
        <span class="activity-title">Live activity</span>
        <div class="seg compact" role="group" aria-label="Filter activity">
          <button type="button" class:on={filter === 'all'} aria-pressed={filter === 'all'} onclick={() => { filter = 'all'; }}>All</button>
          <button type="button" class:on={filter === 'ai'} aria-pressed={filter === 'ai'} onclick={() => { filter = 'ai'; }}>AI</button>
          <button type="button" class:on={filter === 'import'} aria-pressed={filter === 'import'} onclick={() => { filter = 'import'; }}>Imports</button>
          <button type="button" class:on={filter === 'backup'} aria-pressed={filter === 'backup'} onclick={() => { filter = 'backup'; }}>Backup</button>
          <button type="button" class:on={filter === 'server'} aria-pressed={filter === 'server'} onclick={() => { filter = 'server'; }}>Server</button>
          <button type="button" class:on={filter === 'app'} aria-pressed={filter === 'app'} onclick={() => { filter = 'app'; }}>App</button>
        </div>
      </div>
      <div class="activity-right">
        <button class="btn small" type="button" disabled={copying} onclick={copyBundle}>
          <Icon name="copy" size={13} />Copy diagnostics
        </button>
        <button class="icon-btn" type="button" aria-label="Close live activity" onclick={onclose}>
          <Icon name="close" size={14} />
        </button>
      </div>
    </div>
    <div class="activity-list selectable">
      {#each visible as entry (entry.id)}
        <div class="activity-row">
          <span class="activity-time tnum">{fmtTime(entry.timestampMs)}</span>
          <span class="activity-tag cat-{entry.category}">{entry.category}</span>
          <span class="activity-msg">{entry.message}</span>
        </div>
      {:else}
        <div class="activity-empty">No recent activity recorded yet.</div>
      {/each}
    </div>
  </section>
{/if}
