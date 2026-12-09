<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { onMount } from 'svelte';
  import Icon from './Icon.svelte';

  type Hint = { label: string; path: string };
  let { busy, onchoose }: { busy: boolean; onchoose: (path: string) => void } = $props();
  let hints = $state<Hint[]>([]);

  onMount(() => {
    let alive = true;
    let inFlight = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    function schedule() {
      if (!alive || document.hidden) return;
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => { timer = null; void refresh(); }, 5000);
    }
    async function refresh() {
      if (!alive || inFlight || document.hidden) return;
      inFlight = true;
      try {
        const found = await invoke<Hint[]>('discover_camera_folders').catch(() => []);
        if (alive) hints = found;
      } finally {
        inFlight = false;
        schedule();
      }
    }
    function onVisibility() {
      if (document.hidden) {
        if (timer !== null) { clearTimeout(timer); timer = null; }
      } else {
        void refresh();
      }
    }
    document.addEventListener('visibilitychange', onVisibility);
    if (!document.hidden) void refresh();
    return () => {
      alive = false;
      if (timer !== null) clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  });
</script>

{#if hints.length}
  <div>
    <div class="group-head"><h2 class="group-title">Cameras and memory cards</h2></div>
    <div class="group">
      {#each hints as hint (hint.path)}
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
          <span class="l"><b>{hint.label}</b><small>Camera photos and videos</small></span>
          <button class="btn" aria-label={`Preview photos from ${hint.label}`} disabled={busy} onclick={() => onchoose(hint.path)}>Preview…</button>
        </div>
      {/each}
    </div>
  </div>
{/if}
