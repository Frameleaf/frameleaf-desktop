<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import mark from './mark.svg';
  import Icon from './Icon.svelte';
  import type { DesktopPreferences } from './studio/store.svelte';

  type Overview = {
    connected: boolean;
    serverHost: string;
    serverUrl: string;
    accountName: string;
    workerState: string;
    workerControl: 'running' | 'paused' | 'stopped';
    completedTasks: number;
    importActive: boolean;
    mainWindowOpen: boolean;
  };

  const native = isTauri();
  let view = $state<Overview>({
    connected: false,
    serverHost: 'Not connected',
    serverUrl: '',
    accountName: '',
    workerState: '',
    workerControl: 'running',
    completedTasks: 0,
    importActive: false,
    mainWindowOpen: false,
  });
  let copied = $state(false);
  let busy = $state(false);
  let actionError = $state('');
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  function applyTheme(theme: DesktopPreferences['theme'] | undefined) {
    if (theme === 'dark' || theme === 'light') {
      document.documentElement.setAttribute('data-theme', theme);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
  }

  async function refresh() {
    if (!native) return;
    try {
      view = await invoke<Overview>('popover_overview');
    } catch { /* ignore */ }
  }

  async function syncPrefs() {
    if (!native) return;
    try {
      const prefs = await invoke<DesktopPreferences>('desktop_preferences_get');
      if (prefs) applyTheme(prefs.theme);
    } catch { /* ignore */ }
  }

  onMount(() => {
    void refresh();
    if (!native) return;
    let disposed = false;
    const unlisten: UnlistenFn[] = [];
    void (async () => {
      try {
        const stopPrefs = await listen<DesktopPreferences>('desktop-preferences-changed', event => {
          if (!disposed) applyTheme(event.payload.theme);
        });
        if (disposed) { stopPrefs(); return; }
        unlisten.push(stopPrefs);
        const stopRefresh = await listen('popover-refresh', () => {
          if (!disposed) {
            void refresh();
            void syncPrefs();
          }
        });
        if (disposed) { stopRefresh(); return; }
        unlisten.push(stopRefresh);
        const stopWorker = await listen('worker-setup', () => {
          if (!disposed && !document.hidden) void refresh();
        });
        if (disposed) { stopWorker(); return; }
        unlisten.push(stopWorker);
        if (!disposed) void syncPrefs();
      } catch { /* ignore */ }
    })();
    const timer = setInterval(() => { if (!disposed && !document.hidden) void refresh(); }, 4000);
    return () => {
      disposed = true;
      clearInterval(timer);
      clearTimeout(copiedTimer);
      unlisten.forEach(stop => stop());
    };
  });

  async function setControl(control: 'running' | 'paused' | 'stopped') {
    if (!native || busy || !view.connected) return;
    busy = true;
    actionError = '';
    try {
      await invoke('control_worker', { control });
      await refresh();
    } catch {
      actionError = 'Could not update AI processing. Open Studio for details.';
    } finally { busy = false; }
  }

  async function copyUrl() {
    if (!view.serverUrl) return;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard_unavailable');
      await navigator.clipboard.writeText(view.serverUrl);
      actionError = '';
      copied = true;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => { copied = false; }, 1600);
    } catch {
      actionError = 'Could not copy the library address.';
    }
  }
</script>

<div class="pop-shell">
  <header class="pop-hero">
    <div class="pop-head">
      <div class="pop-brand">
        <img src={mark} alt="" />
        <div>
          <div class="pop-title">{view.connected ? view.serverHost : 'Frameleaf'}</div>
          <div class="pop-sub">{view.connected ? (view.accountName ? `Signed in as ${view.accountName}` : 'Connected') : 'Not connected to a library'}</div>
        </div>
      </div>
      <span class="pill" class:ok={view.connected} class:off={!view.connected}>
        <i aria-hidden="true"></i>{view.connected ? 'Ready' : 'Offline'}
      </span>
    </div>
    <div class="pop-actions">
      <button class="btn primary" type="button" disabled={!view.connected || !native} onclick={() => void invoke('open_photos').catch(() => {})}>
        <Icon name="open" size={14} />Open Photos
      </button>
      <button class="btn" type="button" disabled={!native} onclick={() => void invoke('open_studio_window', { page: null }).catch(() => {})}>
        Open Studio
      </button>
    </div>
  </header>

  <section class="pop-section">
    <div class="pop-row-head">
      <span class="pop-label"><span class="pop-dot ai"></span>AI processing</span>
      <span class="pop-stat tnum">{view.workerState === 'working' ? `${view.completedTasks.toLocaleString()} done` : view.workerControl === 'paused' ? 'Paused' : view.workerControl === 'stopped' ? 'Off' : 'Ready'}</span>
    </div>
    <div class="seg pop-seg" role="group" aria-label="Local AI processing">
      <button type="button" class:on={view.workerControl === 'running'} aria-pressed={view.workerControl === 'running'} disabled={!view.connected || busy} onclick={() => setControl('running')}>On</button>
      <button type="button" class:on={view.workerControl === 'paused'} aria-pressed={view.workerControl === 'paused'} disabled={!view.connected || busy} onclick={() => setControl('paused')}>Paused</button>
      <button type="button" class:on={view.workerControl === 'stopped'} aria-pressed={view.workerControl === 'stopped'} disabled={!view.connected || busy} onclick={() => setControl('stopped')}>Off</button>
    </div>
    {#if actionError}
      <div class="pop-stat danger-text" role="alert">{actionError}</div>
    {/if}
  </section>

  <section class="pop-section">
    <div class="pop-row-head">
      <span class="pop-label"><span class="pop-dot teal"></span>Background work</span>
      <span class="pop-stat">{view.importActive ? 'Copying photos…' : 'Up to date'}</span>
    </div>
    <div class="pop-links">
      <button class="pop-link-btn" type="button" onclick={() => void invoke('open_studio_window', { page: 'folders' }).catch(() => {})}>
        <Icon name="folder" size={14} />Folders to back up
      </button>
      <button class="pop-link-btn" type="button" onclick={() => void invoke('open_studio_window', { page: 'computer-backup' }).catch(() => {})}>
        <Icon name="cloud-up" size={14} />Computer backup
      </button>
      <button class="pop-link-btn" type="button" disabled={!view.connected} onclick={() => void invoke('open_offline_photos').catch(() => {})}>
        <Icon name="photo" size={14} />Offline albums
      </button>
    </div>
  </section>

  {#if view.serverUrl}
    <section class="pop-section pop-url-row">
      <div class="pop-url-info">
        <div class="pop-eyebrow">Library address</div>
        <div class="pop-url selectable">{view.serverUrl}</div>
      </div>
      <button class="btn small" type="button" onclick={copyUrl}>
        <Icon name={copied ? 'check' : 'copy'} size={13} />{copied ? 'Copied' : 'Copy'}
      </button>
    </section>
  {/if}

  <footer class="pop-foot">
    <button class="btn quiet small" type="button" onclick={() => void invoke('open_studio_window', { page: 'preferences' }).catch(() => {})}>Preferences…</button>
    <button class="btn quiet small danger-quiet" type="button" onclick={() => void invoke('quit_desktop_app').catch(() => {})}>Quit Frameleaf</button>
  </footer>
</div>
