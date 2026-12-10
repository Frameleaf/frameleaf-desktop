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

  async function refresh() {
    if (!native) return;
    try {
      view = await invoke<Overview>('popover_overview');
      const prefs = await invoke<DesktopPreferences>('desktop_preferences_get').catch(() => null);
      if (prefs?.theme === 'dark' || prefs?.theme === 'light') {
        document.documentElement.setAttribute('data-theme', prefs.theme);
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
    } catch { /* ignore */ }
  }

  onMount(() => {
    void refresh();
    if (!native) return;
    const unlisten: UnlistenFn[] = [];
    void (async () => {
      unlisten.push(await listen('popover-refresh', () => { void refresh(); }));
      unlisten.push(await listen('worker-setup', () => { void refresh(); }));
      unlisten.push(await listen<DesktopPreferences>('desktop-preferences-changed', event => {
        if (event.payload.theme === 'system') document.documentElement.removeAttribute('data-theme');
        else document.documentElement.setAttribute('data-theme', event.payload.theme);
      }));
    })();
    const timer = setInterval(() => { if (!document.hidden) void refresh(); }, 4000);
    return () => { clearInterval(timer); unlisten.forEach(stop => stop()); };
  });

  async function setControl(control: 'running' | 'paused' | 'stopped') {
    if (!native || busy || !view.connected) return;
    busy = true;
    try {
      await invoke('control_worker', { control });
      await refresh();
    } finally { busy = false; }
  }

  async function copyUrl() {
    if (!view.serverUrl) return;
    try {
      await navigator.clipboard?.writeText(view.serverUrl);
      copied = true;
      setTimeout(() => { copied = false; }, 1600);
    } catch { /* ignore */ }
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
