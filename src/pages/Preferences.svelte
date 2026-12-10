<script lang="ts">
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { onMount } from 'svelte';
  import AppBanners from '../AppBanners.svelte';
  import Icon from '../Icon.svelte';
  import { studio, type DesktopPreferences } from '../studio/store.svelte';

  type FolderOptions = { metered: boolean; hideStatusIcon: boolean; battery: boolean; openAtLogin: boolean };

  let {
    betaUpdates = false,
    ontoggleBeta,
    onopenPopover,
  }: {
    betaUpdates?: boolean;
    ontoggleBeta: () => void;
    onopenPopover?: () => void;
  } = $props();

  const native = isTauri();
  let folderOpts = $state<FolderOptions>({ metered: false, hideStatusIcon: false, battery: true, openAtLogin: true });
  let folderOptsLoaded = $state(false);
  let folderOptsError = $state('');
  let prefsBusy = $state(false);
  let busy = $state(false);

  async function loadFolderOptions() {
    if (!native) return;
    folderOptsError = '';
    try {
      const value = await invoke<FolderOptions>('folder_options');
      if (value) folderOpts = value;
      folderOptsLoaded = true;
    } catch {
      folderOptsLoaded = false;
      folderOptsError = 'Could not read saved folder preferences from this computer.';
    }
  }

  onMount(() => {
    studio.inspect({
      id: 'preferences',
      eyebrow: 'Desktop app',
      title: 'Preferences',
      subtitle: 'Saved locally on this computer',
      tone: 'accent',
      note: 'Preferences take effect immediately and stay in sync with the menubar and system tray companion.',
    });
    if (!native) return;
    void loadFolderOptions();
  });

  async function saveFolderOpt(key: keyof FolderOptions, value: boolean) {
    if (!native || busy || !folderOptsLoaded) return;
    busy = true;
    const next = { ...folderOpts, [key]: value };
    try {
      folderOpts = await invoke<FolderOptions>('set_folder_options', { value: next });
      studio.toast('Preference saved', 'accent');
    } catch {
      studio.toast('Could not save that setting', 'warn');
    } finally {
      busy = false;
    }
  }

  async function setTheme(theme: DesktopPreferences['theme']) {
    if (prefsBusy) return;
    prefsBusy = true;
    try {
      const ok = await studio.savePreferences({ theme });
      studio.toast(ok ? `Appearance set to ${theme}` : 'Could not save that setting', ok ? 'accent' : 'warn');
    } finally {
      prefsBusy = false;
    }
  }

  async function toggleInspectorPref() {
    if (prefsBusy) return;
    prefsBusy = true;
    try {
      const ok = await studio.savePreferences({ inspectorOpen: !studio.inspectorOpen });
      studio.toast(ok ? 'Preference saved' : 'Could not save that setting', ok ? 'accent' : 'warn');
    } finally {
      prefsBusy = false;
    }
  }

  async function toggleTeardown() {
    if (prefsBusy) return;
    prefsBusy = true;
    try {
      const ok = await studio.savePreferences({ teardownOnClose: !studio.prefs.teardownOnClose });
      studio.toast(ok ? 'Preference saved' : 'Could not save that setting', ok ? 'accent' : 'warn');
    } finally {
      prefsBusy = false;
    }
  }
</script>

<section class="page" aria-labelledby="prefs-title">
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="prefs-title" data-tauri-drag-region>Preferences</h1>
    <span class="pill off"><i aria-hidden="true"></i>This computer</span>
    <span class="sp" data-tauri-drag-region></span>
    {#if native && onopenPopover}
      <button class="btn" type="button" onclick={onopenPopover}>Show tray popover</button>
    {/if}
  </header>
  <div class="body">
    <AppBanners />
    {#if folderOptsError}
      <div class="inline-msg error" role="alert">
        <p>{folderOptsError}</p>
        <button class="btn small" type="button" onclick={loadFolderOptions}>Retry</button>
      </div>
    {/if}

    <div>
      <div class="group-head"><h2 class="group-title">Appearance</h2></div>
      <div class="group">
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="overview" /></span>
          <span class="l"><b>Theme</b><small>Follow your operating system or pick dark or light mode for the Studio and tray popover.</small></span>
          <div class="seg" role="group" aria-label="Appearance theme">
            <button type="button" class:on={studio.prefs.theme === 'system'} aria-pressed={studio.prefs.theme === 'system'} disabled={prefsBusy} onclick={() => void setTheme('system')}>System</button>
            <button type="button" class:on={studio.prefs.theme === 'dark'} aria-pressed={studio.prefs.theme === 'dark'} disabled={prefsBusy} onclick={() => void setTheme('dark')}>Dark</button>
            <button type="button" class:on={studio.prefs.theme === 'light'} aria-pressed={studio.prefs.theme === 'light'} disabled={prefsBusy} onclick={() => void setTheme('light')}>Light</button>
          </div>
        </div>
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="inspector" /></span>
          <span class="l"><b>Show Inspector pane</b><small>Keep the contextual right Inspector open to show paths, health details, and quick actions.</small></span>
          <button type="button" class="toggle" class:on={studio.inspectorOpen} role="switch" aria-checked={studio.inspectorOpen} aria-label="Show Inspector pane" disabled={prefsBusy} onclick={() => void toggleInspectorPref()}></button>
        </div>
      </div>
    </div>

    <div>
      <div class="group-head"><h2 class="group-title">Background & memory</h2></div>
      <div class="group">
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="computer" /></span>
          <span class="l"><b>Open at login</b><small>Start Frameleaf quietly in the background so folder backups and local AI continue automatically.</small></span>
          <button type="button" class="toggle" class:on={folderOpts.openAtLogin} role="switch" aria-checked={folderOpts.openAtLogin} aria-label="Open at login" disabled={busy || !native || !folderOptsLoaded} onclick={() => saveFolderOpt('openAtLogin', !folderOpts.openAtLogin)}></button>
        </div>
        <div class="row">
          <span class="ic ai-ic" aria-hidden="true"><Icon name="sparkle" /></span>
          <span class="l"><b>Release Studio window memory when closed</b><small>Closes the heavy Studio view when dismissed to the tray so more unified memory stays free for local AI processing.</small></span>
          <button type="button" class="toggle" class:on={studio.prefs.teardownOnClose} role="switch" aria-checked={studio.prefs.teardownOnClose} aria-label="Release Studio window memory when closed" disabled={prefsBusy} onclick={() => void toggleTeardown()}></button>
        </div>
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="ai" /></span>
          <span class="l"><b>Upload on battery</b><small>Allow watched photo folders to upload on battery power. Uploads still pause automatically below 20%.</small></span>
          <button type="button" class="toggle" class:on={folderOpts.battery} role="switch" aria-checked={folderOpts.battery} aria-label="Upload on battery" disabled={busy || !native || !folderOptsLoaded} onclick={() => saveFolderOpt('battery', !folderOpts.battery)}></button>
        </div>
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="globe" /></span>
          <span class="l"><b>Allow uploads on metered networks</b><small>Send watched photo folders even over hotspots or cellular connections.</small></span>
          <button type="button" class="toggle" class:on={folderOpts.metered} role="switch" aria-checked={folderOpts.metered} aria-label="Allow uploads on metered networks" disabled={busy || !native || !folderOptsLoaded} onclick={() => saveFolderOpt('metered', !folderOpts.metered)}></button>
        </div>
      </div>
    </div>

    <div>
      <div class="group-head"><h2 class="group-title">Updates & tray</h2></div>
      <div class="group">
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="refresh" /></span>
          <span class="l"><b>Beta updates</b><small>Check pre-release Frameleaf Desktop builds on this computer.</small></span>
          <button type="button" class="toggle" class:on={betaUpdates} role="switch" aria-checked={betaUpdates} aria-label="Beta updates" disabled={!native} onclick={ontoggleBeta}></button>
        </div>
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="activity" /></span>
          <span class="l"><b>Hide status icon</b><small>Hide the menu bar or system tray icon when not needed.</small></span>
          <button type="button" class="toggle" class:on={folderOpts.hideStatusIcon} role="switch" aria-checked={folderOpts.hideStatusIcon} aria-label="Hide status icon" disabled={busy || !native || !folderOptsLoaded} onclick={() => saveFolderOpt('hideStatusIcon', !folderOpts.hideStatusIcon)}></button>
        </div>
      </div>
    </div>
  </div>
</section>
