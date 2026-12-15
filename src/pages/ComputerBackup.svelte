<script module lang="ts">
  const TABS = [['overview', 'Overview'], ['folders', 'Folders'], ['schedule', 'Schedule'], ['restore', 'Restore'], ['key', 'Recovery key'], ['settings', 'Settings']] as const;
  const STEPS = ['Connect Cloud', 'Choose folders', 'Save your key', 'Schedule'];
  type Tab = typeof TABS[number][0];
</script>

<script lang="ts">
  // FD-77: Computer backup, as approved in the prototype (Frameleaf/frameleaf-prototype PR 78, FL-1714).
  // The backend does the work (src-tauri/src/computer_backup*.rs); this page shows its status and asks.
  import AppBanners from '../AppBanners.svelte';
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import Icon from '../Icon.svelte';
  import Sheet from '../Sheet.svelte';
  import ErrorText from '../ErrorText.svelte';
  import ComputerBackupTakeover from './ComputerBackupTakeover.svelte';
  import { studio } from '../studio/store.svelte';
  import { explainError } from '../errors';
  import {
    credentialStore, formatBytes, health, nextBackup, ownerCheck, partialFolders, partialLine, pills, progress, protectedTotals, restoredLine, retryLine, runRow, shownPath, when,
    type BackupDate, type ComputerBackupView, type Item, type Restored, type Schedule,
  } from '../computer-backup';

  let { native = true }: { native?: boolean } = $props();

  let view = $state<ComputerBackupView | null>(null);
  let tab = $state<Tab>('overview');
  let step = $state(0);
  // Bringing another computer's backups here, and choosing single files of them.
  let takeover = $state(false);
  let byFile = $state(false);
  let brought = $state(false);
  let broughtLine = $state('');
  let sheet = $state<'restore' | 'delete' | 'disconnect' | 'passphrase' | 'unsaved' | null>(null);
  let busy = $state(false);
  let failure = $state('');
  let notice = $state('');
  let hidden = $state(typeof document !== 'undefined' && document.hidden);
  let alive = true;
  let inFlightLoad: Promise<void> | null = null;
  let nextLoadPromise: Promise<void> | null = null;
  let resolveNextLoad: (() => void) | null = null;
  let pollingConnect = false;
  const fail = (error: unknown) => { failure = explainError(error); };

  function runSingleLoad(): Promise<void> {
    const promise = (async () => {
      try {
        const latest = await invoke<ComputerBackupView>('computer_backup_status');
        if (alive) view = latest;
      } catch (error) {
        if (alive) fail(error);
      }
    })().finally(() => {
      inFlightLoad = null;
      const resolveQueued = resolveNextLoad;
      nextLoadPromise = null;
      resolveNextLoad = null;
      if (resolveQueued) {
        if (alive && native) {
          void runSingleLoad().finally(resolveQueued);
        } else {
          resolveQueued();
        }
      }
    });
    inFlightLoad = promise;
    return promise;
  }

  function load(): Promise<void> {
    if (!native || !alive) return Promise.resolve();
    if (!inFlightLoad) return runSingleLoad();
    // Return a promise bounded to the single follow-up fetch, so future polling ticks cannot extend it.
    if (!nextLoadPromise) {
      nextLoadPromise = new Promise<void>(resolve => {
        resolveNextLoad = resolve;
      });
    }
    return nextLoadPromise;
  }
  onMount(() => {
    if (!native) return;
    let unlisten: UnlistenFn | undefined;
    const onVisibility = () => {
      hidden = document.hidden;
      if (!hidden) void load();
    };
    document.addEventListener('visibilitychange', onVisibility);
    void listen<ComputerBackupView | null>('computer-backup-status', event => {
      if (!alive) return;
      if (event.payload && typeof event.payload === 'object' && 'folders' in event.payload) view = event.payload;
      else void load();
    }).then(stop => { if (alive) unlisten = stop; else stop(); }).catch(() => {});
    void (async () => {
      await load();
      if (alive && view?.connected) {
        try {
          await invoke('computer_backup_refresh');
          if (alive) await load();
        } catch { /* best-effort cloud usage refresh */ }
      }
    })();
    return () => {
      alive = false;
      unlisten?.();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  });

  const isRunning = $derived(!!view?.running);
  const isConnecting = $derived(!!view?.connecting);
  const isEnabled = $derived(!!view?.enabled);

  // Progress while a backup runs: 1s poll only while running and visible.
  $effect(() => {
    if (!native || hidden || !isRunning) return;
    const timer = setInterval(() => { if (!document.hidden) void load(); }, 1000);
    return () => clearInterval(timer);
  });

  // Browser approval poll: refresh status every 1s and poll Cloud every 5s while connecting and visible.
  $effect(() => {
    if (!native || hidden || !isConnecting) return;
    const statusTimer = setInterval(() => { if (!document.hidden) void load(); }, 1000);
    const connectTimer = setInterval(() => { if (!document.hidden) void poll(); }, 5000);
    return () => { clearInterval(statusTimer); clearInterval(connectTimer); };
  });

  // Periodic background refresh: every 10s while enabled and idle, or retrying after initial load failure (view === null).
  $effect(() => {
    if (!native || hidden || isRunning || isConnecting || (view !== null && !isEnabled)) return;
    const timer = setInterval(() => { if (!document.hidden) void load(); }, 10_000);
    return () => clearInterval(timer);
  });

  const status = $derived(view ? health(view) : 'off');
  const off = $derived(status === 'off' || status === 'noplan');
  const pill = $derived<[string, string]>(takeover && view?.restoring?.asked ? ['wait', 'Waiting'] : takeover && brought && broughtLine ? ['ok', 'Restored'] : takeover ? ['wait', 'Restoring'] : pills[status]);
  const totals = $derived(view ? protectedTotals(view.folders) : { bytes: 0, files: 0, count: 0 });

  let acting = 0;
  async function act(work: () => Promise<unknown>) {
    acting += 1; busy = true; failure = '';
    try { await work(); await load(); }
    catch (error) { fail(error); }
    finally { acting -= 1; busy = acting > 0; }
  }

  // ---- set-up
  let on = $state<Record<string, boolean>>({});
  let key = $state('');
  let saved = $state(false);
  let draft = $state<Schedule | null>(null);
  async function bring() {
    await act(async () => {
      if (view?.connecting && !view.connectingRestore) await invoke('computer_backup_cancel_connect');
      await invoke('computer_backup_takeover_begin');
    });
    if (!failure) { takeover = true; brought = false; }
  }
  async function begin() {
    if (view?.restoring?.taken || view?.restoring?.asked) return bring();
    if (view?.restoring || view?.connectingRestore) {
      await act(async () => { await invoke('computer_backup_cancel_connect'); await invoke('computer_backup_takeover_leave'); });
      if (failure) return;
    }
    step = view?.connected ? 2 : 1;
    key = '';
    saved = false;
    clearShown();
    on = Object.fromEntries((view?.folders ?? []).map(folder => [folder.id, folder.on]));
    draft = view ? { ...view.schedule } : null;
  }
  async function poll() {
    if (!alive || pollingConnect) return;
    pollingConnect = true;
    const restoring = view?.connectingRestore;
    try {
      const answer = await invoke<string>('computer_backup_connect_poll');
      if (!alive) return;
      if (answer === 'linked') { if (restoring) takeover = true; else step = 2; await load(); }
      if (answer === 'noplan') { step = 0; await load(); }
    } catch (error) { if (alive) { fail(error); await load(); } }
    finally { pollingConnect = false; }
  }
  async function next() {
    if (step === 1) { if (view?.connected) step = 2; else await act(() => invoke('computer_backup_connect')); return; }
    if (step === 2) { await act(saveFolders); if (!failure) { step = 3; key = await invoke<string>('computer_backup_setup_key').catch(error => { fail(error); return ''; }); } return; }
    if (step === 3) { await act(() => invoke('computer_backup_key_saved')); if (!failure) step = 4; return; }
    await act(async () => { await invoke('computer_backup_set_schedule', { schedule: draft }); await invoke('computer_backup_finish'); });
    if (!failure) { step = 0; takeover = false; tab = 'overview'; key = ''; saved = false; clearShown(); }
  }
  function back() {
    if (step === 4 && view?.restoring) { step = 0; takeover = true; return; }
    if (step === 1) { void invoke('computer_backup_cancel_connect').then(load).catch(fail); step = 0; }
    else step -= 1;
  }
  const saveFolders = () => invoke('computer_backup_set_folders', { folders: Object.entries(on).map(([id, value]) => ({ id, on: value })) });
  async function addFolder() {
    let added = false;
    await act(async () => {
      added = await invoke<boolean>('computer_backup_add_folder');
    });
    if (added && view) {
      const next = { ...Object.fromEntries(view.folders.map(folder => [folder.id, folder.on])), ...on };
      for (const folder of view.folders) if (!(folder.id in next) || folder.on) next[folder.id] = next[folder.id] || folder.on;
      on = next;
    }
  }
  // Copy says so on its own button, for a moment.
  let copied = $state(false);
  async function copy(text: string) {
    try { await navigator.clipboard.writeText(text); copied = true; setTimeout(() => { copied = false; }, 2000); } catch { copied = false; }
  }

  // ---- folders and schedule: changes wait for Save, and leaving the tab with some asks first
  let savedTab = $state<Tab | null>(null);
  let nextTab = $state<Tab | null>(null);
  const dirty = $derived.by(() => {
    if (!view || step || takeover) return false;
    if (tab === 'folders') return view.folders.some(folder => !!on[folder.id] !== folder.on);
    if (tab === 'schedule') return !!draft && JSON.stringify(draft) !== JSON.stringify(view.schedule);
    return false;
  });
  function show(id: Tab) {
    savedTab = null;
    if (id !== 'key') clearShown();
    if (studio.inspector?.id.startsWith('restore-')) studio.clearInspector();
    if (id === 'restore') { void openRestore(); return; }
    tab = id;
    if (id === 'folders') on = Object.fromEntries((view?.folders ?? []).map(f => [f.id, f.on]));
    if (id === 'schedule') draft = view ? { ...view.schedule } : null;
  }
  function choose(id: Tab) {
    if (id === tab) return;
    if (dirty) { nextTab = id; sheet = 'unsaved'; } else show(id);
  }
  async function save() {
    const saving = tab;
    await act(async () => {
      if (saving === 'folders') await saveFolders(); else await invoke('computer_backup_set_schedule', { schedule: draft });
    });
    if (!failure) savedTab = saving;
  }
  function discard() {
    if (tab === 'folders') on = Object.fromEntries((view?.folders ?? []).map(f => [f.id, f.on]));
    if (tab === 'schedule') draft = view ? { ...view.schedule } : null;
  }
  function tabKey(event: KeyboardEvent) {
    const ids = TABS.map(([id]) => id);
    let next: Tab | null = null;
    if (event.key === 'ArrowRight') next = ids[(ids.indexOf(tab) + 1) % ids.length]!;
    else if (event.key === 'ArrowLeft') next = ids[(ids.indexOf(tab) - 1 + ids.length) % ids.length]!;
    else if (event.key === 'Home') next = ids[0]!;
    else if (event.key === 'End') next = ids[ids.length - 1]!;
    if (!next) return;
    event.preventDefault();
    // With unsaved changes the sheet asks first and the tab has not changed: focus stays where it is.
    const moveFocus = !dirty;
    choose(next);
    if (moveFocus) (event.currentTarget as HTMLElement).querySelector<HTMLElement>(`[data-tab="${next}"]`)?.focus();
  }
  const timeValue = (minutes: number) => `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
  const timeMinutes = (value: string, fallback: number) => {
    const [hours, minutes] = value.split(':').map(Number);
    return Number.isFinite(hours) && Number.isFinite(minutes) ? hours! * 60 + minutes! : fallback;
  };

  // ---- restore
  let dates = $state<BackupDate[]>([]);
  let chosen = $state('');
  let path = $state<string[]>([]);
  let items = $state<Item[]>([]);
  let ticked = $state<Record<string, string[]>>({});
  let where = $state<'original' | 'other'>('original');
  const count = $derived(Object.keys(ticked).length);
  async function openRestore() {
    if (!takeover) tab = 'restore';
    ticked = {};
    if (studio.inspector?.id.startsWith('restore-')) studio.clearInspector();
    await act(async () => {
      dates = await invoke<BackupDate[]>('computer_backup_backups');
      chosen = dates[0]?.key ?? '';
      await browse([]);
    });
  }
  async function browse(next: string[]) {
    if (!chosen) { items = []; return; }
    // A result for a date the person has since left is dropped: what is shown must be the
    // backup the restore will use.
    const backup = chosen;
    const found = await invoke<Item[]>('computer_backup_browse', { backup, path: next });
    if (backup !== chosen) return;
    items = found; path = next;
  }
  async function restore() {
    await act(async () => {
      let target: string | null = null;
      if (where === 'other') {
        target = await invoke<string | null>('computer_backup_choose_target');
        if (!target) return;
      }
      const result = await invoke<Restored>('computer_backup_restore', { backup: chosen, items: Object.values(ticked), target });
      sheet = null; ticked = {};
      notice = restoredLine(result);
    });
  }

  // ---- recovery key and settings
  let shown = $state('');
  let revealGen = 0;
  function clearShown() { revealGen += 1; shown = ''; }
  let passphrase = $state('');
  let passphraseAgain = $state('');
  let passphraseShown = $state(false);
  async function showKey() {
    const gen = revealGen;
    await act(async () => {
      const value = await invoke<string>('computer_backup_show_key');
      if (gen === revealGen) shown = value;
    });
  }
  async function lockedCopy() {
    if (!view?.lockedCopy) { passphrase = ''; passphraseAgain = ''; passphraseShown = false; sheet = 'passphrase'; return; }
    await act(() => invoke('computer_backup_locked_copy', { passphrase: null }));
  }
  function clearPassphrase() { passphrase = ''; passphraseAgain = ''; passphraseShown = false; }
  function closeSheet() { sheet = null; nextTab = null; clearPassphrase(); }
  async function confirmSheet() {
    if (sheet === 'unsaved') { await save(); if (!failure) { sheet = null; if (nextTab) show(nextTab); nextTab = null; } return; }
    if (sheet === 'restore') return restore();
    if (sheet === 'passphrase') return act(async () => {
      const value = passphrase;
      try {
        await invoke('computer_backup_locked_copy', { passphrase: value });
        sheet = null;
      } finally {
        clearPassphrase();
      }
    });
    if (sheet === 'delete') return act(async () => { await invoke('computer_backup_delete'); sheet = null; clearShown(); key = ''; saved = false; });
    if (sheet === 'disconnect') return act(async () => {
      const outcome = await invoke<string | undefined>('computer_backup_disconnect');
      sheet = null; takeover = false; tab = 'overview'; clearShown(); key = ''; saved = false; clearPassphrase();
      if (outcome === 'local_only') {
        notice = 'This computer’s local backup link was cleared, but its saved key was damaged so Frameleaf Cloud could not be contacted to remove it from your account.';
      }
    });
  }
  const sheetTitle = $derived(sheet === 'unsaved' ? 'Save your changes?' : sheet === 'restore' ? 'Where should they go?' : sheet === 'delete' ? `Delete “${view?.computer}” backups?` : sheet === 'passphrase' ? 'Lock the copy with a passphrase' : `Disconnect “${view?.computer}”?`);
  const until = (iso: string) => new Date(iso).toLocaleDateString([], { day: 'numeric', month: 'long' });

  function selectSnapshot(backupKey: string) {
    chosen = backupKey;
    ticked = {};
    items = [];
    if (studio.inspector?.id.startsWith('restore-')) studio.clearInspector();
    void act(() => browse(path).catch(() => (backupKey === chosen ? browse([]) : undefined)));
  }

  function inspectRestoreItem(item: Item, at: string[], id: string) {
    const inspectedSnapshot = chosen;
    const snapDate = dates.find(d => d.key === inspectedSnapshot);
    studio.inspect({
      id: `restore-${inspectedSnapshot}-${id}`,
      eyebrow: item.folder ? 'Backed-up folder' : 'Backed-up file',
      title: item.name,
      subtitle: item.folder ? 'Encrypted snapshot folder' : `Changed ${when(item.changed)}`,
      tone: 'blue',
      path: at.join('/'),
      facts: [
        { label: 'Size', value: item.folder ? 'Folder' : formatBytes(item.size) },
        { label: 'Snapshot', value: snapDate ? when(snapDate.time) : 'Latest' },
      ],
      actions: item.folder
        ? [{
            label: 'Open folder',
            primary: true,
            run: () => {
              if (chosen !== inspectedSnapshot) {
                studio.clearInspector();
                studio.toast('Selected snapshot changed', 'warn');
                return;
              }
              void act(() => browse(at));
            },
          }]
        : [{
            label: id in ticked ? 'Deselect file' : 'Select for restore',
            primary: true,
            run: () => {
              if (chosen !== inspectedSnapshot) {
                studio.clearInspector();
                studio.toast('Selected snapshot changed', 'warn');
                return;
              }
              const next = { ...ticked };
              if (id in next) delete next[id]; else next[id] = at;
              ticked = next;
              inspectRestoreItem(item, at, id);
            },
          }],
    }, true);
  }
</script>

{#snippet row(icon: string | null, title: string, sub: string | null)}
  {#if icon}<span class="ic" aria-hidden="true"><Icon name={icon} /></span>{/if}
  <span class="l"><b>{title}</b>{#if sub}<small>{sub}</small>{/if}</span>
{/snippet}

{#snippet fullDiskAccess()}
  <div class="inline-msg" role="status">
    <p>Frameleaf needs Full Disk Access to read your Desktop and Documents. Turn it on in System Settings, then come back.</p>
    <span class="sp"></span>
    <button class="btn small" onclick={() => act(() => invoke('computer_backup_open_full_disk_access'))}>Open System Settings…</button>
  </div>
{/snippet}

{#snippet folderList()}
  {#if view}
    {@const photos = view.folders.find(folder => folder.photos)}
    {#if view.os === 'mac' && !view.fullDiskAccess}{@render fullDiskAccess()}{/if}
    <div>
      <div class="group-head"><h2 class="group-title">Folders to back up</h2></div>
      <div class="group">
        {#each view.folders.filter(folder => !folder.photos || on[folder.id]) as folder (folder.id)}
          <div class="row">
            {@render row('folder', folder.name, `${shownPath(folder.path, view.os)}${folder.size !== null ? ` · ${formatBytes(folder.size)} · ${(folder.files ?? 0).toLocaleString()} files` : ''}${folder.photos ? ' · stored twice: Cloud Backup already has it' : ''}`)}
            <button class="toggle" class:on={on[folder.id]} role="switch" aria-checked={!!on[folder.id]} aria-label={`Back up ${folder.name}`} onclick={() => { on = { ...on, [folder.id]: !on[folder.id] }; }}></button>
          </div>
        {/each}
        <div class="row">
          {@render row('plus', 'Another folder', 'Any folder on this computer or an attached drive.')}
          <button class="btn" disabled={busy || !native} onclick={addFolder}>Choose…</button>
        </div>
      </div>
      <p class="foot">{view.os === 'windows' ? 'Files that are open are read through a Windows snapshot, so they’re backed up as they were at that moment.' : 'Caches, system files and apps are skipped.'}</p>
    </div>
    {#if photos && !on[photos.id]}
      <div>
        <div class="group-head"><h2 class="group-title">Left out</h2></div>
        <div class="group">
          <div class="row">
            {@render row('sources', `${photos.name}${photos.size !== null ? ` · ${formatBytes(photos.size)}` : ''}`, 'Your photo library is already protected by Cloud Backup. Adding it here stores it twice and uses more of your plan’s storage.')}
            <button class="btn quiet" onclick={() => { on = { ...on, [photos.id]: true }; }}>Add anyway</button>
          </div>
        </div>
      </div>
    {/if}
  {/if}
{/snippet}

{#snippet scheduleRows()}
  {#if draft}
    <div>
      <div class="group-head"><h2 class="group-title">When to back up</h2></div>
      <div class="group">
        <div class="row">
          {@render row(null, 'Back up', 'Only what changed is sent, usually in minutes.')}
          <div class="seg">
            <button class:on={draft.every === 'hour'} aria-pressed={draft.every === 'hour'} onclick={() => { draft!.every = 'hour'; }}>Every hour</button>
            <button class:on={draft.every === 'day'} aria-pressed={draft.every === 'day'} onclick={() => { draft!.every = 'day'; }}>Every day</button>
          </div>
          {#if draft.every === 'day'}
            <input type="time" step="900" style="width:auto;flex:none" aria-label="Time" value={timeValue(draft.at)} onchange={event => { draft!.at = timeMinutes(event.currentTarget.value, draft!.at); }} />
          {/if}
        </div>
        <div class="row">
          {@render row(null, 'Stop by', 'A long first backup pauses here and picks up the next day.')}
          {#if draft.stopBy !== null}
            <input type="time" step="900" style="width:auto;flex:none" aria-label="Stop time" value={timeValue(draft.stopBy)} onchange={event => { draft!.stopBy = timeMinutes(event.currentTarget.value, draft!.stopBy ?? 420); }} />
          {/if}
          <button class="toggle" class:on={draft.stopBy !== null} role="switch" aria-checked={draft.stopBy !== null} aria-label="Stop by a time" onclick={() => { draft!.stopBy = draft!.stopBy === null ? 420 : null; }}></button>
        </div>
        <div class="row">
          {@render row(null, 'Upload speed limit', 'Leave room for video calls and streaming.')}
          {#if draft.limitMbps !== null}
            <input type="number" min="1" max="10000" aria-label="Mbit/s" style="width:84px;flex:none" bind:value={draft.limitMbps} />
            <span class="muted">Mbit/s</span>
          {/if}
          <button class="toggle" class:on={draft.limitMbps !== null} role="switch" aria-checked={draft.limitMbps !== null} aria-label="Limit upload speed" onclick={() => { draft!.limitMbps = draft!.limitMbps === null ? 20 : null; }}></button>
        </div>
        <div class="row">
          {@render row(null, 'Wait while on battery', 'Back up once this computer is plugged in.')}
          <button class="toggle" class:on={draft.waitOnBattery} role="switch" aria-checked={draft.waitOnBattery} aria-label="Wait while on battery" onclick={() => { draft!.waitOnBattery = !draft!.waitOnBattery; }}></button>
        </div>
        <div class="row">
          {@render row(null, 'Keep earlier versions for', 'Every backup for 90 days, then one a month for a year.')}
          <select style="width:auto;flex:none" aria-label="Keep earlier versions" bind:value={draft.keep}>
            <option value="recommended">Recommended</option><option value="30d">30 days</option><option value="1y">1 year</option><option value="forever">Forever</option>
          </select>
        </div>
      </div>
      <p class="foot">Backups run in the background while Frameleaf is closed. A backup that’s cut short carries on next time.</p>
    </div>
  {/if}
{/snippet}

{#snippet saveRow(done: string)}
  <div class="actions end">
    <span class="muted" role="status">{dirty ? 'You have changes that are not saved yet.' : savedTab === tab ? done : ''}</span>
    <span class="sp"></span>
    {#if dirty}<button class="btn quiet" disabled={busy} onclick={discard}>Discard</button>{/if}
    <button class="btn primary" disabled={busy || !dirty} onclick={save}>Save</button>
  </div>
{/snippet}

{#snippet restoreFiles()}
  <div>
    {#if dates.length > 1}
      <div class="snapshot-strip" aria-label="Recent backup snapshots">
        {#each dates.slice(0, 6) as date (date.key)}
          <button type="button" class="snap-chip" class:on={chosen === date.key} onclick={() => selectSnapshot(date.key)}>
            <b>{when(date.time)}</b>
            <small class="tnum">{formatBytes(date.bytes)}</small>
          </button>
        {/each}
      </div>
    {/if}
    <div class="group">
      <div class="row">
        {@render row('restart', 'As it was on', 'Every backup is a date you can open. Folders show what they held then.')}
        <select style="width:auto;flex:none" aria-label="Backup date" bind:value={chosen} onchange={() => selectSnapshot(chosen)}>
          {#each dates as date (date.key)}<option value={date.key}>{when(date.time)}</option>{/each}
          {#if !dates.length}<option value="">No backups yet</option>{/if}
        </select>
      </div>
    </div>
  </div>
  <div class="path" aria-label="Folder">
    <button type="button" onclick={() => act(() => browse([]))}>{view?.restoring?.taken ?? view?.computer}</button>
    {#each path as name, index (index)}
      <button type="button" class:on={index === path.length - 1} aria-current={index === path.length - 1 ? 'location' : undefined} onclick={() => act(() => browse(path.slice(0, index + 1)))}>{name}</button>
    {/each}
  </div>
  <div class="group">
    {#each items as item (item.name)}
      {@const at = [...path, item.name]}
      {@const id = at.join('/')}
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="row row-selectable" onclick={() => inspectRestoreItem(item, at, id)}>
        <input type="checkbox" checked={id in ticked} aria-label={`Select ${item.name}`} onclick={event => event.stopPropagation()} onchange={event => {
          const next = { ...ticked };
          if ((event.currentTarget as HTMLInputElement).checked) next[id] = at; else delete next[id];
          ticked = next;
        }} />
        {#if item.folder}
          <!-- The whole row opens the folder, not only its arrow. -->
          <button type="button" class="row-open" aria-label={`Open ${item.name}`} disabled={busy} onclick={event => { event.stopPropagation(); void act(() => browse(at)); }}>
            <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
            <span class="l"><b>{item.name}</b></span>
            <Icon name="chevron" size={16} />
          </button>
        {:else}
          <span class="ic" aria-hidden="true"><Icon name="copy" /></span>
          <span class="l"><b>{item.name}</b><small>Changed {when(item.changed)}</small></span>
          <span class="muted tnum">{formatBytes(item.size)}</span>
        {/if}
        <button type="button" class="btn small quiet" aria-label={`Inspect ${item.name}`} onclick={event => { event.stopPropagation(); inspectRestoreItem(item, at, id); }}>Inspect</button>
      </div>
    {:else}
      <div class="row"><span class="l"><small role="status">{busy ? 'Opening…' : dates.length ? 'This folder was empty.' : 'Nothing is backed up yet.'}</small></span></div>
    {/each}
  </div>
  <div class="actions end">
    <span class="muted tnum">{count ? `${count} selected` : 'Nothing selected'}</span>
    {#if count}<button class="btn quiet" onclick={() => { ticked = {}; }}>Clear selection</button>{/if}
    <span class="sp"></span>
    <button class="btn primary" disabled={!count || busy} onclick={() => { where = 'original'; sheet = 'restore'; }}>Restore…</button>
  </div>
{/snippet}

<section class="page" aria-labelledby="cb-title">
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="cb-title" data-tauri-drag-region>Computer backup</h1>
    <span class="pill {pill[0]}"><i aria-hidden="true"></i>{pill[1]}</span>
    <span class="sp" data-tauri-drag-region></span>
  </header>
  {#if !off && !step && !takeover}
    <div class="subbar">
      <!-- svelte-ignore a11y_interactive_supports_focus -->
      <div class="seg" role="tablist" aria-label="Computer backup" onkeydown={tabKey}>
        {#each TABS as [id, label] (id)}
          <button role="tab" data-tab={id} aria-selected={tab === id} aria-controls="cb-panel" tabindex={tab === id ? 0 : -1} class:on={tab === id} onclick={() => choose(id)}>{label}</button>
        {/each}
      </div>
    </div>
  {/if}
  <div class="body" id="cb-panel" role={!off && !step && !takeover ? 'tabpanel' : undefined} aria-label={!off && !step && !takeover ? TABS.find(([id]) => id === tab)?.[1] : undefined}>
    <AppBanners />
    {#if failure}<div class="inline-msg error" role="alert"><p><ErrorText text={failure} /></p><span class="sp"></span><button class="btn small quiet" onclick={() => { failure = ''; }}>Dismiss</button></div>{/if}
    {#if notice}<div class="inline-msg" role="status"><p>{notice}</p><span class="sp"></span><button class="btn small quiet" onclick={() => { notice = ''; }}>Dismiss</button></div>{/if}
    {#if !view}
      <div class="group"><div class="empty" role="status"><span class="spin" aria-hidden="true"></span> Checking Computer backup…</div></div>
    {:else if step}
      <div class="path" aria-label="Set-up steps">
        {#each STEPS as label, index (label)}<span class:on={index + 1 === step}>{index + 1 < step ? '✓ ' : `${index + 1}. `}{label}</span>{/each}
      </div>
      {#if step === 1}
        <div>
          <div class="group">
            <div class="row">
              {#if view.connecting}
                {@render row('open', 'Finish in your browser', `Frameleaf Cloud opened in your browser. Sign in and approve this computer. Check the code matches: ${view.connecting}`)}
                <span class="pill wait"><i aria-hidden="true"></i>Waiting…</span>
                <button class="btn quiet" onclick={() => act(() => invoke('computer_backup_connect_again'))}>Open again</button>
              {:else if view.connected}
                {@render row('check', 'Connected to Frameleaf Cloud', `“${view.computer}” backs up to your Frameleaf account as its own computer.`)}
              {:else}
                {@render row('cloud', 'Connect to Frameleaf Cloud', `Sign in to your Frameleaf account in your browser to add “${view.computer}”. The app never sees your Cloud password.`)}
                <button class="btn primary" disabled={busy || !native} onclick={() => act(() => invoke('computer_backup_connect'))}>Continue in browser…</button>
              {/if}
            </div>
          </div>
          <p class="foot">This computer gets its own connection to Frameleaf Cloud. Backups keep running when Frameleaf is closed or the server is off.</p>
        </div>
      {:else if step === 2}
        {@render folderList()}
      {:else if step === 3}
        <div>
          <div class="group-head"><h2 class="group-title">Your recovery key</h2></div>
          <div class="group">
            <div class="row">
              <span class="ic" aria-hidden="true"><Icon name="key" /></span>
              <span class="l"><b class="keycode">{key || '…'}</b><small>Made on this computer and kept in its secure credential store.</small></span>
              <button class="btn quiet" disabled={!key} onclick={() => copy(key)}><Icon name={copied ? 'check' : 'copy'} />{copied ? 'Copied' : 'Copy'}</button>
              <button class="btn" disabled={!key || busy} onclick={() => act(() => invoke('computer_backup_download_kit'))}>Download recovery kit…</button>
            </div>
            <div class="row"><label class="check"><input type="checkbox" bind:checked={saved} />I’ve saved my recovery key somewhere other than this computer</label></div>
          </div>
          <p class="foot">Keep it away from this computer: printed, or in a password manager. Without it nobody, including Frameleaf, can open your backups.</p>
        </div>
      {:else}
        {@render scheduleRows()}
      {/if}
      <div class="actions end">
        <button class="btn quiet" disabled={busy} onclick={back}>{step === 1 ? 'Cancel' : 'Back'}</button>
        <button class="btn primary" disabled={busy || (step === 1 && !!view.connecting) || (step === 3 && (!saved || !key))} onclick={next}>{step === 4 ? 'Start first backup' : 'Continue'}</button>
      </div>
    {:else if takeover && byFile}
      {@render restoreFiles()}
      <div class="actions end"><button class="btn quiet" disabled={busy} onclick={() => { byFile = false; notice = ''; }}>Back</button></div>
    {:else if takeover}
      <ComputerBackupTakeover {view} {native} {busy} {failure} bind:done={brought} bind:line={broughtLine} {act} {load}
        onclose={() => { takeover = false; }} ondisconnect={() => { sheet = 'disconnect'; }}
        onfiles={async () => { await openRestore(); if (!failure) byFile = true; }}
        onschedule={() => { draft = { ...view!.schedule }; step = 4; }} />
    {:else if off}
      <div>
        <div class="group">
          <div class="row">
            {@render row('cloud', 'Back up this computer to Frameleaf Cloud', 'Your documents, desktop and downloads, kept safe and restorable by date. Bring back one file, a folder or everything.')}
            {#if status === 'noplan'}
              <button class="btn primary" disabled={!native} onclick={() => act(() => invoke('computer_backup_open_plans'))}>See Cloud plans…</button>
            {:else}
              <button class="btn primary" disabled={!native || busy} onclick={begin}>Set up Computer backup…</button>
            {/if}
          </div>
          <div class="row">{@render row('restart', 'Restore from a backup you already have', 'Bring another computer’s folders here, then carry on its backups.')}<button class="btn" disabled={!native || busy} onclick={bring}>Restore…</button></div>
        </div>
        <p class="foot">Encrypted on this computer before it leaves. File names and contents open only with your recovery key; Frameleaf never receives it.</p>
      </div>
      <div>
        <div class="group-head"><h2 class="group-title">What you need</h2></div>
        <div class="group">
          <div class="tile">
            <div><span>Frameleaf Cloud plan</span><b class={status === 'noplan' ? 'bad' : 'good'}>{status === 'noplan' ? 'Not on this account' : 'Included'}</b><small>{status === 'noplan' ? 'Computer backup comes with a Cloud plan' : 'No Server licence needed'}</small></div>
            <div><span>Storage</span><b>Shared with your plan</b><small>{view.usage ? `${formatBytes(view.usage[1])} of ${formatBytes(view.usage[2])} used` : 'Counted with your photos’ Cloud Backup'}</small></div>
            <div><span>Your photo library</span><b>Left out</b><small>Cloud Backup already protects it</small></div>
          </div>
        </div>
      </div>
    {:else if tab === 'folders'}
      {@render folderList()}
      {@render saveRow('Saved. The next backup uses these folders.')}
    {:else if tab === 'schedule'}
      {@render scheduleRows()}
      {@render saveRow('Saved.')}
    {:else if tab === 'restore'}
      {@render restoreFiles()}
    {:else if tab === 'key'}
      <div>
        <div class="group-head"><h2 class="group-title">Recovery key</h2></div>
        <div class="group">
          <div class="row"><span class="ic" aria-hidden="true"><Icon name="key" /></span><span class="l"><b class:keycode={!!shown}>{shown || 'Kept on this computer only'}</b><small>In {credentialStore(view.os)}.{view.keySavedAt ? ` You confirmed saving it ${when(view.keySavedAt)}.` : ''} Frameleaf never receives it.</small></span></div>
          <div class="row">{@render row('copy', 'Recovery kit', 'A printable page with the key and how to restore.')}<button class="btn" disabled={busy} onclick={() => act(() => invoke('computer_backup_download_kit'))}>Download…</button></div>
          <div class="row">
            {@render row('lock', 'Show the recovery key', `${ownerCheck(view.os)} to see it.`)}
            {#if shown}<div class="actions"><button class="btn quiet" onclick={() => copy(shown)}><Icon name={copied ? 'check' : 'copy'} />{copied ? 'Copied' : 'Copy'}</button><button class="btn quiet" onclick={clearShown}>Hide</button></div>{:else}<button class="btn" disabled={busy} onclick={showKey}>Show…</button>{/if}
          </div>
          <div class="row">
            {@render row('cloud', 'Keep a locked copy in Frameleaf Cloud', view.lockedCopy ? 'On. Locked with your passphrase before it leaves this computer. Frameleaf can’t open it.' : 'Off. If you turn it on, the key is locked with a passphrase only you know before it leaves this computer.')}
            <button class="toggle" class:on={view.lockedCopy} role="switch" aria-checked={view.lockedCopy} aria-label="Keep a locked copy in Frameleaf Cloud" disabled={busy} onclick={lockedCopy}></button>
          </div>
        </div>
        <p class="foot">The only way to open your backups on another computer.</p>
      </div>
    {:else if tab === 'settings'}
      {#if view.purge}
        <div class="inline-msg error" role="status">
          <p>This computer’s backups are deleted and stay restorable for 30 more days, until {until(view.purge)}.</p>
          <span class="sp"></span>
          <button class="btn small" disabled={busy} onclick={() => act(() => invoke('computer_backup_keep'))}>Keep my backups</button>
        </div>
      {/if}
      <div>
        <div class="group-head"><h2 class="group-title">This computer</h2></div>
        <div class="group">
          <div class="row">{@render row('computer', view.computer, 'Backs up to your Frameleaf account as its own computer.')}<span class="pill ok"><i aria-hidden="true"></i>Connected</span></div>
          <div class="row">{@render row(null, 'Disconnect', 'Stops backups and removes this computer from your account. What’s stored is kept, read-only, for 30 days.')}<button class="btn" disabled={busy} onclick={() => { sheet = 'disconnect'; }}>Disconnect…</button></div>
          <div class="row">{@render row(null, 'Delete this computer’s backups', 'Backups stop. What’s stored stays restorable for 30 days, then is deleted for good. Your photos’ Cloud Backup isn’t affected.')}<button class="btn danger" disabled={busy || !!view.purge} onclick={() => { sheet = 'delete'; }}>Delete backups…</button></div>
        </div>
      </div>
    {:else}
      {#if status === 'warning'}
        <div class="inline-msg error" role="alert">
          {#if view.problem === 'computer_backup_partial'}
            <div style="flex:1;display:grid;gap:8px">
              {#each partialFolders(view) as folder (folder.name)}
                <p>{partialLine[folder.why][0]}<b>{folder.name}</b>{partialLine[folder.why][1]}</p>
              {/each}
            </div>
          {:else}
            <p>The last backup didn’t finish: <ErrorText text={explainError(view.problem)} /> The next backup carries on from where it got to. {retryLine(view.schedule, view.lastAttempt, view.retryAt) ?? ''}</p>
          {/if}
          <span class="sp"></span>
          <button class="btn small" disabled={busy} onclick={() => act(() => invoke('computer_backup_run_now'))}>Back up now</button>
        </div>
      {/if}
      {#if status === 'offline'}<div class="inline-msg" role="status"><p>This computer is offline. Backups carry on when it’s connected again.</p></div>{/if}
      {#if view.os === 'mac' && !view.fullDiskAccess}{@render fullDiskAccess()}{/if}
      <div>
        <div class="group">
          {#if view.running}
            {@const p = progress(view.running)}
            <div class="row top">
              {@render row('cloud', `Backing up · ${p.percent}%`, `${formatBytes(view.running.bytes)} of ${formatBytes(view.running.totalBytes)} · ${p.left}`)}
              <button class="btn" disabled={busy} onclick={() => act(() => invoke('computer_backup_stop'))}><Icon name="stop" />Stop</button>
            </div>
            <div class="row">
              <span class="progress" role="progressbar" aria-valuenow={p.percent} aria-valuemin="0" aria-valuemax="100" aria-label="Backup progress" style="flex:1"><span style="width:{p.percent}%"></span></span>
            </div>
          {:else}
            <div class="row">
              {@render row('check', view.lastSuccess ? `Last backup ${when(view.lastSuccess)}` : 'No backup yet', `${formatBytes(totals.bytes)} protected in ${totals.count} folders · next backup ${nextBackup(view.schedule, view.lastAttempt, view.retryAt)}`)}
              <button class="btn" disabled={busy || status === 'offline'} onclick={() => act(() => invoke('computer_backup_run_now'))}>Back up now</button>
            </div>
          {/if}
          <div class="tile">
            <div><span>Protected</span><b>{formatBytes(totals.bytes)}</b><small>{totals.files.toLocaleString()} files</small></div>
            <div><span>This computer in Cloud</span><b>{view.usage ? formatBytes(view.usage[0]) : '—'}</b><small>after removing repeats</small></div>
            <div><span>Plan storage</span><b>{view.usage ? `${formatBytes(view.usage[1])} of ${formatBytes(view.usage[2])}` : '—'}</b><small>shared with your photos’ Cloud Backup</small></div>
          </div>
        </div>
      </div>
      <div>
        <div class="group-head"><h2 class="group-title">Folders</h2></div>
        <div class="group">
          {#each view.folders.filter(folder => folder.on) as folder (folder.id)}
            <div class="row">{@render row('folder', folder.name, folder.files !== null ? `${folder.files.toLocaleString()} files` : shownPath(folder.path, view.os))}<span class="muted">{folder.size !== null ? formatBytes(folder.size) : ''}</span></div>
          {/each}
          <div class="row"><span class="sp"></span><button class="btn quiet" onclick={() => show('folders')}>Change folders…</button></div>
        </div>
      </div>
      {#if view.runs.length}
        <div>
          <div class="group-head"><h2 class="group-title">Recent</h2></div>
          <div class="group">
            {#each view.runs.slice(0, 6) as run, i (`${run.at}:${run.kind}:${i}`)}
              {@const line = runRow(run, code => explainError(code))}
              <div class="row">{@render row(null, line.title, line.detail)}<span class="pill {line.tone}"><i aria-hidden="true"></i>{line.label}</span></div>
            {/each}
          </div>
        </div>
      {/if}
    {/if}
  </div>
</section>

{#if sheet && view}
  <Sheet title={sheetTitle} {busy} error={failure} onclose={closeSheet} onsubmit={confirmSheet}>
    {#if sheet === 'restore'}
      <label class="check"><input type="radio" name="where" checked={where === 'original'} onchange={() => { where = 'original'; }} />Back where they were. A file already there is kept and renamed with today’s date.</label>
      <label class="check"><input type="radio" name="where" checked={where === 'other'} onchange={() => { where = 'other'; }} />Into another folder. Your folders aren’t touched.</label>
      <p class="muted">Nothing is deleted, and your backups aren’t changed.</p>
    {:else if sheet === 'delete'}
      <p>Backups stop now. What’s stored stays restorable for 30 days; until then, Keep my backups calls it off. After that it’s deleted for good. {ownerCheck(view.os)} to continue.</p>
    {:else if sheet === 'passphrase'}
      <p>The recovery key is locked with this passphrase on this computer before it’s sent. Frameleaf can’t open it, and can’t recover the passphrase.</p>
      <label for="cb-passphrase">Passphrase</label>
      <input id="cb-passphrase" type={passphraseShown ? 'text' : 'password'} minlength="12" autocomplete="new-password" spellcheck="false" bind:value={passphrase} />
      <label for="cb-passphrase-again">Type it again</label>
      <input id="cb-passphrase-again" type={passphraseShown ? 'text' : 'password'} minlength="12" autocomplete="new-password" spellcheck="false" bind:value={passphraseAgain} />
      <label class="check"><input type="checkbox" bind:checked={passphraseShown} />Show the passphrase</label>
      <p class="muted" role="status">{passphrase.length < 12 ? 'At least 12 characters.' : passphrase !== passphraseAgain ? 'Both must match.' : 'They match.'}</p>
    {:else if sheet === 'unsaved'}
      <p>{tab === 'folders' ? 'You changed which folders are backed up.' : 'You changed the schedule.'} Save the changes, or discard them.</p>
    {:else if view?.restoring?.taken && !view.restoring.opened}
      <p>Frameleaf forgets “{view.restoring.taken}” on this computer. Its backups stay in your Frameleaf account, untouched.</p>
    {:else}
      <p>Backups stop and this computer is removed from your Frameleaf account. What’s stored is kept, read-only, for 30 days, and Frameleaf emails you before deleting it.</p>
    {/if}
    {#snippet actions()}
      {#if sheet === 'unsaved'}
        <button class="btn" type="button" disabled={busy} onclick={() => { sheet = null; nextTab = null; }}>Keep editing</button>
        <button class="btn" type="button" disabled={busy} onclick={() => { discard(); sheet = null; if (nextTab) show(nextTab); nextTab = null; }}>Discard</button>
      {:else}
        <button class="btn" type="button" disabled={busy} onclick={closeSheet}>Cancel</button>
      {/if}
      <button class="btn {sheet === 'restore' || sheet === 'passphrase' || sheet === 'unsaved' ? 'primary' : 'danger'}" type="submit" disabled={busy || (sheet === 'passphrase' && (passphrase.length < 12 || passphrase !== passphraseAgain))}>
        {sheet === 'unsaved' ? 'Save' : sheet === 'restore' ? `Restore ${count} item${count === 1 ? '' : 's'}` : sheet === 'delete' ? 'Delete backups' : sheet === 'passphrase' ? 'Turn on' : 'Disconnect'}
      </button>
    {/snippet}
  </Sheet>
{/if}
