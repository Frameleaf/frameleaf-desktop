<script lang="ts">
  // FL-1926: Folders to back up, per the approved FL-800 mock. Every watched folder with its own
  // status; the backend (folder_watch.rs) watches, uploads and works out each status.
  import ErrorText from './ErrorText.svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { onMount, untrack } from 'svelte';
  import AppBanners from './AppBanners.svelte';
  import Icon from './Icon.svelte';
  import Sheet from './Sheet.svelte';
  import { studio } from './studio/store.svelte';
  import PhotoImportDestination from './PhotoImportDestination.svelte';
  import type { AlbumDestination } from './import-destination';
  import { formatBytes, platformFromUserAgent } from './ui-state';
  import { explainError } from './errors';
  import { destination as whereTo, folderIcon, folderRow, formatEta, formatPauseRemaining, pagePill, serverBanner, type Fix, type WatchedFolder } from './folder-watch';

  type Inventory = { selectionId: string; path: string; photos: number; logicalBytes: number; truncated: boolean };
  type Options = { metered: boolean; hideStatusIcon: boolean; battery: boolean; openAtLogin: boolean };
  const native = isTauri();
  const windows = platformFromUserAgent(navigator.userAgent) !== 'mac';
  let folders = $state<WatchedFolder[]>([]);
  let options = $state<Options>({ metered: false, hideStatusIcon: false, battery: true, openAtLogin: true });
  let busy = $state(false);
  let message = $state('');
  let sheet = $state<'add' | 'changes' | null>(null);
  let chosen = $state<Inventory | null>(null);
  let albumMode = $state(false);
  let album = $state<AlbumDestination | null>(null);
  let creatingAlbum = $state(false);
  let removing = $state<WatchedFolder | null>(null);
  let nowSecs = $state(Math.floor(Date.now() / 1000));
  let alive = true;

  function setFolders(next: WatchedFolder[]) {
    nowSecs = Math.floor(Date.now() / 1000);
    folders = next;
  }

  const errors: Record<string, string> = {
    source_watch_local_required: 'Choose a folder on this computer or a connected drive. Folders kept only in the cloud can be copied from Photo sources.',
  };
  const explain = (error: unknown) => errors[String(error)] ?? explainError(error, 'That didn’t work. Check the connection to your server and try again.');

  async function run<T>(work: () => Promise<T>): Promise<T | undefined> {
    busy = true; message = '';
    try { return await work(); }
    catch (error) { if (alive) message = explain(error); }
    finally { busy = false; }
  }
  onMount(() => {
    let unlisten: UnlistenFn | undefined;
    if (native) void (async () => {
      try {
        unlisten = await listen<WatchedFolder[]>('folder-watch', event => { if (alive) setFolders(event.payload); });
        if (!alive) { unlisten(); return; }
      } catch { /* ignore */ }
      await run(async () => {
        const [list, opts] = await Promise.all([invoke<WatchedFolder[]>('watched_folders'), invoke<Options>('folder_options')]);
        setFolders(list);
        options = opts;
      });
    })();
    const tick = setInterval(() => {
      if (alive) nowSecs = Math.floor(Date.now() / 1000);
    }, 30_000);
    return () => { alive = false; clearInterval(tick); unlisten?.(); };
  });

  async function choose() {
    const picked = await run(() => invoke<Inventory | null>('choose_photo_folder', { oneDrive: null, camera: null }));
    if (picked) chosen = picked;
  }
  function openAdd() { chosen = null; albumMode = false; album = null; creatingAlbum = false; sheet = 'add'; void choose(); }
  async function add() {
    if (creatingAlbum || !chosen || (albumMode && !album)) return;
    const list = await run(() => invoke<WatchedFolder[]>('add_watched_folder', { selectionId: chosen!.selectionId, album: albumMode ? album : null }));
    if (list) { setFolders(list); sheet = null; chosen = null; }
  }
  async function control(folder: WatchedFolder, action: 'pause' | 'resume') {
    const list = await run(() => invoke<WatchedFolder[]>('control_watched_folder', { slot: folder.slot, action }));
    if (list) setFolders(list);
  }
  async function fix(folder: WatchedFolder, how: Fix) {
    if (how.action === 'resume') return control(folder, 'resume');
    await run(() => invoke('show_watched_folder', { slot: folder.slot, access: how.action === 'access' }));
  }
  async function all(action: 'pause' | 'resume' | 'try') {
    const list = await run(() => invoke<WatchedFolder[]>('control_all_folders', { action }));
    if (list) setFolders(list);
  }
  async function remove() {
    const folder = removing;
    removing = null;
    if (!folder) return;
    const confirmed = await run(() => invoke<boolean>('remove_watched_folder', { slot: folder.slot }));
    if (confirmed === undefined) return;
    folders = folders.filter(item => item.slot !== folder.slot);
    message = confirmed ? `“${folder.name}” is no longer backed up. Everything already in your library stays.` : `“${folder.name}” is no longer backed up here. Your server couldn’t be told yet; it’s told when it’s back.`;
  }
  async function setOption(name: keyof Options, value: boolean) {
    const next = { ...options, [name]: value };
    const saved = await run(() => invoke<Options>('set_folder_options', { value: next }));
    if (saved) options = saved;
  }

  const pill = $derived(pagePill(folders));
  const allPaused = $derived(folders.length > 0 && folders.every(folder => folder.status === 'paused'));
  function inspectFolder(folder: WatchedFolder, open = true) {
    const row = folderRow(folder, nowSecs);
    const slot = folder.slot;
    const eta = folder.status === 'uploading' ? (folder.etaText || formatEta(folder.etaSeconds)) : null;
    const resumeIn = folder.status === 'paused' && typeof folder.pausedUntil === 'number' && folder.pausedUntil > nowSecs
      ? formatPauseRemaining(folder.pausedUntil - nowSecs)
      : null;
    const facts: { label: string; value: string; tone?: 'ok' | 'ai' | 'warn' | 'bad' | 'muted' }[] = [
      { label: 'Status', value: row.pill, tone: row.tone === 'ok' ? 'ok' : row.tone === 'bad' ? 'warn' : 'muted' },
      { label: 'Destination', value: whereTo(folder) },
    ];
    if (eta) facts.push({ label: 'Time left', value: eta });
    if (resumeIn) facts.push({ label: 'Resumes in', value: resumeIn });
    studio.inspect({
      id: `watched-folder-${slot}`,
      eyebrow: 'Watched folder',
      title: folder.name,
      subtitle: row.line,
      tone: row.tone === 'bad' ? 'warn' : 'accent',
      facts,
      path: folder.path,
      note: 'Frameleaf reads this folder where it is. Deleting or moving files here never removes them from your library.',
      actions: folder.status === 'paused'
        ? [{ label: 'Resume', primary: true, run: () => { const current = folders.find(item => item.slot === slot); if (current) void control(current, 'resume'); else studio.clearInspector(); } }]
        : folder.status !== 'needs-you'
          ? [{ label: 'Pause', run: () => { const current = folders.find(item => item.slot === slot); if (current) void control(current, 'pause'); else studio.clearInspector(); } }]
          : undefined,
    }, open);
  }
  $effect(() => {
    const list = folders;
    const currentId = untrack(() => studio.inspector?.id ?? null);
    if (!currentId || !currentId.startsWith('watched-folder-')) return;
    const slot = currentId.slice('watched-folder-'.length);
    const live = list.find(item => item.slot === slot);
    if (live) inspectFolder(live, false);
    else studio.clearInspector();
  });
</script>

<section class="page" aria-labelledby="folders-heading" aria-busy={busy}>
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="folders-heading" data-tauri-drag-region>Folders to back up</h1>
    <span class="pill {pill[0]}" role="status"><i aria-hidden="true"></i>{pill[1]}</span>
    {#if busy}<span class="spin" role="status" aria-label="Working…"></span>{/if}
    <span class="sp" data-tauri-drag-region></span>
    {#if folders.length}
      {#if allPaused}<button class="btn" disabled={busy} onclick={() => all('resume')}><Icon name="play" />Resume All</button>
      {:else}<button class="btn" disabled={busy} onclick={() => all('pause')}><Icon name="pause" />Pause All</button>{/if}
    {/if}
    <button class="btn primary" disabled={busy || !native} onclick={openAdd}><Icon name="plus" />Add Folder…</button>
  </header>
  <div class="body">
    <AppBanners />
    {#if message}<div class="inline-msg" role="status"><p><ErrorText text={message} /></p><button class="btn small quiet" onclick={() => { message = ''; }}>Dismiss</button></div>{/if}
    {#if serverBanner(folders)}
      <div class="inline-msg" role="status">
        <p>Frameleaf can’t reach your server. It keeps noting new photos and videos in your folders and uploads them when your server is back.</p>
        <button class="btn small" disabled={busy} onclick={() => all('try')}>Try Now</button>
      </div>
    {/if}
    {#if !folders.length}
      <div>
        <div class="group">
          <div class="row">
            <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
            <span class="l"><b>Choose a folder to back up</b><small>Every photo and video in it goes to your library, now and whenever new ones arrive. Good places to start: Pictures, a camera card’s import folder or an external drive.</small></span>
            <button class="btn primary" disabled={busy || !native} onclick={openAdd}>Add Folder…</button>
          </div>
        </div>
        <p class="foot">Frameleaf reads your folders where they are. Nothing on this computer is moved, renamed or deleted.</p>
      </div>
    {:else}
      <div>
        <div class="group-head"><h2 class="group-title">Folders</h2></div>
        <div class="folder-grid">
          {#each folders as folder (folder.slot)}
            {@const row = folderRow(folder, nowSecs)}
            <div class="folder-card" aria-label={folder.name}>
              <button type="button" class="row-open folder-card-top" onclick={() => inspectFolder(folder)}>
                <span class="ic" class:bad={row.tone === 'bad'} aria-hidden="true"><Icon name={folderIcon(folder.path)} /></span>
                <span class="folder-card-body">
                  <b>{folder.name}</b>
                  <small>{folder.path} · {whereTo(folder)}</small>
                  <small class:danger-text={row.tone === 'bad'}>{row.line}</small>
                </span>
              </button>
              {#if row.progress}
                <span class="row-progress" style="margin-top:0;max-width:none;">
                  <span class="progress" role="progressbar" aria-valuenow={row.progress.percent} aria-valuemin="0" aria-valuemax="100" aria-label="Uploaded"><span style="width:{row.progress.percent}%"></span></span>
                  <small class="muted">{row.progress.left}</small>
                </span>
              {/if}
              <div class="folder-card-foot">
                <span class="pill {row.tone}"><i aria-hidden="true"></i>{row.pill}</span>
                <span class="actions">
                  {#if row.fix}<button class="btn small" disabled={busy} onclick={() => fix(folder, row.fix!)}>{row.fix.label}</button>{/if}
                  {#if folder.status === 'paused'}<button class="btn small primary" disabled={busy} onclick={() => control(folder, 'resume')}>Resume</button>
                  {:else if folder.status !== 'needs-you'}<button class="btn small" disabled={busy} onclick={() => control(folder, 'pause')}>Pause</button>{/if}
                  <button class="btn small quiet" disabled={busy} onclick={() => { removing = folder; }}>Remove…</button>
                </span>
              </div>
            </div>
          {/each}
        </div>
        <p class="foot">Frameleaf reads your folders where they are. Nothing on this computer is moved, renamed or deleted.</p>
      </div>
    {/if}
    <div>
      <div class="group-head"><h2 class="group-title">When files change on this computer</h2></div>
      <div class="group">
        <div class="row"><span class="ic" aria-hidden="true"><Icon name="trash" /></span><span class="l"><b>Deleted from a folder</b><small>Stays in your library. Frameleaf never removes a photo because it left this computer.</small></span></div>
        <div class="row"><span class="ic" aria-hidden="true"><Icon name="copy" /></span><span class="l"><b>Moved or renamed</b><small>Stays in your library once. Moved into another folder you back up, it isn’t uploaded twice.</small></span></div>
        <div class="row"><span class="ic" aria-hidden="true"><Icon name="refresh" /></span><span class="l"><b>Edited in another app</b><small>The edited file is backed up as well. The one already in your library stays as it was.</small></span></div>
      </div>
      <p class="foot">Deleting never travels between this computer and your library, in either direction. <button class="btn quiet small" onclick={() => { sheet = 'changes'; }}>What this means…</button></p>
    </div>
    <div>
      <div class="group-head"><h2 class="group-title">Options</h2></div>
      <div class="group">
        <div class="row">
          <span class="l"><b>Upload on battery</b><small>Pauses below 20% so your laptop lasts.</small></span>
          <button class="toggle" role="switch" aria-checked={options.battery} aria-label="Upload on battery" disabled={busy || !native} onclick={() => setOption('battery', !options.battery)}></button>
        </div>
        <div class="row">
          <span class="l"><b>Upload on a metered connection</b><small>Off: a phone hotspot or capped Wi-Fi waits until you’re on a regular connection.</small></span>
          <button class="toggle" role="switch" aria-checked={options.metered} aria-label="Upload on a metered connection" disabled={busy || !native} onclick={() => setOption('metered', !options.metered)}></button>
        </div>
        <div class="row">
          <span class="l"><b>{windows ? 'Show Frameleaf in the system tray' : 'Show Frameleaf in the menu bar'}</b><small>See what’s backing up and pause it without opening this window.</small></span>
          <button class="toggle" role="switch" aria-checked={!options.hideStatusIcon} aria-label="Show status icon" disabled={busy || !native} onclick={() => setOption('hideStatusIcon', !options.hideStatusIcon)}></button>
        </div>
        <div class="row">
          <span class="l"><b>Open at login</b><small>Keeps watching after a restart.</small></span>
          <button class="toggle" role="switch" aria-checked={options.openAtLogin} aria-label="Open at login" disabled={busy || !native} onclick={() => setOption('openAtLogin', !options.openAtLogin)}></button>
        </div>
      </div>
    </div>
  </div>
</section>

{#if sheet === 'add'}
  <Sheet title="Add a folder to back up" wide busy={busy || creatingAlbum} error={message} onclose={() => { if (!creatingAlbum) sheet = null; }} onsubmit={add}>
    <label for="fw-folder">Folder</label>
    <div class="with-button">
      <input id="fw-folder" readonly value={chosen?.path ?? ''} placeholder="No folder chosen" />
      <button class="btn" type="button" disabled={busy || creatingAlbum} onclick={choose}>Choose…</button>
    </div>
    {#if chosen}<p class="muted">{chosen.photos.toLocaleString('en-US')} {chosen.photos === 1 ? 'photo or video' : 'photos and videos'}{chosen.truncated ? ' or more' : ''} · {formatBytes(chosen.logicalBytes)} · subfolders included</p>{/if}
    <PhotoImportDestination checkbox allowCreate bind:albumMode bind:destination={album} bind:creating={creatingAlbum} disabled={busy} />
    <p>Everything in this folder is backed up now, then each new photo or video as it arrives. Deleting or moving a file here never removes it from your library.</p>
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy || creatingAlbum} onclick={() => { sheet = null; }}>Cancel</button>
      <button class="btn primary" type="submit" disabled={busy || creatingAlbum || !chosen || (albumMode && !album)}>Back Up This Folder</button>
    {/snippet}
  </Sheet>
{:else if sheet === 'changes'}
  <Sheet title="Deleting never travels" onclose={() => { sheet = null; }} onsubmit={() => { sheet = null; }}>
    <p>Frameleaf only ever adds. If you delete a photo from a folder on this computer, it stays in your library. If you delete one from your library, the file on this computer stays where it is.</p>
    <p>To remove a photo everywhere, delete it in your library and in the folder yourself. That way a full disk, a cleanup app or a disconnected drive can never cost you a photo.</p>
    {#snippet actions()}<button class="btn primary" type="submit">OK</button>{/snippet}
  </Sheet>
{/if}
{#if removing}
  <Sheet title={`Stop backing up “${removing.name}”?`} kind="warning" {busy} onclose={() => { removing = null; }} onsubmit={remove}>
    <p>New photos in this folder are no longer backed up. Nothing in your library changes, and nothing in the folder is touched.</p>
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { removing = null; }}>Cancel</button>
      <button class="btn danger" type="submit" disabled={busy}>Remove</button>
    {/snippet}
  </Sheet>
{/if}

<style>
  .with-button { display: flex; gap: 8px; align-items: flex-start; }
  .with-button input { flex: 1; }
</style>
