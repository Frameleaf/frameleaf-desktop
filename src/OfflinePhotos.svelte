<script module lang="ts">
  // The other offline album codes take the shared copy in errors.ts; this window names what signing in is for.
  const errorMessages: Record<string, string> = {
    sign_in_required: 'Sign in to Frameleaf to open offline albums.',
    // Each approved library has its own offline storage, which this window can clear.
    offline_album_storage_unavailable: 'Frameleaf could not open this Library’s offline storage. You can clear it here and keep the albums again from Photos.',
  };
</script>

<script lang="ts">
  import ErrorText from './ErrorText.svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import Sheet from './Sheet.svelte';
  import { formatBytes, offlineExpiry } from './ui-state';
  import { explainError } from './errors';

  type Media = { id: string; name: string; mime: string };
  type Album = { id: string; name: string; bytes: number; expiresAt: number; items: Media[] };
  type Progress = { done: number; total: number; error: string | null };
  type Status = { busy: boolean; albums: Album[]; progress: Progress | null };

  let albums = $state<Album[]>([]);
  let progress = $state<Progress | null>(null);
  let albumId = $state('');
  let selected = $state<Media | null>(null);
  let mediaUrl = $state('');
  let loading = $state(false);
  let busy = $state(false);
  let message = $state('');
  let refreshSaid = '';
  let hidden = $state(typeof document !== 'undefined' && document.hidden);
  let alive = true;
  let lastRefreshAt = 0;
  let generation = 0;
  // Removing copies is confirmed first: one album, or (`'all'`) everything kept offline for this Library.
  let confirming = $state<Album | 'all' | null>(null);
  let now = $state(Date.now());
  const album = $derived(albums.find(({ id }) => id === albumId));
  const downloading = $derived(!!progress && !progress.error);
  const explain = (error: unknown) => errorMessages[String(error)] ?? explainError(error, 'Frameleaf could not verify or open this offline album.');

  function closeMedia() {
    generation += 1;
    if (mediaUrl) void invoke('offline_album_close_media', { grant: mediaUrl.split('/').at(-1) }).catch(() => {});
    mediaUrl = '';
    selected = null;
  }

  function pruneExpired() {
    const nowMs = Date.now();
    now = nowMs;
    const live = albums.filter(({ expiresAt }) => expiresAt * 1000 > nowMs);
    if (live.length !== albums.length) albums = live;
    if (albumId && !live.some(({ id }) => id === albumId)) {
      albumId = '';
      closeMedia();
    }
  }

  function applyStatus(value: Status) {
    lastRefreshAt = Date.now();
    now = lastRefreshAt;
    if (value.busy) { if (value.progress) progress = value.progress; return; }
    progress = value.progress;
    albums = value.albums;
    if (albumId && !albums.some(({ id }) => id === albumId)) {
      albumId = '';
      closeMedia();
    }
    // A refresh replaces only what a refresh said: a save or preview error stays until the next action.
    const said = progress?.error ? explain(progress.error) : '';
    if (said || message === refreshSaid) message = said;
    refreshSaid = said;
  }

  async function refresh(resetMedia = false) {
    if (resetMedia) closeMedia();
    if (!alive || loading || busy) return;
    loading = true;
    try {
      const value = await invoke<Status>('offline_album_status');
      if (alive) applyStatus(value);
    } catch (error) {
      if (alive) {
        albums = [];
        closeMedia();
        message = refreshSaid = explain(error);
      }
    } finally {
      loading = false;
    }
  }

  // Schedule a single wake-up for the nearest album expiration instead of polling every second.
  $effect(() => {
    if (!albums.length) return;
    let earliest = Infinity;
    for (const item of albums) {
      const ms = item.expiresAt * 1000;
      if (ms < earliest) earliest = ms;
    }
    if (!Number.isFinite(earliest)) return;
    const delay = Math.min(86_400_000, Math.max(0, earliest - Date.now() + 50));
    const timer = setTimeout(() => { pruneExpired(); }, delay);
    return () => clearTimeout(timer);
  });

  // Gate polling on visibility: 1s while downloading, 30s when idle, stopped when hidden.
  $effect(() => {
    if (hidden) return;
    const interval = downloading ? 1000 : 30_000;
    const timer = setInterval(() => {
      if (document.hidden) return;
      if (!downloading) now = Date.now();
      void refresh();
    }, interval);
    return () => clearInterval(timer);
  });

  onMount(() => {
    let unlisten: UnlistenFn | undefined;
    const reconnect = () => { void refresh(true); };
    const focus = () => {
      if (document.hidden) return;
      now = Date.now();
      if (Date.now() - lastRefreshAt >= 15_000) void refresh();
    };
    const onVisibility = () => {
      hidden = document.hidden;
      if (!hidden) {
        pruneExpired();
        if (Date.now() - lastRefreshAt >= 15_000) void refresh();
      }
    };
    void listen<Status | null>('offline-album-status', event => {
      if (!alive) return;
      const payload = event.payload;
      if (payload && typeof payload === 'object' && payload.busy) {
        if (payload.progress) progress = payload.progress;
      } else if (payload && typeof payload === 'object' && Array.isArray(payload.albums) && payload.albums.length > 0) {
        applyStatus(payload);
      } else {
        void refresh();
      }
    }).then(stop => { if (alive) unlisten = stop; else stop(); }).catch(() => {});
    window.addEventListener('online', reconnect);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', onVisibility);
    void refresh();
    return () => {
      alive = false;
      unlisten?.();
      window.removeEventListener('online', reconnect);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', onVisibility);
      closeMedia();
    };
  });

  async function open(item: Media) {
    if (!album || busy) return;
    closeMedia();
    const expected = generation;
    const id = album.id;
    selected = item;
    busy = true;
    message = '';
    try {
      const url = await invoke<string>('offline_album_original', { album: id, item: item.id });
      if (expected === generation) mediaUrl = url;
      else if (url) void invoke('offline_album_close_media', { grant: url.split('/').at(-1) }).catch(() => {});
    } catch (error) {
      closeMedia();
      message = explain(error);
    } finally {
      busy = false;
    }
  }

  function cannotPreview() {
    message = 'This original could not be previewed. Save it to open it in another app.';
  }

  async function saveOriginal() {
    if (!album || !selected || busy) return;
    busy = true;
    message = '';
    try { await invoke('offline_album_save_original', { album: album.id, item: selected.id }); }
    catch (error) { message = explain(error); }
    finally { busy = false; }
  }

  async function remove(id: string | null) {
    if (busy) return;
    confirming = null;
    closeMedia();
    busy = true;
    try {
      await invoke('offline_album_remove', { album: id });
      albumId = '';
    } catch (error) {
      message = explain(error);
      return;
    } finally {
      busy = false;
    }
    await refresh();
  }

  async function cancel() {
    try { await invoke('offline_album_cancel'); }
    catch (error) { message = explain(error); }
  }

  async function browse() {
    closeMedia();
    try { await invoke('offline_album_browse_library'); }
    catch (error) { message = explain(error); }
  }
  function onKeydown(event: KeyboardEvent) {
    if (!album || !album.items.length || busy || confirming) return;
    if (event.key === 'Escape' && selected) {
      event.preventDefault();
      closeMedia();
      return;
    }
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      if (event.target instanceof HTMLElement && event.target.closest('video, input, textarea, select')) return;
      const idx = selected ? album.items.findIndex(i => i.id === selected!.id) : -1;
      const next = event.key === 'ArrowRight'
        ? (idx + 1) % album.items.length
        : (idx <= 0 ? album.items.length - 1 : idx - 1);
      if (album.items[next]) {
        event.preventDefault();
        void open(album.items[next]!);
      }
    }
  }
  const originals = (count: number) => `${count.toLocaleString()} ${count === 1 ? 'original' : 'originals'}`;
</script>

<svelte:window onkeydown={onKeydown} />
<main class="page offline dark-viewer" aria-labelledby="offline-title">
  <header class="toolbar" data-tauri-drag-region>
    {#if album}<button class="btn quiet" onclick={() => { albumId = ''; closeMedia(); }}><Icon name="back" />All offline albums</button>{/if}
    <h1 id="offline-title" data-tauri-drag-region>{album ? album.name || 'Untitled album' : 'Offline albums'}</h1>
    <span class="sp" data-tauri-drag-region></span>
    <button class="btn" onclick={browse}>Back to Photos</button>
  </header>
  <div class="body">
    {#if message}<div class="inline-msg" role="status"><p><ErrorText text={message} /></p></div>{/if}
    {#if progress && !progress.error}
      <section class="group" aria-label="Offline album download">
        <div class="row top">
          <span class="ic" aria-hidden="true"><Icon name="cloud" /></span>
          <span class="l">
            <b>Keeping album offline</b>
            <small role="status" style="margin-bottom:8px">{progress.done.toLocaleString()} of {originals(progress.total)} saved</small>
            <span class="progress" role="progressbar" aria-label="Originals saved" aria-valuemin="0" aria-valuemax={Math.max(1, progress.total)} aria-valuenow={progress.done}><span style="width:{Math.round((progress.done / Math.max(1, progress.total)) * 100)}%"></span></span>
          </span>
          <button class="btn" onclick={cancel}>Cancel download</button>
        </div>
      </section>
    {/if}
    {#if album}
      <div class="group">
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
          <span class="l"><b>{originals(album.items.length)} · {formatBytes(album.bytes)}</b><small>{offlineExpiry(album.expiresAt * 1000, now)}</small></span>
          <button class="btn" disabled={busy} onclick={() => { confirming = album!; }}>Remove from this computer…</button>
        </div>
      </div>
      {#if selected}
        <section class="group viewer" aria-label="Original preview">
          <div class="row">
            <span class="l"><b>{selected.name || 'Original'}</b></span>
            <button class="btn" disabled={busy} onclick={saveOriginal}>Save original…</button>
            <button class="btn quiet" onclick={closeMedia}>Close preview</button>
          </div>
          <div class="stage">
            {#if !mediaUrl}
              <p class="muted" role="status"><span class="spin" aria-hidden="true"></span> Checking access and opening the original…</p>
            {:else if selected.mime.startsWith('image/')}
              <img src={mediaUrl} alt={selected.name || 'Album original'} onerror={cannotPreview} />
            {:else if selected.mime.startsWith('video/')}
              <video src={mediaUrl} controls aria-label={selected.name || 'Album original'} onerror={cannotPreview}>
                <track kind="captions" />
              </video>
            {:else}
              <p class="muted">Save this original to open it with an app that supports its format.</p>
            {/if}
          </div>
        </section>
      {/if}
      <div>
        <div class="group-head"><h2 class="group-title">Originals</h2><span class="muted" style="font-size:12px">Use ← / → arrows to step through</span></div>
        <ul class="offline-grid">
          {#each album.items as item (item.id)}
            <li>
              <button class="media-tile" class:on={selected?.id === item.id} disabled={busy} aria-label={`Open ${item.name || 'original'}`} aria-pressed={selected?.id === item.id} onclick={() => open(item)}>
                <span class="media-tile-art" class:video={item.mime.startsWith('video/')} aria-hidden="true">
                  <Icon name={item.mime.startsWith('video/') ? 'video' : 'photo'} size={24} />
                </span>
                <span class="media-tile-meta">
                  <b>{item.name || 'Original'}</b>
                  <small>{item.mime.startsWith('video/') ? 'Video' : item.mime.startsWith('image/') ? 'Photo' : 'File'}</small>
                </span>
              </button>
            </li>
          {/each}
        </ul>
      </div>
    {:else if albums.length}
      <div>
        <ul class="group items" aria-label="Offline albums">
          {#each albums as item (item.id)}
            <li class="row">
              <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
              <span class="l"><b>{item.name || 'Untitled album'}</b><small>{originals(item.items.length)} · {formatBytes(item.bytes)} · {offlineExpiry(item.expiresAt * 1000, now)}</small></span>
              <button class="btn" aria-label={`Open ${item.name || 'untitled album'}`} onclick={() => { albumId = item.id; }}>Open</button>
            </li>
          {/each}
        </ul>
        <p class="foot">Originals open for up to 24 hours after Frameleaf last checked your access with your library. Opening Photos while connected checks again.</p>
      </div>
    {:else if !progress || progress.error}
      <div>
        <div class="group">
          {#if loading && !message}
            <div class="empty" role="status"><span class="spin" aria-hidden="true"></span> Checking album access…</div>
          {:else}
            <div class="row">
              <span class="ic dim" aria-hidden="true"><Icon name="folder" /></span>
              {#if message}
                <span class="l"><b>Offline storage</b><small>Clearing it removes every offline copy kept on this computer for this library. You can keep albums offline again from Photos.</small></span>
              {:else}
                <span class="l"><b>No offline albums</b><small>Open an album in Photos and choose Keep Offline. Its originals then open here for up to 24 hours without a connection.</small></span>
              {/if}
              <button class="btn quiet" disabled={busy} onclick={() => { confirming = 'all'; }}>Clear offline storage…</button>
            </div>
          {/if}
        </div>
      </div>
    {/if}
  </div>
</main>

{#if confirming}
  <Sheet title={confirming === 'all' ? 'Clear offline storage?' : `Remove “${confirming.name || 'Untitled album'}” from this computer?`} kind="warning" {busy} onclose={() => { confirming = null; }} onsubmit={() => remove(confirming === 'all' ? null : confirming!.id)}>
    <p>{confirming === 'all' ? 'Every offline copy kept on this computer for this library is removed.' : 'Its offline copies are removed from this computer.'} Nothing is deleted from your library, and you can keep an album offline again from Photos.</p>
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { confirming = null; }}>Cancel</button>
      <button class="btn danger" type="submit" disabled={busy}>{confirming === 'all' ? 'Clear offline storage' : 'Remove'}</button>
    {/snippet}
  </Sheet>
{/if}

<style>
  .offline { height: 100vh; }
  .dark-viewer {
    color-scheme: dark;
    --canvas: #08090b;
    --panel: #141619;
    --raised: #1e2126;
    --raised-strong: #2a2e35;
    --border: rgba(255, 255, 255, 0.09);
    --toolbar-border: rgba(255, 255, 255, 0.08);
    --text: #f1f1f2;
    --text-soft: #d5d8de;
    --muted: #979ba2;
    background: var(--canvas);
    color: var(--text);
  }
  .offline .body { width: 100%; max-width: 1040px; margin: 0 auto; }
  .items { list-style: none; margin: 0; padding: 0; }
  .viewer .stage { border-top: 1px solid var(--border); padding: 18px; text-align: center; background: #040507; }
  .viewer img, .viewer video { display: block; margin: 0 auto; max-width: 100%; max-height: 58vh; border-radius: 8px; }
  .offline-grid { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(175px, 1fr)); gap: 12px; }
  .media-tile { width: 100%; display: flex; flex-direction: column; gap: 10px; padding: 10px; border-radius: 12px; border: 1px solid var(--border); background: var(--panel); text-align: left; color: inherit; transition: border-color 140ms ease, transform 120ms ease, background-color 140ms ease; }
  .media-tile:hover:not(:disabled) { background: var(--raised); border-color: rgba(255, 255, 255, 0.2); }
  .media-tile.on { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  .media-tile-art { height: 96px; border-radius: 8px; display: flex; align-items: center; justify-content: center; background: linear-gradient(145deg, rgba(34, 197, 94, 0.16), rgba(20, 169, 163, 0.12)); color: var(--accent-ink); }
  .media-tile-art.video { background: linear-gradient(145deg, rgba(76, 141, 255, 0.2), rgba(109, 106, 248, 0.16)); color: #a5b4fc; }
  .media-tile-meta b { display: block; font-size: 12px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .media-tile-meta small { display: block; font-size: 11px; color: var(--muted); margin-top: 2px; }
</style>
