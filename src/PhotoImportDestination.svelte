<script lang="ts">
  import ErrorText from './ErrorText.svelte';
  import { onDestroy, tick } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import type { AlbumDestination } from './import-destination';
  import { explainError } from './errors';

  let {
    albumMode = $bindable(false),
    destination = $bindable<AlbumDestination | null>(null),
    creating = $bindable(false),
    disabled = false,
    checkbox = false,
    allowCreate = false,
    onchange,
  }: { albumMode?: boolean; destination?: AlbumDestination | null; creating?: boolean; disabled?: boolean; checkbox?: boolean; allowCreate?: boolean; onchange?: () => void } = $props();

  let query = $state('');
  let albums = $state<AlbumDestination[]>([]);
  let loading = $state(false);
  let loaded = $state(false);
  let error = $state('');
  let creatingOpen = $state(false);
  let newName = $state('');
  let createError = $state('');

  // Results follow what is typed: only the answer to the latest search is shown.
  let field = $state<HTMLInputElement>();
  let createField = $state<HTMLInputElement>();
  let request = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  async function search() {
    if (disabled) return;
    const asked = ++request;
    loading = true;
    error = '';
    try {
      const found = await invoke<AlbumDestination[]>('list_photo_import_albums', { search: query });
      if (asked !== request) return;
      albums = found;
      loaded = true;
    } catch (reason) {
      if (asked === request) error = explainError(reason, 'Albums could not be loaded. Check the library connection and try again.');
    } finally { if (asked === request) loading = false; }
  }
  function typed() {
    clearTimeout(timer);
    timer = setTimeout(() => { void search(); }, 250);
  }
  onDestroy(() => { clearTimeout(timer); });
  const shown = $derived(destination && !albums.some(album => album.id === destination?.id) ? [destination, ...albums] : albums);

  async function selectMode(event: Event) {
    const control = event.currentTarget as HTMLSelectElement | HTMLInputElement;
    albumMode = control instanceof HTMLInputElement ? control.checked : control.value === 'album';
    onchange?.();
    if (!albumMode) {
      clearTimeout(timer);
      loaded = false;
      destination = null;
      creatingOpen = false;
      newName = '';
      createError = '';
      return;
    }
    if (!loaded) void search();
    // The picker opens with the cursor in its search field.
    await tick();
    field?.focus();
  }

  async function openCreate() {
    creatingOpen = true;
    createError = '';
    if (!newName && query.trim()) newName = query.trim();
    await tick();
    createField?.focus();
  }

  function cancelCreate() {
    creatingOpen = false;
    newName = '';
    createError = '';
  }

  async function createAlbum() {
    if (disabled || creating) return;
    const trimmed = newName.trim();
    if (!trimmed) {
      createError = 'Enter a name for the new album.';
      createField?.focus();
      return;
    }
    creating = true;
    createError = '';
    try {
      const created = await invoke<AlbumDestination>('create_photo_import_album', { name: trimmed });
      albums = [created, ...albums.filter(item => item.id !== created.id)]
        .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
      loaded = true;
      destination = created;
      creatingOpen = false;
      newName = '';
      query = '';
      onchange?.();
    } catch (reason) {
      createError = explainError(reason, 'Could not create the album. Check the library connection and try again.');
    } finally {
      creating = false;
    }
  }
</script>

<div class="destination">
  {#if checkbox}
    <label class="check"><input type="checkbox" checked={albumMode} onchange={selectMode} disabled={disabled || creating} />Also add them to an album</label>
  {:else}
    <label>
      Destination
      <select value={albumMode ? 'album' : 'library'} onchange={selectMode} disabled={disabled || creating}>
        <option value="library">Library</option>
        <option value="album">Album</option>
      </select>
    </label>
  {/if}
  {#if albumMode}
    <div class="album-search-row">
      <input type="search" maxlength="100" placeholder="Find an album" aria-label="Find an album" bind:this={field} bind:value={query} oninput={typed} onkeydown={event => { if (event.key === 'Enter') { event.preventDefault(); clearTimeout(timer); void search(); } }} disabled={disabled || creating} />
      {#if allowCreate && !creatingOpen}
        <button class="btn small" type="button" disabled={disabled || creating} onclick={() => void openCreate()}>New Album…</button>
      {/if}
    </div>
    {#if allowCreate && creatingOpen}
      <div class="album-create-box">
        <label for="new-import-album-name">New album name</label>
        <div class="album-create-row">
          <input
            id="new-import-album-name"
            type="text"
            maxlength="200"
            placeholder="Album name"
            bind:this={createField}
            bind:value={newName}
            disabled={disabled || creating}
            onkeydown={event => {
              if (event.key === 'Enter') { event.preventDefault(); void createAlbum(); }
              else if (event.key === 'Escape') { event.preventDefault(); cancelCreate(); }
            }}
          />
          <button class="btn small primary" type="button" disabled={disabled || creating || !newName.trim()} onclick={() => void createAlbum()}>{creating ? 'Creating…' : 'Create'}</button>
          <button class="btn small quiet" type="button" disabled={creating} onclick={cancelCreate}>Cancel</button>
        </div>
        {#if createError}<small role="alert" class="danger-text"><ErrorText text={createError} /></small>{/if}
      </div>
    {/if}
    {#if error}<small role="status" class="danger-text"><ErrorText text={error} /></small>
    {:else if loading && !shown.length}<small role="status">Loading albums…</small>
    {:else if loaded && !shown.length}<small role="status">No albums you can add to were found. Try another name.</small>{/if}
    {#if shown.length}
      <div class="albums" role="radiogroup" aria-label="Album" aria-busy={loading}>
        {#each shown as album (album.id)}
          <label class="check"><input type="radio" name="import-album" checked={destination?.id === album.id} disabled={disabled || creating} onchange={() => { destination = album; onchange?.(); }} />{album.name}{album.shared ? ' (shared)' : ''}</label>
        {/each}
      </div>
    {/if}
    {#if destination?.shared}<small>People with access to this shared album will be able to see the photos you add.</small>{/if}
  {/if}
</div>

<style>
  .destination { display: grid; gap: 6px; margin: 10px 0; }
  .destination > label { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .album-search-row { display: flex; align-items: center; gap: 8px; }
  .album-search-row input[type="search"] { flex: 1; margin: 0; }
  .album-create-box { display: grid; gap: 6px; padding: 10px 12px; border: 1px solid var(--border-strong); border-radius: 10px; background: var(--panel); }
  .album-create-box label { margin: 0; font-size: 11.5px; color: var(--muted); }
  .album-create-row { display: flex; align-items: center; gap: 6px; }
  .album-create-row input { flex: 1; margin: 0; height: 28px; }
  .albums { display: grid; gap: 6px; max-height: 9.5rem; overflow: auto; padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius); }
  .albums .check { margin: 0; }
  .albums input[type="radio"] { margin-bottom: 0; }
  .destination select { max-width: 100%; }
</style>
