<script module lang="ts">
  // A dropped or sent selection has no saved folder permission and is started again by sending it again, so
  // these codes need different advice here than their shared copy in errors.ts gives for a folder copy.
  const messages: Record<string, string> = {
    source_selection_changed: 'This preview has changed. Send or drop the folder or files again.',
    source_root_changed: 'This folder was replaced after the preview. Send or drop the items again.',
    source_item_changed: 'A file changed after the preview. Remove this import and select the items again to approve the new version.',
    source_item_invalid: 'Choose ordinary local photos or videos. Links and cloud-only files cannot be copied this way.',
    source_watch_local_required: 'Choose a folder or files stored on this computer.',
    sign_in_required: 'Sign in to your Frameleaf library, then send the selection again.',
    source_no_media: 'No available photos or videos were found.',
    source_inventory_partial: 'The full folder could not be checked. Choose a smaller accessible folder.',
    source_upload_budget_required: 'Approve the displayed upload allowance before resuming.',
    source_upload_budget_exhausted: 'The approved upload allowance was used. Approve more data before resuming.',
    source_server_processing: 'Your server is still finishing a photo. Resume to check again.',
    source_stop_confirmation_pending: 'Copying stopped here. Your server could not confirm the stop yet.',
    metered_network: 'Copying is paused until you resume on an unmetered connection.',
    network_unknown: 'Could not confirm an unmetered connection. Try again when connected.',
  };
</script>

<script lang="ts">
  import ErrorText from './ErrorText.svelte';
  import { getContext, onMount, type Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import Sheet from './Sheet.svelte';
  import PhotoImportDestination from './PhotoImportDestination.svelte';
  import type { AlbumDestination } from './import-destination';
  import { formatBytes, percent } from './ui-state';
  import { errorCopy, explainError } from './errors';

  type Preview = { selectionId: string; path: string; count: number; bytes: number; skipped: number; folder: boolean; names: string[] };
  type Job = { sourceId: string; state: string; total: number; completed: number; code: string | null; uploadRemaining: number | null; additionalUploadAllowance: number; albumPending: boolean };
  type Status = { consent: { id: string; name: string; registered: boolean; destination: AlbumDestination | null }; job: Job | null };
  let { connected }: { connected: boolean } = $props();
  // Photo sources shows how to drop or send items in its own list; this component owns the state behind it.
  const hintSlot = getContext<{ content: Snippet | null } | undefined>('photo-drop-hint');
  onMount(() => {
    if (!hintSlot) return;
    hintSlot.content = hint;
    return () => { hintSlot.content = null; };
  });
  let preview = $state<Preview | null>(null);
  let status = $state<Status | null>(null);
  let open = $state(false);
  let busy = $state(false);
  let allowed = $state(false);
  let albumMode = $state(false);
  let destination = $state<AlbumDestination | null>(null);
  let message = $state('');
  type PendingEvent = 'ready' | 'limit' | 'busy';
  let queued = $state<Exclude<PendingEvent, 'busy'> | null>(null);
  let shortcut = $state<boolean | null>(null);
  let shortcutBusy = $state(false);
  let shortcutMessage = $state('');
  $effect(() => {
    if (!busy && queued) {
      const result = queued;
      queued = null;
      void loadPreview(result);
    }
  });
  const job = $derived(status?.job);
  const terminal = $derived(job?.state === 'complete' || job?.state === 'cancelled');
  const allowance = $derived(!!job && !job.albumPending && !terminal && !['copying', 'queued'].includes(job.state) && (job.uploadRemaining === null || job.code === 'source_upload_budget_exhausted'));
  const explain = (code: unknown) => messages[String(code)] ?? explainError(code, 'This import could not finish. Check your library connection and try again.');

  async function refresh() {
    status = await invoke<Status | null>('photo_drop_status');
  }
  async function loadPreview(result: Exclude<PendingEvent, 'busy'>) {
    if (result !== 'ready') {
      open = true;
      allowed = false;
      preview = null;
      message = errorCopy('source_drop_limit')!;
      return;
    }
    busy = true;
    try {
      const found = await invoke<Preview | null>('preview_photo_drop');
      if (found) {
        open = true;
        if (preview?.selectionId !== found.selectionId) {
          allowed = false;
          albumMode = false;
          destination = null;
        }
        preview = found;
        message = '';
      }
    } catch (error) {
      open = true;
      allowed = false;
      preview = null;
      message = explain(error);
    } finally { busy = false; }
  }
  async function manageShortcut(enabled?: boolean) {
    if (shortcutBusy) return;
    shortcutBusy = true;
    try {
      shortcut = await invoke<boolean | null>('explorer_import_shortcut', { enabled });
      shortcutMessage = '';
    }
    catch (error) {
      shortcut = null;
      shortcutMessage = String(error) === 'explorer_shortcut_conflict'
        ? 'Frameleaf can’t verify the existing Import to Frameleaf shortcut. Rename it in the File Explorer Send to folder, then check again.'
        : 'Frameleaf couldn’t access the File Explorer Send to folder. Check again in a moment.';
    }
    finally { shortcutBusy = false; }
  }
  onMount(() => {
    let live = true;
    const listeners: UnlistenFn[] = [];
    void (async () => {
      const add = (stop: UnlistenFn) => { if (live) listeners.push(stop); else stop(); };
      add(await listen<PendingEvent>('photo-drop-pending', event => {
        if (!live) return;
        if (event.payload === 'busy') {
          open = true;
          message = 'Frameleaf is finishing another action. Try again when it’s ready.';
        } else {
          queued = event.payload;
        }
      }));
      add(await listen<Job>('photo-drop-import', event => {
        if (live && status?.consent.id === event.payload.sourceId) status = { ...status, job: event.payload };
      }));
      if (live) {
        queued ??= 'ready';
        if (connected) await refresh();
      }
      if (live && connected) {
        await manageShortcut();
      }
    })().catch(error => { if (live) message = explain(error); });
    return () => { live = false; listeners.forEach(stop => stop()); };
  });
  function close() {
    open = false;
    const selectionId = preview?.selectionId;
    preview = null;
    allowed = false;
    albumMode = false;
    destination = null;
    if (selectionId) void invoke('control_photo_drop', { action: 'discard-preview', selectionId }).catch(() => {});
  }
  async function approve() {
    if (preview && (!allowed || (albumMode && !destination))) return;
    busy = true;
    message = '';
    try {
      status = await invoke<Status>('approve_photo_drop', { selectionId: preview?.selectionId ?? null, album: preview ? destination : null });
      preview = null;
      allowed = false;
    } catch (error) {
      message = explain(error);
      await refresh().catch(() => {});
      if (status) preview = null;
    } finally { busy = false; }
  }
  async function control(action: string) {
    if (!status) return;
    busy = true;
    message = '';
    try {
      const job = await invoke<Job | null>('control_photo_drop', { action });
      status = action === 'remove' ? null : { ...status, job };
      if (action === 'remove') close();
    } catch (error) { message = explain(error); }
    finally { busy = false; }
  }
</script>

{#snippet hint()}
  <div>
    <div class="group-head"><h2 class="group-title">Drag and drop</h2></div>
    <div class="group">
      <div class="row">
        <span class="ic" aria-hidden="true"><Icon name="sources" /></span>
        <span class="l"><b>Drop photos into this window</b><small>One folder, or up to 100 photos and videos from the same folder.</small></span>
        {#if status}<button class="btn" onclick={() => { open = true; }}>File import</button>{/if}
      </div>
      {#if shortcut !== null || shortcutMessage}
        <div class="row">
          <span class="ic dim" aria-hidden="true"><Icon name="open" /></span>
          {#if shortcut === null}
            <span class="l"><small role="status">{shortcutMessage}</small></span>
            <button class="btn" type="button" disabled={shortcutBusy} onclick={() => manageShortcut()}>Check again</button>
          {:else}
            <span class="l"><b>Send from File Explorer</b><small>{shortcut ? 'In File Explorer, select items and choose Send to → Import to Frameleaf.' : 'Add an Import to Frameleaf shortcut to the File Explorer Send to menu.'}</small></span>
            <button class="btn" type="button" disabled={shortcutBusy} onclick={() => manageShortcut(!shortcut)}>{shortcut ? 'Remove Explorer shortcut' : 'Add Explorer shortcut'}</button>
          {/if}
        </div>
      {/if}
    </div>
  </div>
{/snippet}

{#if open}
  <Sheet title={preview ? (preview.folder ? 'Review selected folder' : 'Review selected files') : 'File import'} {busy} onclose={close} onsubmit={preview ? approve : undefined}>
    {#if message}<p role="status"><ErrorText text={message} /></p>{/if}
    {#if preview}
      <p><strong>{preview.path}</strong></p>
      <p>{preview.count.toLocaleString()} photos or videos · {formatBytes(preview.bytes)}{preview.skipped ? ` · ${preview.skipped} unavailable or excluded entries skipped` : ''}</p>
      {#if preview.names.length}<ul class="drop-list">{#each preview.names as name, i (`${i}:${name}`)}<li>{name}</li>{/each}</ul>{/if}
      <PhotoImportDestination bind:albumMode bind:destination disabled={busy} onchange={() => { allowed = false; }} />
      <label class="check"><input type="checkbox" bind:checked={allowed} disabled={busy} /> Allow these items to be copied to the selected destination. Originals stay in place.</label>
    {:else if status}
      <p><strong>{status.consent.name}</strong></p>
      {#if status.consent.destination}<p>Album: {status.consent.destination.name}{status.consent.destination.shared ? ' (shared)' : ''}</p>{/if}
      {#if job?.albumPending}<p>Copy verified. Waiting to add it to the album.</p>{/if}
      {#if !status.consent.registered}
        <p>Finish connecting this import to your library before starting the copy.</p>
      {:else if job}
        <p role="status">{job.completed.toLocaleString()} of {job.total.toLocaleString()} copies verified{job.state === 'cancelled' ? ' · Cancelled' : job.state === 'copying' ? ' · Copying' : job.state === 'queued' ? ' · Waiting for another import' : ''}.</p>
        {#if job.total > 0}<span class="progress" role="progressbar" aria-valuenow={percent(job.completed, job.total)} aria-valuemin="0" aria-valuemax="100" aria-label="Copies verified" style="margin-bottom:12px"><span style="width:{percent(job.completed, job.total)}%"></span></span>{/if}
        {#if job.code}<p role="status">{explain(job.code)}</p>{/if}
      {/if}
    {:else if !message}
      <p>Drop a folder or photos and videos to start a preview.</p>
    {/if}
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={close}>{preview ? 'Cancel' : 'Close'}</button>
      {#if preview}
        <button class="btn primary" type="submit" disabled={busy || !allowed || (albumMode && !destination)}>Approve copy</button>
      {:else if status}
        {#if !status.consent.registered}
          <button class="btn primary" type="button" disabled={busy} onclick={approve}>Retry registration</button>
        {:else if allowance}
          <button class="btn primary" type="button" disabled={busy} onclick={() => control('approve-upload')}>Approve {formatBytes(job!.additionalUploadAllowance)} more</button>
        {:else if job && ['copying', 'queued'].includes(job.state)}
          <button class="btn" type="button" disabled={busy} onclick={() => control('pause')}>Pause copy</button>
        {:else if job && !terminal}
          <button class="btn primary" type="button" disabled={busy} onclick={() => control('resume')}>{job.state === 'ready' ? 'Start copy' : job.albumPending ? 'Retry adding to album' : 'Resume copy'}</button>
        {/if}
        {#if job && !terminal}
          <button class="btn quiet" type="button" disabled={busy} onclick={() => control('cancel')}>Cancel copy</button>
        {/if}
        {#if !job || terminal}
          <button class="btn quiet" type="button" disabled={busy} onclick={() => control('remove')}>Remove import</button>
        {/if}
      {/if}
    {/snippet}
  </Sheet>
{/if}

<style>
  .drop-list { list-style: none; max-height: 10rem; overflow: auto; margin: 0 0 12px; padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius); font-size: 12px; color: var(--text-soft); overflow-wrap: anywhere; display: grid; gap: 4px; }
</style>
