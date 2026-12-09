<script lang="ts">
  import ErrorText from './ErrorText.svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { formatBytes, formatWhen, percent, platformFromUserAgent } from './ui-state';
  import { cancelCopy, explainCopy, mediaCopy, mediaCopyProgress, saveCopy } from './media-copy';

  type Package = { id: string; name: string; createdAt: string; manifest: { exported: number } };
  const native = isTauri();
  const platform = platformFromUserAgent(navigator.userAgent);
  let packages = $state<Package[] | null>(null);
  let packageEpoch = $state<number | null>(null);
  let loading = $state(false);
  let message = $state('');
  // Leaving this page does not cancel a copy: its state is kept in media-copy.ts and shown again here.
  const copying = $derived($mediaCopy.copying);
  const copyProgress = $derived($mediaCopyProgress);
  const copyPercent = $derived(copyProgress ? (copyProgress.stage === 'verifying' || copyProgress.stage === 'publishing' ? 100 : copyProgress.totalBytes ? percent(copyProgress.receivedBytes, copyProgress.totalBytes) : null) : null);
  const copyDetail = $derived.by(() => {
    if ($mediaCopy.cancelling) return 'Cancelling the copy…';
    if (!copyProgress) return 'Waiting for a destination or downloading and verifying the archive. Keep the drive connected. The copy continues if you leave this page.';
    if (copyProgress.stage === 'verifying') return 'Verifying the archive on your external drive… Keep the drive connected.';
    if (copyProgress.stage === 'publishing') return 'Finishing the verified copy… Keep the drive connected.';
    if (copyProgress.totalBytes) return `Downloading and verifying · ${percent(copyProgress.receivedBytes, copyProgress.totalBytes)}% (${formatBytes(copyProgress.receivedBytes)} of ${formatBytes(copyProgress.totalBytes)}). Keep the drive connected.`;
    if (copyProgress.receivedBytes > 0) return `Downloading and verifying · ${formatBytes(copyProgress.receivedBytes)} received. Keep the drive connected.`;
    return 'Downloading and verifying the archive. Keep the drive connected.';
  });
  const explain = (error: unknown) => explainCopy(error, platform);
  async function load() {
    loading = true;
    message = '';
    try {
      const result = await invoke<{ epoch: number; packages: Package[] }>('preservation_copy_packages');
      packages = result.packages;
      packageEpoch = result.epoch;
    }
    catch (error) { message = explain(error); }
    finally { loading = false; }
  }
  function save(id: string) {
    // The copy is fenced to the library session the package list came from.
    if (packageEpoch === null) return;
    message = '';
    void saveCopy(invoke, id, packageEpoch, platform);
  }
  async function openPhotos() {
    message = '';
    try { await invoke('open_photos'); }
    catch (error) { message = explain(error); }
  }
</script>

<section aria-labelledby="media-copy-heading" aria-busy={loading || copying}>
  <div class="group-head">
    <h2 class="group-title" id="media-copy-heading">Copy originals to an external drive</h2>
    <button class="btn quiet" disabled={!native || copying || loading} onclick={openPhotos}>Open Photos</button>
    <button class="btn quiet" disabled={!native || copying || loading} onclick={load}>{packages ? 'Refresh packages' : 'Load packages'}</button>
  </div>
  <div class="group">
    <div class="row top"><span class="l"><b>Keep a copy of your originals on a drive you own</b><small>In Photos, create and check a package of originals. Then load it here and choose a folder on your external drive. Keep a database backup as well: this copy holds photos and videos only.</small></span></div>
    {#if packages?.length}
      {#each packages as item (item.id)}
        <div class="row top">
          <span class="l"><b>{item.name}</b><small>{formatWhen(item.createdAt, Date.now())} · {item.manifest.exported.toLocaleString()} originals</small></span>
          <button class="btn" disabled={copying || loading} onclick={() => save(item.id)}>Save verified copy…</button>
        </div>
      {/each}
    {:else if packages}
      <div class="row"><span class="l"><small>No complete, verified packages are available for this account. Use Photos to manage packages that contain Locked items.</small></span></div>
    {/if}
    {#if copying}
      <div class="row" class:top={copyPercent !== null} role="status">
        <span class="l">
          <small style={copyPercent !== null ? 'margin-bottom:8px' : ''}>{copyDetail}</small>
          {#if copyPercent !== null}
            <span class="progress" role="progressbar" aria-valuenow={copyPercent} aria-valuemin="0" aria-valuemax="100" aria-label="Media copy progress"><span style="width:{copyPercent}%"></span></span>
          {/if}
        </span>
        <button class="btn quiet" disabled={$mediaCopy.cancelling} onclick={() => cancelCopy(invoke, platform)}>Cancel copy</button>
      </div>
    {/if}
    {#if message || $mediaCopy.message}<div class="row"><span class="l"><small role="status"><ErrorText text={message || $mediaCopy.message} /></small></span></div>{/if}
    {#if $mediaCopy.saved}
      {@const saved = $mediaCopy.saved}
      <div class="row top"><span class="l"><b>Verified copy saved</b><small role="status">{saved.originals.toLocaleString()} originals · {formatBytes(saved.bytes)} · {saved.path}</small><small>Before relying on this backup for recovery, open originals and play videos from a separate recovery location.</small></span></div>
    {/if}
  </div>
</section>
