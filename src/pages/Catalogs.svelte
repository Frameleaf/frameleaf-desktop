<script lang="ts">
  // FL-1926: the Catalogs placeholder from the FL-800 mock. FL-1038 (Lightroom Classic) and FL-1039
  // (Capture One, Apple Photos) turn Choose Catalog… on.
  import Icon from '../Icon.svelte';
  import { platformFromUserAgent } from '../ui-state';
  let { onopen }: { onopen: (page: string) => void } = $props();
  const KEY = 'frameleaf.catalogs.notify';
  const catalogs = [
    { id: 'lightroom', name: 'Lightroom Classic', detail: 'Ratings, flags, keywords and collections from a .lrcat catalog' },
    { id: 'captureone', name: 'Capture One', detail: 'Ratings, colour tags, keywords and albums from a catalog or session' },
    { id: 'photos', name: 'Apple Photos', detail: 'Albums, favourites and keywords from your Photos library', mac: true },
  ].filter(catalog => !catalog.mac || platformFromUserAgent(navigator.userAgent) === 'mac');
  // ponytail: kept on this computer only until FL-1038 has something to announce.
  let notify = $state(readNotify());
  function readNotify() {
    try { return localStorage.getItem(KEY) !== 'off'; } catch { return true; }
  }
  function toggle() {
    notify = !notify;
    try { localStorage.setItem(KEY, notify ? 'on' : 'off'); } catch { /* The choice holds for this session. */ }
  }
</script>

<section class="page" aria-labelledby="catalogs-heading">
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="catalogs-heading" data-tauri-drag-region>Catalogs</h1>
    <span class="pill wait"><i aria-hidden="true"></i>Coming in April</span>
  </header>
  <div class="body">
    <div>
      <div class="group">
        <div class="row"><span class="ic" aria-hidden="true"><Icon name="catalog" /></span><span class="l"><b>Bring your ratings, keywords and albums across</b><small>Read a catalog once and its stars, flags, keywords and collections appear on the same photos in your library.</small></span></div>
      </div>
      <p class="foot">Frameleaf reads your catalog where it is. Your photos aren’t moved or changed, and the catalog keeps working in its own app.</p>
    </div>
    <div>
      <div class="group-head"><h2 class="group-title">Catalogs Frameleaf will read</h2></div>
      <div class="group">
        {#each catalogs as catalog (catalog.id)}
          <div class="row">
            <span class="ic" aria-hidden="true"><Icon name="catalog" /></span>
            <span class="l"><b>{catalog.name}</b><small>{catalog.detail}</small></span>
            <span class="pill off"><i aria-hidden="true"></i>April</span>
            <button class="btn" disabled>Choose Catalog…</button>
          </div>
        {/each}
      </div>
    </div>
    <div>
      <div class="group-head"><h2 class="group-title">Until then</h2></div>
      <div class="group">
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
          <span class="l"><b>Back up the folders your catalog uses</b><small>Your photos are in your library now; their catalog details join them in April.</small></span>
          <button class="btn" onclick={() => onopen('folders')}>Open Folders to Back Up</button>
        </div>
        <div class="row">
          <span class="l"><b>Tell me when catalogs arrive</b><small>One notification from Frameleaf when it’s ready. Nothing else.</small></span>
          <button class="toggle" role="switch" aria-checked={notify} aria-label="Tell me when catalogs arrive" onclick={toggle}></button>
        </div>
      </div>
      <p class="foot">Ratings and keywords already saved inside your files, or next to them as .xmp files, come across today.</p>
    </div>
  </div>
</section>
