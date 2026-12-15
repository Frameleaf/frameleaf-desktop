<script lang="ts">
  // FL-1038 / FL-1039: Catalogs, per the approved FL-800 mock: choose a catalog, review what comes across,
  // back up its folders (they join Folders to back up) and read its details in; Read Again later.
  // The backend (catalogs.rs) reads the catalog and talks to the server, and reads it in again by
  // itself as its folders back up (the `catalogs` event); catalogs.ts says what each state shows.
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { onMount } from 'svelte';
  import AppBanners from '../AppBanners.svelte';
  import ErrorText from '../ErrorText.svelte';
  import Icon from '../Icon.svelte';
  import Sheet from '../Sheet.svelte';
  import { studio } from '../studio/store.svelte';
  import { explainError } from '../errors';
  import type { WatchedFolder } from '../folder-watch';
  import { platformFromUserAgent } from '../ui-state';
  import {
    CATALOGS, READ_FOOT, appCopy, canRetry, broughtLine, doneTitle, foldersTitle, lastRead, lockedMessage, missingLine, missingNote, missingTitle,
    pagePill, pageState, readingProgress, recordState, rootRow, skippedRows, tiles, type CatalogRecord, type CatalogSummary,
  } from '../catalogs';

  const native = isTauri();
  const platform = platformFromUserAgent(navigator.userAgent);
  const files = platform === 'windows' ? 'Explorer' : platform === 'mac' ? 'Finder' : 'Files';
  const catalogs = CATALOGS.filter(catalog => !catalog.mac || platform === 'mac');
  let review = $state<CatalogSummary | null>(null);
  let records = $state<CatalogRecord[]>([]);
  let folders = $state<WatchedFolder[]>([]);
  let busy = $state(false);
  let message = $state('');
  let missing = $state<CatalogSummary | null>(null);
  let alive = true;

  const explain = (error: unknown) => explainError(error, 'That didn’t work. Check the connection to your server and try again.');
  async function run<T>(work: () => Promise<T>, quiet = false): Promise<T | undefined> {
    busy = true; if (!quiet) message = '';
    try { return await work(); }
    catch (error) { if (alive) message = explain(error); }
    finally { busy = false; }
  }
  onMount(() => {
    const unlisten: UnlistenFn[] = [];
    if (native) void (async () => {
      try {
        unlisten.push(await listen<WatchedFolder[]>('folder-watch', event => { if (alive) folders = event.payload; }));
        unlisten.push(await listen<CatalogRecord[]>('catalogs', event => { if (alive) records = event.payload; }));
        if (!alive) { unlisten.forEach(stop => stop()); return; }
      } catch { /* The lists are read again below. */ }
      await run(async () => {
        [folders, records] = await Promise.all([invoke<WatchedFolder[]>('watched_folders'), invoke<CatalogRecord[]>('catalog_list')]);
      });
    })();
    // Back from the Mac's settings: read the Photos library again if it's now allowed.
    const back = () => {
      if (review?.permission && !busy) void run(async () => { review = await invoke<CatalogSummary>('review_catalog_again'); }, true);
    };
    window.addEventListener('focus', back);
    return () => { alive = false; unlisten.forEach(stop => stop()); window.removeEventListener('focus', back); };
  });

  async function choose(kind: string) {
    if (busy || !native) return;
    const picked = await run(() => invoke<CatalogSummary | null>('choose_catalog', { kind }));
    if (picked) review = picked;
  }
  async function start() {
    const list = await run(() => invoke<CatalogRecord[]>('start_catalog'));
    if (list) { records = list; review = null; }
    else if (alive) {
      // Its folders may have been backed up before the read stopped: show where it got to.
      review = null;
      records = (await run(() => invoke<CatalogRecord[]>('catalog_list'), true)) ?? records;
    }
  }
  async function readAgain(record: CatalogRecord) {
    const list = await run(() => invoke<CatalogRecord[]>('read_catalog_again', { id: record.id }));
    // A read that stopped keeps what it got to, and why.
    records = list ?? (await run(() => invoke<CatalogRecord[]>('catalog_list'), true)) ?? records;
  }
  async function show(path: string) { await run(() => invoke('show_catalog', { path })); }
  async function pause(record: CatalogRecord, action: 'pause' | 'resume') {
    for (const folder of mine(record)) {
      const list = await run(() => invoke<WatchedFolder[]>('control_watched_folder', { slot: folder.slot, action }));
      if (list) folders = list;
    }
  }
  function mine(record: CatalogRecord) {
    const ids = new Set(Object.values(record.sources));
    return folders.filter(folder => ids.has(folder.id));
  }

  const phase = $derived(pageState(review, records, folders));
  const pill = $derived(pagePill(phase, records.some(record => record.error !== null)));
  const reading = $derived(records.find(record => recordState(record, folders) === 'reading') ?? null);
  // What the review, locked and reading states describe.
  const shown = $derived<CatalogSummary | null>(review ?? (phase === 'reading' ? reading : null));
  const copy = $derived(shown ? appCopy(shown.app) : null);
  const paused = $derived(reading ? mine(reading).length > 0 && mine(reading).every(folder => folder.status === 'paused') : false);
  const emblemLabels: Record<string, string> = { lightroom: 'LrC', captureone: 'C1', photos: '✿' };
  function inspectCatalog(catalog: (typeof CATALOGS)[number]) {
    studio.inspect({
      id: `catalog-choice-${catalog.id}`,
      eyebrow: 'Catalog reader',
      title: catalog.name,
      subtitle: catalog.detail,
      tone: 'accent',
      facts: [
        { label: 'Read-only', value: 'Yes', tone: 'ok' },
        { label: 'Original files', value: 'Untouched' },
      ],
      note: 'Frameleaf reads your catalog where it is. Nothing is moved or changed, and your catalog keeps working in its own app.',
      actions: catalog.ready && native ? [{ label: 'Choose Catalog…', primary: true, run: () => void choose(catalog.id) }] : undefined,
    }, true);
  }
</script>

{#snippet missingRow(catalog: CatalogSummary)}
  {#if catalog.counts.missing > 0}
    <div class="row">
      <span class="l"><b>{missingTitle(catalog.counts.missing, catalog.app)}</b><small>{missingNote(catalog.missing)}</small></span>
      <button class="btn" onclick={() => { missing = catalog; }}>Show Missing Files…</button>
    </div>
  {/if}
{/snippet}

{#snippet catalogFolders(catalog: CatalogSummary, record: CatalogRecord | null)}
  <div>
    <div class="group-head"><h2 class="group-title">{foldersTitle(catalog.roots)}</h2></div>
    <div class="group">
      {#each catalog.roots as root (root.path)}
        {@const row = rootRow(root, phase, record, folders)}
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name={row.icon} /></span>
          <span class="l"><b>{root.name}</b><small>{row.sub}</small>{#if row.problem}<small><ErrorText text={explain(row.problem)} /></small>{/if}</span>
          <span class="pill {row.pill[0]}"><i aria-hidden="true"></i>{row.pill[1]}</span>
        </div>
      {/each}
    </div>
    <p class="foot">{appCopy(catalog.app).foot}</p>
  </div>
{/snippet}

{#snippet chooser(title: string, foot: string)}
  <div>
    {#if title}<div class="group-head"><h2 class="group-title">{title}</h2></div>{/if}
    <div class="cat-grid">
      {#each catalogs as catalog (catalog.id)}
        <div class="cat-card">
          <button type="button" class="row-open" style="flex-direction:column;align-items:flex-start;gap:10px;width:100%;" onclick={() => inspectCatalog(catalog)}>
            <span class="cat-emblem {catalog.id}" aria-hidden="true">{emblemLabels[catalog.id] ?? 'Cat'}</span>
            <b>{catalog.name}</b>
          </button>
          <p>{catalog.detail}</p>
          <button class="btn" class:primary={catalog.id === 'lightroom'} disabled={busy || !native || !catalog.ready} onclick={() => choose(catalog.id)}>Choose Catalog…</button>
        </div>
      {/each}
    </div>
    {#if foot}<p class="foot">{foot}</p>{/if}
  </div>
{/snippet}

<section class="page" aria-labelledby="catalogs-heading" aria-busy={busy}>
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="catalogs-heading" data-tauri-drag-region>Catalogs</h1>
    {#if pill}<span class="pill {pill[0]}" role="status"><i aria-hidden="true"></i>{pill[1]}</span>{/if}
    {#if busy}<span class="spin" role="status" aria-label="Working…"></span>{/if}
    <span class="sp" data-tauri-drag-region></span>
    {#if review && copy}
      <button class="btn" disabled={busy} onclick={() => { review = null; message = ''; }}>Cancel</button>
      <button class="btn primary" disabled={busy || review.permission} onclick={start}>Back Up and Read {copy.noun}</button>
    {/if}
  </header>
  <div class="body">
    <AppBanners />
    {#if message}<div class="inline-msg" role="status"><p><ErrorText text={message} /></p><button class="btn small quiet" onclick={() => { message = ''; }}>Dismiss</button></div>{/if}
    {#if review && copy}
      {#if review.snapshot}<div class="inline-msg" role="status"><p>{lockedMessage(review)}</p></div>{/if}
      {#if review.permission}
        <div class="inline-msg" role="status">
          <p>Frameleaf needs your permission to read your Photos library. Turn on Frameleaf in Full Disk Access, then come back here. If it still can’t read your library, quit and reopen Frameleaf. Frameleaf only reads: nothing in Photos is changed, moved or removed.</p>
          <button class="btn small" disabled={busy} onclick={() => run(() => invoke('open_catalog_access'))}>Allow Access…</button>
        </div>
      {/if}
      <div>
        <div class="group-head"><h2 class="group-title">From {copy.appName}</h2></div>
        <div class="group">
          <div class="row">
            <span class="ic" aria-hidden="true"><Icon name="catalog" /></span>
            <span class="l"><b>{review.name}</b><small>{copy.kind} · {review.path}</small></span>
            <button class="btn quiet" disabled={busy} onclick={() => show(review!.path)}>Show in {files}</button>
          </div>
          {#if !review.permission}
            <div class="tile four">
              {#each tiles(review) as tile (tile.label)}
                <div><span>{tile.label}</span><b>{tile.value}</b><small>{tile.note}</small></div>
              {/each}
            </div>
            {@render missingRow(review)}
          {/if}
        </div>
      </div>
      <div>
        <div class="group-head"><h2 class="group-title">What comes across</h2></div>
        <div class="group">
          {#each copy.brings as item (item.title)}
            <div class="row"><span class="l"><b>{item.title}</b><small>{item.sub}</small></span></div>
          {/each}
        </div>
      </div>
      <div>
        <div class="group-head"><h2 class="group-title">Not brought over</h2></div>
        <div class="group">
          {#each skippedRows(review) as item (item.title)}
            <div class="row"><span class="l"><b>{item.title}</b><small>{item.sub}</small></span></div>
          {/each}
        </div>
      </div>
      {@render catalogFolders(review, null)}
    {:else if phase === 'reading' && reading && copy}
      {@const progress = readingProgress(reading, folders)}
      {#if canRetry(reading)}
        <div class="inline-msg" role="status">
          <p>{#if reading.error}<ErrorText text={explain(reading.error)} />{:else}Some folders aren’t backed up yet. Each one says why below.{/if}</p>
          <button class="btn small" disabled={busy} onclick={() => readAgain(reading)}>Read Again</button>
        </div>
      {/if}
      <div>
        <div class="group-head"><h2 class="group-title">{reading.name}</h2></div>
        <div class="group">
          <div class="row top">
            <span class="ic" aria-hidden="true"><Icon name="catalog" /></span>
            <span class="l">
              <b>{progress.line}</b>
              <span class="row-progress">
                <span class="progress" role="progressbar" aria-valuenow={progress.percent} aria-valuemin="0" aria-valuemax="100" aria-label="Backed up"><span style="width:{progress.percent}%"></span></span>
                <small>Quit any time; it carries on.</small>
              </span>
            </span>
            {#if paused}<button class="btn" disabled={busy} onclick={() => pause(reading, 'resume')}>Resume</button>
            {:else}<button class="btn" disabled={busy || !mine(reading).length} onclick={() => pause(reading, 'pause')}>Pause</button>{/if}
          </div>
          <div class="row">
            <span class="ic" aria-hidden="true"><Icon name="star" /></span>
            <span class="l"><b>{copy.then}</b><small>Starts once your photos are in your library.</small></span>
            <span class="pill off"><i aria-hidden="true"></i>Next</span>
          </div>
          {@render missingRow(reading)}
        </div>
      </div>
      {@render catalogFolders(reading, reading)}
    {:else if phase === 'done'}
      <div>
        <div class="group-head"><h2 class="group-title">{doneTitle(records)}</h2></div>
        <div class="group">
          {#each records as record (record.id)}
            <div class="row top">
              <span class="ic" aria-hidden="true"><Icon name="catalog" /></span>
              <span class="l">
                <b>{record.name}</b>
                <small>{appCopy(record.app).kind} · {record.path}</small>
                {#if record.lastRead !== null}<small>Last read {lastRead(record.lastRead)} · {broughtLine(record)}</small>{/if}
                {#if record.counts.missing > 0}<small>{missingTitle(record.counts.missing, record.app)}. They’re picked up on the next read.</small>{/if}
                {#each record.roots.filter(root => record.problems[root.path]) as root (root.path)}
                  <small>{root.name}: <ErrorText text={explain(record.problems[root.path])} /></small>
                {/each}
                {#if record.error}<small><ErrorText text={explain(record.error)} /></small>{/if}
              </span>
              <span class="row-side">
                {#if record.error}<span class="pill bad"><i aria-hidden="true"></i>Needs you</span>
                {:else}<span class="pill ok"><i aria-hidden="true"></i>Up to date</span>{/if}
                <span class="actions">
                  {#if record.counts.missing > 0}<button class="btn quiet" onclick={() => { missing = record; }}>Show Missing Files…</button>{/if}
                  <button class="btn" disabled={busy} onclick={() => readAgain(record)}>Read Again</button>
                </span>
              </span>
            </div>
          {/each}
        </div>
        <p class="foot">Read Again reads only what changed since last time. Nothing in your {appCopy(records[0].app).noun.toLowerCase()} or your folders is changed.</p>
      </div>
      {@render chooser('Read another catalog', READ_FOOT)}
    {:else}
      <div>
        <div class="group">
          <div class="row"><span class="ic" aria-hidden="true"><Icon name="catalog" /></span><span class="l"><b>Bring your ratings, keywords and albums across</b><small>Read a catalog once and its stars, flags, keywords and collections appear on the same photos in your library.</small></span></div>
        </div>
        <p class="foot">{READ_FOOT}</p>
      </div>
      {@render chooser('Catalogs Frameleaf will read', '')}
    {/if}
  </div>
</section>

{#if missing}
  {@const sheet = missing}
  <Sheet title={missingTitle(sheet.counts.missing, sheet.app)} wide onclose={() => { missing = null; }} onsubmit={() => { missing = null; }}>
    <p>{missingNote(sheet.missing)}</p>
    <div class="list">
      {#each sheet.missing as group (group.where)}
        <div class="row"><span class="l"><b>{group.where}</b><small>{missingLine(group, sheet.app)}</small></span></div>
      {/each}
    </div>
    {#snippet actions()}
      <button class="btn" type="button" onclick={() => show(sheet.path)}>Show {appCopy(sheet.app).noun} in {files}</button>
      <button class="btn primary" type="submit">OK</button>
    {/snippet}
  </Sheet>
{/if}
