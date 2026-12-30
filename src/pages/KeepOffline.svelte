<script lang="ts">
  // FL-868: Keep offline, per the approved FL-800 mock. Rules pick albums, a star rating or dates;
  // the backend (keep_offline.rs) copies the matching originals into a folder and never deletes one
  // on its own.
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { onMount, untrack } from 'svelte';
  import AppBanners from '../AppBanners.svelte';
  import ErrorText from '../ErrorText.svelte';
  import Icon from '../Icon.svelte';
  import Sheet from '../Sheet.svelte';
  import { studio } from '../studio/store.svelte';
  import { explainError } from '../errors';
  import { formatBytes, platformFromUserAgent } from '../ui-state';
  import { addsLine, albumKept, estimate, filling, leftoverRow, pagePill, ruleLine, withAlbums, type AlbumChoice, type OfflineStatus, type Rule, type RuleKind, type RuleView } from '../keep-offline';

  let { onremote }: { onremote?: () => void } = $props();
  const native = isTauri();
  const platform = platformFromUserAgent(navigator.userAgent);
  const fileManager = platform === 'windows' ? 'Explorer' : platform === 'mac' ? 'Finder' : 'Files';
  const icons: Record<RuleKind, string> = { album: 'sources', rating: 'star', dates: 'calendar' };
  const empty: OfflineStatus = {
    state: 'off', rules: [], includeVideos: true, version: 'original', target: '', disk: '', items: 0, bytes: 0,
    videoBytes: 0, copiedItems: 0, copiedBytes: 0, free: null, total: null, secondsLeft: null, leftovers: [], leftoverKey: '', code: null,
  };
  let status = $state<OfflineStatus>(empty);
  let busy = $state(false);
  let message = $state('');
  let sheet = $state<'rule' | 'cleanup' | null>(null);
  // The Add Rule sheet: which tab, what is chosen, and the rule it replaces when it came from Edit….
  let kind = $state<RuleKind>('album');
  let editing = $state<string | null>(null);
  let albums = $state<AlbumChoice[] | null>(null);
  let checked = $state(new Set<string>());
  let stars = $state(4);
  let from = $state('');
  let to = $state('');
  let adds = $state('');
  // The leftovers the cleanup sheet showed, so only those are removed.
  let reviewed = $state<{ key: string; bytes: number }>({ key: '', bytes: 0 });
  let alive = true;

  const explain = (error: unknown) => explainError(error, 'That didn’t work. Check the connection to your server and try again.');
  async function run<T>(work: () => Promise<T>): Promise<T | undefined> {
    busy = true; message = '';
    try { return await work(); }
    catch (error) { if (alive) message = explain(error); }
    finally { busy = false; }
  }
  async function update(work: () => Promise<OfflineStatus>) {
    const next = await run(work);
    if (next) status = next;
  }
  onMount(() => {
    let unlisten: UnlistenFn | undefined;
    if (native) void (async () => {
      try {
        unlisten = await listen<OfflineStatus>('keep-offline', event => { if (alive) status = event.payload; });
        if (!alive) { unlisten(); return; }
      } catch { /* ignore */ }
      await update(() => invoke<OfflineStatus>('keep_offline_status'));
    })();
    return () => { alive = false; unlisten?.(); };
  });

  const saved = (rules: Rule[]) => rules.map(({ id, albums, minRating, takenAfter, takenBefore }) => ({ id, albums, minRating, takenAfter, takenBefore }));
  const newId = () => crypto.randomUUID();
  function setRules(rules: Rule[]) { return update(() => invoke<OfflineStatus>('keep_offline_set_rules', { rules: saved(rules) })); }

  function openRule(rule: RuleView | null = null) {
    editing = rule && rule.kind !== 'album' ? rule.id : null;
    kind = rule?.kind ?? 'album';
    stars = rule?.minRating ?? 4;
    from = rule?.takenAfter ?? '';
    to = rule?.takenBefore ?? '';
    checked = new Set(status.rules.flatMap(item => item.albums.length === 1 ? [item.albums[0]!.id] : []));
    adds = '';
    message = '';
    sheet = 'rule';
    if (!albums) void invoke<AlbumChoice[]>('keep_offline_albums').then(list => { if (alive) albums = list; }).catch(error => { if (alive) message = explain(error); });
  }
  /** The rule the Star rating or Dates tab makes. */
  function single(): Rule | null {
    if (kind === 'rating') return { id: editing ?? newId(), albums: [], minRating: stars, takenAfter: null, takenBefore: null };
    if (kind === 'dates' && (from || to) && !(from && to && from > to)) return { id: editing ?? newId(), albums: [], minRating: null, takenAfter: from || null, takenBefore: to || null };
    return null;
  }
  function nextRules(): Rule[] | null {
    if (kind === 'album') return withAlbums(status.rules, albums ?? [], checked, newId);
    const rule = single();
    if (!rule) return null;
    return editing ? status.rules.map(item => item.id === editing ? rule : item) : [...status.rules, rule];
  }
  // What the sheet would add, asked of the server once the choice has settled for a moment (not as
  // progress arrives). Only the newest answer is shown.
  let asked = 0;
  let pending: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    if (sheet !== 'rule') return;
    void [kind, stars, from, to, checked, albums, editing];
    asked++;
    adds = '';
    clearTimeout(pending);
    pending = setTimeout(() => untrack(preview), 400);
    return () => clearTimeout(pending);
  });
  function preview() {
    const next = nextRules();
    const known = new Set(status.rules.map(rule => rule.id));
    const added = (next ?? []).filter(rule => !known.has(rule.id) || rule.id === editing);
    const ask = ++asked;
    adds = '';
    if (!added.length || !native) return;
    adds = 'Counting…';
    invoke<{ items: number; bytes: number }>('keep_offline_preview', { rules: saved(added) })
      .then(preview => { if (ask === asked) adds = addsLine(preview, status); })
      .catch(() => { if (ask === asked) adds = ''; });
  }
  async function keep() {
    const next = nextRules();
    if (!next) return;
    await setRules(next);
    if (!message) sheet = null;
  }
  function toggle(id: string) {
    const next = new Set(checked);
    if (next.has(id)) next.delete(id); else next.add(id);
    checked = next;
  }
  function openCleanup() {
    reviewed = { key: status.leftoverKey, bytes: leftoverBytes };
    sheet = 'cleanup';
  }
  async function cleanup() {
    sheet = null;
    await update(() => invoke<OfflineStatus>('keep_offline_remove_leftovers', { key: reviewed.key }));
  }

  const pill = $derived(pagePill(status));
  const e = $derived(estimate(status));
  const progress = $derived(filling(status));
  const leftoverBytes = $derived(status.leftovers.reduce((sum, item) => sum + item.bytes, 0));
  const budgetBar = $derived.by(() => {
    const needed = status.bytes;
    if (!e.fits) return { rulesPct: 100, freePct: 0, over: true };
    if (e.left === null) return { rulesPct: 0, freePct: 0, over: false };
    const left = Math.max(0, e.left);
    const projectedBudget = needed + left;
    if (projectedBudget <= 0) return { rulesPct: 0, freePct: 100, over: false };
    const rulesPct = Math.min(95, Math.max(needed > 0 ? 4 : 0, Math.round((needed / projectedBudget) * 100)));
    return { rulesPct, freePct: Math.max(0, 100 - rulesPct), over: false };
  });
  function inspectRule(rule: RuleView, open = true) {
    const ruleId = rule.id;
    studio.inspect({
      id: `keep-offline-rule-${ruleId}`,
      eyebrow: 'Keep offline rule',
      title: rule.label,
      subtitle: ruleLine(rule),
      tone: 'accent',
      facts: [
        { label: 'Version', value: status.version === 'edited' ? 'Edited versions' : 'Originals' },
        { label: 'Include videos', value: status.includeVideos ? 'Yes' : 'No' },
        { label: 'Status', value: pill[1], tone: pill[0] === 'ok' ? 'ok' : 'muted' },
      ],
      path: status.target || undefined,
      note: 'Copies are real files stored in your chosen folder so they open in any app offline.',
      actions: [{
        label: 'Edit rule…',
        primary: true,
        run: () => {
          const current = status.rules.find(item => item.id === ruleId);
          if (current) openRule(current);
          else studio.clearInspector();
        },
      }],
    }, open);
  }
  $effect(() => {
    const rules = status.rules;
    void [status.version, status.includeVideos, status.target, pill];
    const currentId = untrack(() => studio.inspector?.id ?? null);
    if (!currentId || !currentId.startsWith('keep-offline-rule-')) return;
    const ruleId = currentId.slice('keep-offline-rule-'.length);
    const live = rules.find(item => item.id === ruleId);
    if (live) inspectRule(live, false);
    else studio.clearInspector();
  });
</script>

<section class="page" aria-labelledby="ko-title" aria-busy={busy}>
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="ko-title" data-tauri-drag-region>Keep offline</h1>
    <span class="pill {pill[0]}" role="status"><i aria-hidden="true"></i>{pill[1]}</span>
    {#if busy}<span class="spin" role="status" aria-label="Working…"></span>{/if}
    <span class="sp" data-tauri-drag-region></span>
    <button class="btn primary" disabled={busy || !native} onclick={() => openRule()}><Icon name="plus" />Add Rule…</button>
  </header>
  <div class="body">
    <AppBanners />
    {#if message && !sheet}<div class="inline-msg" role="status"><p><ErrorText text={message} /></p><button class="btn small quiet" onclick={() => { message = ''; }}>Dismiss</button></div>{/if}
    {#if status.code && status.state !== 'away'}
      <div class="inline-msg error" role="status">
        <p><ErrorText text={explain(status.code)} /></p>
        {#if status.code === 'keep_offline_folder_backed_up'}
          <button class="btn small" disabled={busy || !native} onclick={() => update(() => invoke<OfflineStatus>('keep_offline_choose_folder'))}>Choose Another Folder…</button>
        {/if}
      </div>
    {/if}
    {#if status.state === 'nospace'}
      <div class="inline-msg error" role="alert">
        <p>Your rules need {formatBytes(status.bytes)}, and this disk has {formatBytes(status.free)} free. Nothing more is copied until they fit. Remove a rule, or keep the copies on a bigger drive.</p>
        <button class="btn small" disabled={busy} onclick={() => update(() => invoke<OfflineStatus>('keep_offline_choose_folder'))}>Choose Another Folder…</button>
      </div>
    {/if}
    {#if status.state === 'away'}
      <div class="inline-msg" role="status">
        <p>You’re away from home. Everything already copied opens as usual. New matches are copied when you’re back on your home network, or anywhere with Remote access on a Frameleaf Cloud plan.</p>
        {#if onremote}<button class="btn small" onclick={onremote}>About Remote Access</button>{/if}
      </div>
    {/if}
    {#if status.state === 'filling' || status.state === 'paused'}
      <div>
        <div class="group">
          <div class="row top">
            <span class="ic" aria-hidden="true"><Icon name="offline" /></span>
            <span class="l">
              <b>{progress.title}</b>
              <span class="row-progress">
                <span class="progress" role="progressbar" aria-valuenow={progress.percent} aria-valuemin="0" aria-valuemax="100" aria-label="Copied"><span style="width:{progress.percent}%"></span></span>
                <small>{progress.line}</small>
              </span>
            </span>
            {#if status.state === 'paused'}<button class="btn primary" disabled={busy} onclick={() => update(() => invoke<OfflineStatus>('keep_offline_control', { action: 'resume' }))}>Resume</button>
            {:else}<button class="btn" disabled={busy} onclick={() => update(() => invoke<OfflineStatus>('keep_offline_control', { action: 'pause' }))}>Pause</button>{/if}
          </div>
        </div>
      </div>
    {/if}
    {#if !status.rules.length}
      <div>
        <div class="group">
          <div class="row">
            <span class="ic" aria-hidden="true"><Icon name="offline" /></span>
            <span class="l"><b>Keep photos on this computer for when you’re offline</b><small>Choose albums, a star rating or dates. Matching originals are copied here and kept up to date as your library changes.</small></span>
            <button class="btn primary" disabled={busy || !native} onclick={() => openRule()}>Add Rule…</button>
          </div>
        </div>
        <p class="foot">Copies are real files in a folder you choose, so they open in any app, even with no connection.</p>
      </div>
    {:else}
      <div>
        <div class="group-head"><h2 class="group-title">Keep these on this computer</h2></div>
        <div class="ko-rules-grid">
          {#each status.rules as rule (rule.id)}
            <div class="ko-rule-card">
              <button type="button" class="row-open ko-rule-top" onclick={() => inspectRule(rule)}>
                <span class="ko-rule-badge" aria-hidden="true"><Icon name={icons[rule.kind]} /></span>
                <span class="ko-rule-meta">
                  <b>{rule.label}</b>
                  <small>{ruleLine(rule)}</small>
                </span>
              </button>
              <div class="ko-rule-acts">
                <button class="btn small quiet" disabled={busy} onclick={() => openRule(rule)}>Edit…</button>
                <button class="btn small quiet" disabled={busy} onclick={() => setRules(status.rules.filter(item => item.id !== rule.id))}>Remove</button>
              </div>
            </div>
          {/each}
        </div>
        <p class="foot">A photo that matches more than one rule is kept once. New Locked or hidden photos are never copied; anything locked or hidden later stays listed below so you can remove its copy yourself.</p>
      </div>
    {/if}
    <div>
      <div class="group-head"><h2 class="group-title">Where and how much</h2></div>
      <div class="ko-budget" style="margin-bottom:12px;">
        <div class="ko-budget-head">
          <div class="tnum">
            <b>{formatBytes(status.bytes)}</b>
            <span class="muted" style="margin-left:6px;font-size:12px;">needed · {status.items.toLocaleString('en-US')} photos and videos</span>
          </div>
          <span class="tnum" style="font-size:12px;font-weight:600;color:{!e.fits ? 'var(--danger)' : e.left === null ? 'var(--muted)' : 'var(--accent-ink)'};">
            {!e.fits
              ? `${formatBytes(e.short)} short on ${status.disk || 'disk'}`
              : e.left === null
                ? 'Available space unknown'
                : `${formatBytes(e.left)} left on ${status.disk || 'disk'}`}
          </span>
        </div>
        <div class="ko-budget-bar" role="img" aria-label="Local disk budget for offline rules">
          {#if budgetBar.rulesPct > 0}
            <div class="ko-budget-seg" class:rules={!budgetBar.over} class:over={budgetBar.over} style="width:{budgetBar.rulesPct}%"></div>
          {/if}
          {#if budgetBar.freePct > 0}
            <div class="ko-budget-seg free" style="width:{budgetBar.freePct}%"></div>
          {/if}
        </div>
      </div>
      <div class="group">
        <div class="tile">
          <div>
            <span>Your rules need</span>
            <b>{formatBytes(status.bytes)}</b>
            <small>{status.items.toLocaleString('en-US')} photos and videos</small>
          </div>
          <div>
            <span>Free on this disk</span>
            <b>{formatBytes(e.free)}</b>
            <small>{status.disk}</small>
          </div>
          <div>
            <span>Left after copying</span>
            <b class={e.fits ? 'good' : 'bad'}>{e.fits ? formatBytes(e.left) : 'Doesn’t fit'}</b>
            <small>{e.fits ? 'Copying stops before the disk is 95% full' : `${formatBytes(e.short)} short`}</small>
          </div>
        </div>
        <div class="row">
          <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
          <span class="l"><b>Folder</b><small>{status.target} · one folder per album, then by date</small></span>
          <button class="btn" disabled={busy || !native} onclick={() => update(() => invoke<OfflineStatus>('keep_offline_choose_folder'))}>Change…</button>
        </div>
        <div class="row">
          <span class="l"><b>Copy</b><small>Originals are the files as they came from the camera.</small></span>
          <select style="width:auto;flex:none" aria-label="Copy" value={status.version} disabled={busy || !native}
            onchange={event => update(() => invoke<OfflineStatus>('keep_offline_set_options', { includeVideos: status.includeVideos, version: event.currentTarget.value }))}>
            <option value="original">Originals</option>
            <option value="edited">Edited versions</option>
          </select>
        </div>
        <div class="row">
          <span class="l"><b>Include videos</b><small>Videos are {formatBytes(status.videoBytes)} of the total.</small></span>
          <button class="toggle" role="switch" aria-checked={status.includeVideos} aria-label="Include videos" disabled={busy || !native}
            onclick={() => update(() => invoke<OfflineStatus>('keep_offline_set_options', { includeVideos: !status.includeVideos, version: status.version }))}></button>
        </div>
      </div>
    </div>
    <div>
      <div class="group-head">
        <h2 class="group-title">No longer in your rules</h2>
        {#if status.leftovers.length}<button class="btn" disabled={busy} onclick={openCleanup}><Icon name="trash" />Remove These Files…</button>{/if}
      </div>
      <div class="group">
        {#if !status.leftovers.length}
          <div class="empty">Nothing here. When a photo stops matching your rules, or becomes Locked or hidden in your library, its copy stays on this computer and is listed here until you remove it.</div>
        {:else}
          {#each status.leftovers as leftover, index (index)}
            {@const row = leftoverRow(leftover)}
            <div class="row">
              <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
              <span class="l"><b>{row.title}</b><small>{row.reason} · {formatBytes(leftover.bytes)}</small></span>
              <button class="btn quiet" disabled={busy || !native} onclick={() => run(() => invoke('keep_offline_show', { folder: leftover.folder }))}>Show in {fileManager}</button>
            </div>
          {/each}
        {/if}
      </div>
      <p class="foot">
        {status.leftovers.length
          ? `${formatBytes(leftoverBytes)} in all. Removing deletes only the copies on this computer; your library isn’t touched.`
          : 'Frameleaf never deletes a copy on its own, and nothing you remove here is removed from your library.'}
      </p>
    </div>
  </div>
</section>

{#if sheet === 'rule'}
  <Sheet title="Keep offline" wide {busy} error={message} onclose={() => { sheet = null; }} onsubmit={keep}>
    <div class="seg" role="group" aria-label="Rule" style="margin-bottom:16px">
      {#each [['album', 'Albums'], ['rating', 'Star rating'], ['dates', 'Dates']] as [id, label] (id)}
        <button type="button" aria-pressed={kind === id} class:on={kind === id} onclick={() => { kind = id as RuleKind; }}>{label}</button>
      {/each}
    </div>
    {#if kind === 'album'}
      {#if albums === null}
        <p class="muted">Finding your albums…</p>
      {:else if !albums.length}
        <p class="muted">You have no albums yet. Make one in your library, or keep photos by star rating or dates.</p>
      {:else}
        <div class="list">
          {#each albums as album (album.id)}
            <label class="row check">
              <input type="checkbox" checked={checked.has(album.id)} disabled={busy} onchange={() => toggle(album.id)} />
              <span class="l">
                <b>{album.name}</b>
                <small>{album.items.toLocaleString('en-US')} items{albumKept(status.rules, album.id) ? ' · already kept offline' : ''}</small>
              </span>
            </label>
          {/each}
        </div>
      {/if}
    {:else if kind === 'rating'}
      <label for="ko-stars">Rated at least</label>
      <select id="ko-stars" bind:value={stars} disabled={busy}>
        {#each [1, 2, 3, 4, 5] as n (n)}
          <option value={n}>{'★'.repeat(n)} {n === 5 ? '5 stars' : `${n} stars and up`}</option>
        {/each}
      </select>
    {:else}
      <div class="two">
        <span>
          <label for="ko-from">Taken from</label>
          <input id="ko-from" type="date" bind:value={from} max={to || undefined} disabled={busy} />
        </span>
        <span>
          <label for="ko-to">To</label>
          <input id="ko-to" type="date" bind:value={to} min={from || undefined} disabled={busy} />
        </span>
      </div>
    {/if}
    {#if adds}<p class="muted">{adds}</p>{/if}
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { sheet = null; }}>Cancel</button>
      <button class="btn primary" type="submit" disabled={busy || !nextRules()}>Keep Offline</button>
    {/snippet}
  </Sheet>
{:else if sheet === 'cleanup'}
  <Sheet title="Remove these copies from this computer?" {busy} onclose={() => { sheet = null; }} onsubmit={cleanup}>
    <p>{formatBytes(reviewed.bytes)} of copies on this computer go to the {platform === 'windows' ? 'Recycle Bin' : 'Bin'}. Your library isn’t changed.</p>
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { sheet = null; }}>Cancel</button>
      <button class="btn danger" type="submit" disabled={busy}>Remove Copies</button>
    {/snippet}
  </Sheet>
{/if}
