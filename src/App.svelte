<script lang="ts">
  import ErrorText from './ErrorText.svelte';
  import { onMount, setContext, tick, type Component, type Snippet } from 'svelte';
  import { invoke, isTauri } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import mark from './mark.svg';
  import Icon from './Icon.svelte';
  import Sheet from './Sheet.svelte';
  import LibrarySwitcher from './LibrarySwitcher.svelte';
  import Welcome from './pages/Welcome.svelte';
  import Overview from './pages/Overview.svelte';
  import PhotoDrop from './PhotoDrop.svelte';
  import { initials, hostOf } from './ui-state';
  import { connectionError, errorCopy } from './errors';
  import StepUp from './StepUp.svelte';
  import { keptVerification, savedSignInState, savedSignInView, type Restored } from './connection-state';
  import type { Connection, SetupStatus, ServerSummary, CloudAccount } from './server-types';
  import { noStepUp, stepUpDismissed, summaryStepUpAfter, verificationRequired, type StepOffer, type StepUpState } from './sign-in-steps';
  import { availablePage, pages, restoredPage, shortcutPage, type Page } from './navigation';

  type LazyPage = Exclude<Page, 'overview' | 'ai'>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  type AnyComponent = Component<any>;
  const pageLoaders: Record<LazyPage, () => Promise<{ default: AnyComponent }>> = {
    folders: () => import('./FoldersToBackUp.svelte'),
    sources: () => import('./pages/PhotoSources.svelte'),
    catalogs: () => import('./pages/Catalogs.svelte'),
    'computer-backup': () => import('./pages/ComputerBackup.svelte'),
    manager: () => import('./pages/Manager.svelte'),
    backups: () => import('./pages/Backups.svelte'),
    cloud: () => import('./pages/Cloud.svelte'),
    wallet: () => import('./pages/Wallet.svelte'),
    remote: () => import('./pages/Remote.svelte'),
  };
  const pageIndex = Object.fromEntries(pages.map((id, index) => [id, index + 1])) as Record<Page, number>;

  const lastPageKey = 'frameleaf.last-page.v1';
  const native = isTauri();
  const mac = document.documentElement.classList.contains('platform-mac');
  let connection = $state<Connection | null>(null);
  let importReady = $state(false);
  let setup = $state<SetupStatus | null>(null);
  let summary = $state<ServerSummary | null>(null);
  let cloudAccount = $state<CloudAccount | null>(null);
  let hostActive = $state(false);
  let managerRevision = $state(0);
  let managerPaired = $state(false);
  let page = $state<Page>('overview');
  let navigationRevision = 0;
  let content: HTMLElement;
  let accountButton = $state<HTMLButtonElement>();
  let busy = $state(false);
  let failure = $state('');
  let notice = $state('');
  let updateVersion = $state<string | null>(null);
  let installingUpdate = $state(false);
  let updateError = $state('');
  // FL-872: beta testers opt in here; the choice stays on this computer.
  const betaKey = 'frameleaf.updates.beta';
  let betaUpdates = $state((() => { try { return localStorage.getItem(betaKey) === 'true'; } catch { return false; } })());
  function checkUpdate() {
    return invoke<string | null>('check_desktop_update', { beta: betaUpdates });
  }
  function toggleBeta() {
    betaUpdates = !betaUpdates;
    try { localStorage.setItem(betaKey, String(betaUpdates)); } catch { /* Applies until Frameleaf restarts. */ }
    updateError = '';
    void checkUpdate().then(version => { updateVersion = version; }).catch(() => {});
  }
  let accountMenu = $state(false);
  let signOutSheet = $state(false);
  let librariesOpen = $state(false);
  // Add library: the sign-in screens, over the library in use, until one is approved or it is cancelled.
  let addingLibrary = $state(false);
  let libraryRevision = $state(0);
  // A sign-in left in the credential store with no connection shown (restore failed, or sign-out could not delete it):
  // native connect refuses until it is cleared, so the clear action stays reachable.
  let staleSignIn = $state(false);
  let connectionLocked = $state(false);
  // The saved sign-in is kept while the server is unreachable or wants Two-Step Verification.
  let keptSignIn = $state<'reconnecting' | 'needs-verification' | null>(null);
  const kept = $derived(savedSignInView(connection ? null : keptSignIn));
  let loadedPages = $state<Partial<Record<LazyPage, AnyComponent>>>({});
  const pendingPages = new Map<LazyPage, Promise<void>>();
  function ensurePage(target: Page): Promise<void> {
    if (target === 'overview' || target === 'ai' || loadedPages[target]) return Promise.resolve();
    let loading = pendingPages.get(target);
    if (!loading) {
      loading = pageLoaders[target]()
        .then(mod => { loadedPages = { ...loadedPages, [target]: mod.default }; })
        .catch(() => {})
        .finally(() => { pendingPages.delete(target); });
      pendingPages.set(target, loading);
    }
    return loading;
  }
  $effect(() => { if (connection) void ensurePage(page); });
  const isAdmin = $derived(summary?.me?.isAdmin === true);
  const attentionCount = $derived.by(() => {
    const items = summary?.attention?.items;
    if (!items?.length) return 0;
    const dismissed = new Set(summary?.attention?.dismissed ?? []);
    let count = 0;
    for (const item of items) if (!dismissed.has(item.id)) count += 1;
    return count;
  });
  const explain = connectionError;
  // A saved sign-in that has to be unlocked or cleared before anyone can sign in: one card says so.
  const recovery = $derived((connectionLocked || staleSignIn) && !connection);
  // Update, error and notice banners are shown by each page under its title (AppBanners.svelte).
  const anyBanner = $derived(!!(updateVersion || updateError || failure || notice || recovery));
  const dropHint = $state<{ content: Snippet | null }>({ content: null });
  setContext('photo-drop-hint', dropHint);
  setContext('app-banners', { get shown() { return anyBanner; }, get content() { return banners; } });
  let summaryRequest = 0; // bumped per request and on every sign-in and sign-out: only the latest reply applies
  let lastSummaryAt = 0;
  // The server can refuse the summary until Two-Step Verification; Overview shows the Verify prompt for it.
  let summaryStepUp = $state<StepUpState>(noStepUp);
  let summaryLoading = $state(false);
  async function loadSummary() {
    if (!native || !connection) { summary = null; summaryStepUp = noStepUp; return; }
    // A superseded reply (a newer refresh, or a sign-in or sign-out since) is dropped.
    const asked = ++summaryRequest;
    summaryLoading = !summary;
    let result: ServerSummary | null = null;
    let failed: unknown;
    try { result = await invoke<ServerSummary>('server_summary'); }
    catch (error) { failed = error; }
    if (summaryRequest === asked) {
      lastSummaryAt = Date.now();
      summaryLoading = false;
      summary = result;
      summaryStepUp = summaryStepUpAfter(summaryStepUp, result, failed, () => { summaryStepUp = noStepUp; void loadSummary(); });
      if (result && !availablePage(page, result.me?.isAdmin === true)) page = 'overview';
      if (result) void invoke('tray_refresh').catch(() => {});
    }
  }
  function windowFocus() {
    if (!native || !connection || document.hidden || summaryStepUp.request) return;
    if (Date.now() - lastSummaryAt >= 30_000) void loadSummary();
  }
  async function offlinePhotos() {
    try { await invoke('open_offline_photos'); }
    catch (error) {
      notice = explain(error);
    }
  }

  // The saved sign-in was restored, by this window or by the backend's own reconnect attempt.
  async function showRestored(restored: Connection | null) {
    connection = restored;
    connectionLocked = false; staleSignIn = false; keptSignIn = null;
    const scope = connection?.navigationScope;
    const revision = navigationRevision;
    setup = await invoke<SetupStatus>('worker_setup_status');
    await loadSummary();
    if (scope && connection?.navigationScope === scope && summary?.me && navigationRevision === revision) {
      try { page = restoredPage(localStorage.getItem(lastPageKey), scope, isAdmin); }
      catch { /* The default page is available without storage. */ }
    }
  }
  // While the server does not answer, the backend keeps trying by itself, window shown or not;
  // this window only shows the state and hears the outcome as `connection-restored`.
  function showRestoreFailure(error: unknown) {
    const state = savedSignInState(error);
    connectionLocked = state === 'locked';
    staleSignIn = !connection && state === 'stale';
    keptSignIn = !connection && (state === 'reconnecting' || state === 'needs-verification') ? state : null;
    if (!keptSignIn) failure = explain(error);
    if (keptSignIn === 'needs-verification') void askKeptOffer();
  }
  // What the server asks for before the kept sign-in continues, so the person can verify on that screen.
  // `restore_connection` answers with a bare code; the offer (methods and a transaction) is asked for here.
  let keptOffer = $state<StepOffer | null>(null);
  let keptOfferAsked = $state(false);
  const verify = $derived(keptSignIn === 'needs-verification' && !connection ? keptVerification(keptOffer, keptOfferAsked) : null);
  let keptOfferRequest = 0;
  async function askKeptOffer() {
    const asked = ++keptOfferRequest;
    keptOffer = null; keptOfferAsked = false;
    let offer: StepOffer | null = null;
    let answered = true;
    // No refusal means the server no longer asks: Check again restores the sign-in.
    try { await invoke('saved_sign_in_verification'); answered = false; }
    catch (error) { offer = verificationRequired(error); }
    if (asked !== keptOfferRequest || keptSignIn !== 'needs-verification' || connection) return;
    keptOffer = offer; keptOfferAsked = answered;
  }
  // `background` is an attempt nobody pressed a button for: it leaves the buttons and messages alone.
  async function restoreSaved(retry = false, background = false) {
    if (!background) { busy = true; failure = ''; }
    try { await showRestored(await invoke<Connection | null>('restore_connection', { retry })); }
    catch (error) { showRestoreFailure(error); }
    finally { if (!background) busy = false; }
  }
  // The kept-sign-in screen replaces whatever was shown: its title takes focus so it is read out, again
  // when it changes from reconnecting to needing Two-Step Verification.
  let keptTitle = $state<HTMLHeadingElement>();
  $effect(() => { if (keptSignIn && !connection) void tick().then(() => keptTitle?.focus()); });
  async function retryKept(event: MouseEvent) {
    const button = event.currentTarget as HTMLButtonElement;
    const before = keptSignIn;
    await restoreSaved(true);
    // The button is disabled while Frameleaf tries, which drops keyboard focus: give it back, unless the
    // screen changed and its new title has taken it.
    await tick();
    if (keptSignIn === before && button.isConnected) button.focus();
  }
  function networkBack() {
    if (!connection && keptSignIn === 'reconnecting') void restoreSaved(false, true);
  }
  onMount(() => {
    if (!native) return;
    let disposed = false;
    void checkUpdate()
      .then(version => { if (!disposed) updateVersion = version; })
      .catch(() => {});
    // Frameleaf stays open in the tray for weeks: it looks for an update again every six hours.
    const updateTimer = setInterval(() => {
      if (!installingUpdate) void checkUpdate().then(version => { if (!disposed) updateVersion = version; }).catch(() => {});
    }, 6 * 60 * 60 * 1000);
    const unlisten: UnlistenFn[] = [];
    void (async () => {
      busy = true;
      try {
        unlisten.push(await listen<SetupStatus>('worker-setup', event => { setup = event.payload; }));
        unlisten.push(await listen<string>('tray-open-page', event => { if (connection) go(event.payload, true); }));
        unlisten.push(await listen<{ status: string }[]>('folder-watch', event => { folderNeeds = event.payload.filter(folder => folder.status === 'needs-you').length; }));
        unlisten.push(await listen<string>('tray-action-failed', event => {
          if (event.payload === 'media_copy_exit_blocked') {
            notice = explain(event.payload);
            return;
          }
          failure = explain(event.payload);
          void invoke<SetupStatus>('worker_setup_status').then(value => { setup = value; }).catch(() => {});
        }));
        unlisten.push(await listen<Restored<Connection>>('connection-restored', event => {
          // Signed in or out since the backend started trying: its answer is about a sign-in that is gone.
          if (connection || keptSignIn !== 'reconnecting') return;
          if (event.payload.error) showRestoreFailure(event.payload.error);
          else void showRestored(event.payload.connection).catch(error => { failure = explain(error); });
        }));
        if (disposed) { unlisten.forEach(stop => stop()); return; }
        const host = await invoke<{ backgroundActive: boolean }>('local_host_status');
        hostActive = host.backgroundActive;
        await restoreSaved();
      } catch (error) { failure = explain(error); }
      finally { busy = false; importReady = !disposed; }
    })();
    return () => { disposed = true; clearInterval(updateTimer); unlisten.forEach(stop => stop()); };
  });
  async function installUpdate() {
    if (!updateVersion || installingUpdate) return;
    installingUpdate = true;
    updateError = '';
    try {
      await invoke('install_desktop_update', { version: updateVersion, beta: betaUpdates });
    } catch (error) {
      if (error === 'update_changed') {
        updateVersion = await checkUpdate().catch(() => null);
      }
      updateError = error === 'update_host_active'
        ? 'Your library is running on this computer. Stop it first, then install the update.'
        : error === 'update_library_not_idle'
          ? errorCopy('update_library_not_idle') ?? 'Frameleaf couldn’t install the update. Try again.'
        : typeof error === 'string' && error.startsWith('update_library_stop_')
          ? errorCopy(error) ?? 'Frameleaf couldn’t install the update. Try again.'
        : error === 'update_media_copy_active'
          ? 'A copy to an external drive is still running. Let it finish or cancel it, then install the update.'
          : error === 'update_changed'
            ? updateVersion
              ? `The latest release changed to Frameleaf ${updateVersion}.`
              : 'That update is no longer available.'
            : 'Frameleaf couldn’t install the update. Try again.';
      installingUpdate = false;
    }
  }
  function connected(view: Connection) {
    const revision = ++libraryRevision;
    librariesOpen = false; addingLibrary = false;
    keptSignIn = null;
    summaryRequest += 1; connection = view; setup = null; summary = null; summaryStepUp = noStepUp; failure = ''; notice = ''; page = 'overview'; staleSignIn = false; connectionLocked = false;
    void loadSummary();
    void invoke<SetupStatus>('worker_setup_status').then(value => {
      if (libraryRevision === revision) setup = value;
    }).catch(() => {});
    // The sidebar badge is otherwise set only by the watcher's next event.
    folderNeeds = 0;
    // The command publishes the list as a `folder-watch` event, which sets the badge. Its own
    // answer is not used, so it cannot replace a newer event.
    void invoke('watched_folders').catch(() => {});
  }
  async function signOut() {
    busy = true; failure = '';
    // Sign-out wipes the Photos web data, and on some systems this window's storage with it. What
    // is kept here are this computer's own choices (beta updates, Manager's pending steps), not the
    // library's session: they are put back.
    let kept: [string, string][] = [];
    try { kept = Object.entries(localStorage).filter(([key]) => key !== lastPageKey); } catch { /* Nothing to keep. */ }
    try {
      const result = await invoke<{ remoteRevoked: boolean; localCleared: boolean; photosCleared: boolean }>('sign_out');
      try {
        localStorage.removeItem(lastPageKey);
        for (const [key, value] of kept) if (localStorage.getItem(key) === null) localStorage.setItem(key, value);
      } catch { /* Sign-out still succeeds. */ }
      libraryRevision += 1;
      keptSignIn = null;
      summaryRequest += 1; connection = null; setup = null; summary = null; summaryStepUp = noStepUp; signOutSheet = false; accountMenu = false; page = 'overview'; folderNeeds = 0; staleSignIn = !result.localCleared;
      notice = !result.localCleared ? 'Frameleaf could not finish clearing this computer’s saved sign-in or this library’s offline copies. Unlock your computer’s secure credential store and try again; Frameleaf clears leftover offline copies the next time it starts.' : !result.photosCleared ? 'You are signed out, but the Photos window could not be cleared. Close the Photos window to finish.' : result.remoteRevoked ? 'Signed out. The saved sign-in was removed from this computer.' : 'Signed out on this computer. Your server could not be reached, so it still lists this computer: remove it from your devices on the server when it is back.';
      void invoke('tray_refresh').catch(() => {});
      void tick().then(focusContent);
    } catch (error) { failure = explain(error); }
    finally { busy = false; }
  }
  async function photos() {
    failure = '';
    try { await invoke('open_photos'); } catch (error) { failure = explain(error); }
  }
  function focusContent() {
    const heading = content.querySelector<HTMLElement>('h1');
    heading?.setAttribute('tabindex', '-1');
    (heading ?? content).focus();
  }
  function go(target: string, focus = false) {
    const next = availablePage(target, isAdmin);
    if (!next) return;
    navigationRevision += 1;
    page = next;
    accountMenu = false;
    if (connection?.navigationScope) {
      try { localStorage.setItem(lastPageKey, JSON.stringify({ scope: connection.navigationScope, page })); }
      catch { /* Navigation works without storage. */ }
    }
    void ensurePage(next).then(() => { if (focus && page === next) void tick().then(focusContent); });
  }
  // The account menu: arrow keys, Home and End move between its items; Tab still works.
  function moveInMenu(to: 'first' | 'last' | 1 | -1) {
    const items = [...document.querySelectorAll<HTMLButtonElement>('#account-actions :is([role="menuitem"], [role="menuitemcheckbox"]):not(:disabled)')];
    if (!items.length) return;
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    const next = to === 'first' ? 0 : to === 'last' ? items.length - 1 : (at + to + items.length) % items.length;
    items[next]?.focus();
  }
  function menuKey(event: KeyboardEvent) {
    const to = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : event.key === 'Home' ? 'first' : event.key === 'End' ? 'last' : null;
    if (to === null) return;
    event.preventDefault();
    moveInMenu(to);
  }
  function keydown(event: KeyboardEvent) {
    if (event.defaultPrevented || event.isComposing || document.querySelector('dialog:modal')) return;
    if (event.key === 'Escape' && accountMenu) {
      event.preventDefault();
      accountMenu = false;
      accountButton?.focus();
      return;
    }
    if (!connection || (event.target instanceof HTMLElement &&
      (event.target.isContentEditable || event.target.closest('input, textarea, select')))) return;
    const target = shortcutPage(event, mac);
    if (!target || !availablePage(target, isAdmin)) return;
    event.preventDefault();
    go(target, true);
  }
  let folderNeeds = $state(0);
  const nav: { section: string; items: { id: Page; label: string; icon: string }[]; admin?: boolean }[] = [
    { section: 'My computer', items: [{ id: 'overview', label: 'Overview', icon: 'overview' }, { id: 'folders', label: 'Folders to back up', icon: 'folder' }, { id: 'sources', label: 'Photo sources', icon: 'sources' }, { id: 'catalogs', label: 'Catalogs', icon: 'catalog' }, { id: 'ai', label: 'AI processing', icon: 'ai' }, { id: 'computer-backup', label: 'Computer backup', icon: 'cloud-up' }] },
    { section: 'Server', items: [{ id: 'manager', label: 'Manager', icon: 'server' }, { id: 'backups', label: 'Recovery points', icon: 'backup' }] },
    { section: 'Frameleaf Cloud', admin: true, items: [{ id: 'cloud', label: 'Account & plan', icon: 'cloud' }, { id: 'wallet', label: 'AI credit', icon: 'wallet' }, { id: 'remote', label: 'Remote access', icon: 'globe' }] },
  ];
</script>

{#snippet banners()}
  {#if updateVersion || updateError}
    <div class="inline-msg">
      <p role="status">{updateError || (installingUpdate ? 'Installing the update…' : `Frameleaf ${updateVersion} is available.`)}</p>
      {#if updateVersion}<button class="btn" disabled={installingUpdate} onclick={installUpdate}>Install and restart</button>{/if}
      {#if updateVersion}<button class="btn quiet" disabled={!native} onclick={() => { void invoke('open_external', { url: 'https://github.com/Frameleaf/frameleaf-desktop/releases' }).catch(() => {}); }}>What’s new</button>{/if}
      <button class="btn quiet" disabled={installingUpdate} onclick={() => { updateVersion = null; updateError = ''; }}>Later</button>
    </div>
  {/if}
  {#if failure && !recovery}<div class="inline-msg error" role="alert"><p><ErrorText text={failure} /></p>{#if connection}<button class="btn" disabled={busy || !native} onclick={() => { signOutSheet = true; }}>Clear saved sign-in</button>{/if}<button class="btn quiet" onclick={() => { failure = ''; }}>Dismiss</button></div>{/if}
  {#if notice}<div class="inline-msg" role="status"><p><ErrorText text={notice} /></p><button class="btn quiet" onclick={() => { notice = ''; }}>Dismiss</button></div>{/if}
  {#if recovery}
    <!-- One card: what went wrong with the saved sign-in, and every way on from it. -->
    <div class="inline-msg" class:error={!!failure} role={failure ? 'alert' : 'status'}>
      <p><b>{staleSignIn ? 'A saved sign-in is still on this computer' : 'Your saved sign-in is locked'}</b><br />{#if failure}<ErrorText text={failure} />{:else}{staleSignIn ? 'Restore it, or clear it before connecting to a server.' : 'Unlock it to carry on where you left off.'}{/if}</p>
      <div class="actions">
        <button class="btn" disabled={busy} onclick={() => restoreSaved(true)}>Restore saved server sign-in</button>
        <button class="btn" disabled={busy} onclick={offlinePhotos}>Offline albums</button>
        {#if staleSignIn}<button class="btn" disabled={busy || !native} onclick={() => { signOutSheet = true; }}>Clear saved sign-in</button>{/if}
        {#if failure}<button class="btn quiet" onclick={() => { failure = ''; }}>Dismiss</button>{/if}
      </div>
    </div>
  {/if}
{/snippet}

<svelte:head><title>Frameleaf</title></svelte:head>
<svelte:window onkeydown={keydown} ononline={networkBack} onfocus={windowFocus} onpointerdown={event => { if (accountMenu && !(event.target as Element | null)?.closest?.('.acct-wrap')) accountMenu = false; }} />
<a class="skip-link" href="#main-content" onclick={event => { event.preventDefault(); focusContent(); }}>Skip to main content</a>
<div class="app">
  {#if connection && !addingLibrary}
    <nav class="sidebar" aria-label="Sidebar">
      <div class="drag" data-tauri-drag-region></div>
      <div class="brand" data-tauri-drag-region><img src={mark} alt="" />Frameleaf</div>
      <div class="nav-list">
        {#each nav as group (group.section)}
          {#if !group.admin || isAdmin}
            <div class="sec">{group.section}</div>
            {#each group.items as item (item.id)}
              <button class="nav-item" class:on={page === item.id} aria-current={page === item.id ? 'page' : undefined} aria-keyshortcuts={pageIndex[item.id] <= 9 ? `${mac ? 'Meta' : 'Control'}+${pageIndex[item.id]}` : undefined} onpointerenter={() => { void ensurePage(item.id); }} onfocus={() => { void ensurePage(item.id); }} onclick={event => go(item.id, event.detail === 0)}>
                <Icon name={item.icon} />{item.label}
                {#if item.id === 'manager' && managerPaired}<span class="dot" aria-label="Paired"></span>{/if}
                {#if item.id === 'catalogs'}<span class="soon">April</span>{/if}
                {#if item.id === 'folders' && folderNeeds}<span class="badge" aria-label="{folderNeeds} {folderNeeds === 1 ? 'folder needs' : 'folders need'} you">{folderNeeds}</span>{/if}
                {#if item.id === 'overview' && attentionCount}<span class="badge" aria-label="{attentionCount} items need attention">{attentionCount}</span>{/if}
              </button>
            {/each}
          {/if}
        {/each}
        <div class="acct-wrap" style="margin-top:auto;position:relative">
          <button class="acct" aria-haspopup="menu" aria-controls="account-actions" aria-expanded={accountMenu} bind:this={accountButton} onclick={() => { accountMenu = !accountMenu; if (accountMenu) void tick().then(() => moveInMenu('first')); }} onkeydown={event => { if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); accountMenu = true; void tick().then(() => moveInMenu(event.key === 'ArrowDown' ? 'first' : 'last')); } }}>
            <span class="av" aria-hidden="true">{initials(connection.name)}</span>
            <span class="who"><b>{connection.name}</b><small>{hostOf(connection.server)}</small></span>
          </button>
          <div id="account-actions" class="acct-menu" role="menu" aria-label="Account" tabindex="-1" hidden={!accountMenu} onkeydown={menuKey}>
            <div class="acct-info">{connection.name}{summary?.me?.email ? ` · ${summary.me.email}` : ''}<br />{connection.server}{isAdmin ? ' · Administrator' : ''}</div>
            <button role="menuitem" onclick={() => { accountMenu = false; accountButton?.focus(); void photos(); }} disabled={busy || connection.state === 'identity-changed'}>Open Photos</button>
            <button role="menuitem" onclick={() => { accountMenu = false; accountButton?.focus(); void offlinePhotos(); }} disabled={busy || connection.state === 'identity-changed'}>Offline albums</button>
            <button role="menuitem" onclick={() => { accountMenu = false; accountButton?.focus(); librariesOpen = true; }} disabled={busy || !native}>Your libraries…</button>
            <button role="menuitemcheckbox" aria-checked={betaUpdates} onclick={toggleBeta} disabled={!native}>Beta updates{#if betaUpdates}<span aria-hidden="true"> ✓</span>{/if}</button>
            <button role="menuitem" onclick={() => { accountMenu = false; accountButton?.focus(); signOutSheet = true; }} disabled={busy}>Sign out…</button>
          </div>
        </div>
      </div>
    </nav>
  {/if}
  <main id="main-content" class="content" tabindex="-1" bind:this={content}>
    {#if !native}<p class="preview" role="status">Desktop setup preview. Open the installed app to connect securely.</p>{/if}
    {#key libraryRevision}
    {#if native && importReady}
      {#key !!connection}
        <PhotoDrop connected={!!connection} />
      {/key}
    {/if}
    {#if kept.panel && !addingLibrary}
      <div class="welcome">
        <header class="tbar" data-tauri-drag-region><h1 data-tauri-drag-region>Frameleaf</h1></header>
        <div class="wrap" data-saved-sign-in={keptSignIn}>
          <div class="logo"><img src={mark} alt="" /><span>Frameleaf</span></div>
          {#if anyBanner}<div class="banners">{@render banners()}</div>{/if}
          <h2 tabindex="-1" bind:this={keptTitle}>{kept.panel.title}</h2>
          <p class="sub" role="status">{kept.panel.detail}</p>
          {#if verify?.hint}<p class="sub" role="status">{verify.hint}</p>{/if}
          {#if verify && keptOffer}
            {#key keptOffer.transaction}<StepUp offer={keptOffer} retry={() => { void restoreSaved(true); }} onclose={() => { keptOffer = null; keptOfferAsked = false; }} />{/key}
          {/if}
          <div class="actions kept-actions">
            <button class="btn" class:primary={!verify?.verifyHere && !verify?.signOutFirst} disabled={busy} onclick={retryKept}>{kept.panel.retry}</button>
            <button class="btn" disabled={busy} onclick={offlinePhotos}>Offline albums</button>
            <button class="btn" class:quiet={!verify?.signOutFirst} class:primary={verify?.signOutFirst} disabled={busy} onclick={() => { signOutSheet = true; }}>Sign out…</button>
            {#if native && !hostActive}<button class="btn quiet" disabled={busy} onclick={() => { librariesOpen = true; }}>Your libraries…</button>{/if}
          </div>
        </div>
      </div>
    {:else if !connection || addingLibrary}
      <Welcome {native} {hostActive} {cloudAccount} librariesBusy={busy} addLibrary={addingLibrary} oncanceladd={addingLibrary ? () => { addingLibrary = false; } : undefined} onlibraries={native && !hostActive && !addingLibrary ? () => { librariesOpen = true; } : undefined} onlocked={() => { connectionLocked = true; }} onconnected={connected} oncloudaccount={account => { cloudAccount = account; }} onhostactive={active => { hostActive = active; }} onmanagerchange={() => { managerRevision += 1; }} {managerRevision} onmanagerstate={paired => { managerPaired = paired; }} />
    {:else if page === 'overview' || page === 'ai'}
      <Overview {connection} {setup} {summary} {native} loading={summaryLoading} stepUp={summaryStepUp.request} onstepupclose={() => { summaryStepUp = stepUpDismissed; }} section={page === 'ai' ? 'ai' : 'all'} onsetup={value => { setup = value; }} onconnection={value => { connection = value; }} onrefresh={loadSummary} onsignout={() => { signOutSheet = true; }} onopen={target => go(target, true)} />
    {:else if page === 'folders'}
      {#if loadedPages.folders}{@const FoldersPage = loadedPages.folders}<FoldersPage />{/if}
    {:else if page === 'catalogs'}
      {#if loadedPages.catalogs}{@const CatalogsPage = loadedPages.catalogs}<CatalogsPage onopen={(target: string) => go(target, true)} />{/if}
    {:else if page === 'sources'}
      {#if loadedPages.sources}{@const SourcesPage = loadedPages.sources}<SourcesPage />{/if}
    {:else if page === 'computer-backup'}
      {#if loadedPages['computer-backup']}{@const ComputerBackupPage = loadedPages['computer-backup']}<ComputerBackupPage {native} />{/if}
    {:else if page === 'manager'}
      {#if loadedPages.manager}{@const ManagerPage = loadedPages.manager}{#key managerRevision}<ManagerPage onstate={(paired: boolean) => { managerPaired = paired; }} />{/key}{/if}
    {:else if page === 'backups'}
      {#if loadedPages.backups}{@const BackupsPage = loadedPages.backups}{#key managerRevision}<BackupsPage onstate={(paired: boolean) => { managerPaired = paired; }} />{/key}{/if}
    {:else if page === 'cloud'}
      {#if loadedPages.cloud}{@const CloudPage = loadedPages.cloud}<CloudPage {native} />{/if}
    {:else if page === 'wallet'}
      {#if loadedPages.wallet}{@const WalletPage = loadedPages.wallet}<WalletPage {native} />{/if}
    {:else if page === 'remote'}
      {#if loadedPages.remote}{@const RemotePage = loadedPages.remote}<RemotePage {native} {summary} {connection} onrefresh={loadSummary} />{/if}
    {/if}
    {/key}
  </main>
</div>
{#if librariesOpen}<LibrarySwitcher onclose={() => { librariesOpen = false; }} onactivate={connected} onadd={() => { librariesOpen = false; addingLibrary = true; }} />{/if}
{#if signOutSheet}
  <Sheet title={connection ? `Sign out of “${hostOf(connection.server)}”?` : 'Clear the saved sign-in?'} kind="warning" {busy} error={failure} onclose={() => { signOutSheet = false; }} onsubmit={signOut}>
    <p>Frameleaf removes the saved sign-in for this library and asks the server to end this computer’s session. Photo imports and AI processing for this library stop, and its offline copies are removed from this computer.</p>
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { signOutSheet = false; }}>Cancel</button>
      <button class="btn danger" type="submit" disabled={busy || !native}>{busy ? 'Signing out…' : 'Sign out'}</button>
    {/snippet}
  </Sheet>
{/if}
