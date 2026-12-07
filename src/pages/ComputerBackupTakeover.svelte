<script lang="ts">
  // FL-1868: bringing another computer's backups here, as approved in the mock on FL-1868. How far it got
  // comes from `view.restoring`, so it carries on where it was after the app closes.
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import Icon from '../Icon.svelte';
  import { errorCode } from '../errors';
  import Sheet from '../Sheet.svelte';
  import { formatBytes, restoredLine, shownPath, takeoverEnded, takeoverStage, when, type BackupDate, type ComputerBackupView, type Machine, type Place, type Restored } from '../computer-backup';

  let { view, native, busy, failure, done = $bindable(), line = $bindable(), act, load, onclose, ondisconnect, onfiles, onschedule }: {
    view: ComputerBackupView; native: boolean; busy: boolean; failure: string;
    /** The folders were put back, or left for now, and what that did. */
    done: boolean; line: string;
    act: (work: () => Promise<unknown>) => Promise<void>; load: () => Promise<void>;
    onclose: () => void; ondisconnect: () => void; onfiles: () => void; onschedule: () => void;
  } = $props();
  const STEPS = ['Connect Cloud', 'Choose computer', 'Recovery key', 'Choose folders'];

  // A link made now is shown as connected before the next step.
  // svelte-ignore state_referenced_locally
  let seen = $state(view.restoring !== null);
  const stage = $derived(done ? 'done' : takeoverStage(view.restoring, seen));
  const step = $derived({ connect: 1, choose: 2, waiting: 2, key: 3, folders: 4, done: 5 }[stage]);

  // The owner's answer is looked for every 15 seconds while this page is open, and at once with Check now.
  let checking = $state(false);
  let checkedAt = $state<number | null>(null);
  let clockNow = $state(Date.now());
  async function check(asked = false) {
    if (!view.restoring?.asked || checking) return;
    checking = true;
    try {
      await invoke('computer_backup_takeover_check');
      checkedAt = Date.now();
      await load();
    } catch (error) {
      // A look nobody asked for fails quietly and is tried again; one that was asked for says why.
      if (asked) await act(() => Promise.reject(error));
    } finally { checking = false; }
  }
  const checkedLine = $derived.by(() => {
    if (checking) return 'Checking for your approval…';
    if (checkedAt === null) return 'Not approved yet. Frameleaf checks every few seconds while this page is open.';
    const minutes = Math.floor((clockNow - checkedAt) / 60_000);
    return `Not approved yet. Checked ${minutes < 1 ? 'just now' : minutes === 1 ? 'a minute ago' : `${minutes} minutes ago`}.`;
  });
  onMount(() => {
    const timer = setInterval(() => { if (document.hidden) return; clockNow = Date.now(); void check(); }, 15_000);
    return () => clearInterval(timer);
  });

  // ---- choose a computer
  let machines = $state<Machine[] | null>(null);
  let from = $state('');
  let looked = $state(false);
  const look = () => act(async () => {
    looked = true;
    machines = await invoke<Machine[]>('computer_backup_takeover_machines');
    from = machines[0]?.instanceId ?? '';
  });
  $effect(() => {
    if (stage === 'choose' && !looked) void look();
    if (stage === 'waiting') { machines = null; looked = false; }
  });

  // ---- the recovery key
  let code = $state('');
  let passphrase = $state('');
  let asking = $state(false);
  const open = (command: string, args: Record<string, string>) => act(async () => {
    dates = await invoke<BackupDate[]>(command, args);
    code = ''; passphrase = ''; asking = false;
  });

  // ---- folders
  let dates = $state<BackupDate[] | null>(null);
  let chosen = $state('');
  let places = $state<Place[]>([]);
  let on = $state<Record<string, boolean>>({});
  const names = $derived(places.filter(place => place.path && on[place.name]).map(place => place.name));
  const bytes = $derived(places.filter(place => names.includes(place.name)).reduce((sum, place) => sum + place.size, 0));
  async function show() {
    places = chosen ? await invoke<Place[]>('computer_backup_takeover_folders', { backup: chosen }) : [];
    on = Object.fromEntries(places.map(place => [place.name, on[place.name] ?? !!place.path]));
  }
  let opened = $state(false);
  let tried = $state(false);
  const openBackups = () => act(async () => {
    tried = true;
    dates ??= await invoke<BackupDate[]>('computer_backup_backups');
    chosen ||= dates[0]?.key ?? '';
    await show();
    opened = true;
  });
  $effect(() => { if (stage === 'folders' && !tried) void openBackups(); });
  const own = (place: Place) => view.folders.some(folder => !folder.photos && folder.name === place.name && folder.path === place.path);
  const goesTo = (place: Place) => own(place) ? `To this computer’s ${place.name}` : `To ${shownPath(place.path ?? '', view.os)}`;
  const pick = (name: string) => act(async () => {
    if (await invoke<boolean>('computer_backup_takeover_pick', { name })) { on[name] = true; await show(); on[name] = true; }
  });
  const restore = () => act(async () => {
    line = restoredLine(await invoke<Restored>('computer_backup_takeover_restore', { backup: chosen, names }));
    done = true;
  });
  const leave = () => act(async () => { await invoke('computer_backup_takeover_leave'); onclose(); });
</script>

{#snippet row(icon: string, title: string, sub: string)}
  <span class="ic" aria-hidden="true"><Icon name={icon} /></span>
  <span class="l"><b>{title}</b><small>{sub}</small></span>
{/snippet}

{#if stage !== 'done'}
  <div class="path" aria-label="Restore steps">
    {#each STEPS as label, index (label)}<span class:on={index + 1 === step}>{index + 1 < step ? '✓ ' : `${index + 1}. `}{label}</span>{/each}
  </div>
{/if}

{#if stage === 'connect'}
  <div>
    <div class="group">
      <div class="row">
        {#if view.restoring}
          {@render row('check', 'Connected to Frameleaf Cloud', `“${view.computer}” is added to your Frameleaf account as its own computer.`)}
        {:else if view.connecting}
          {@render row('open', 'Finish in your browser', `Frameleaf Cloud opened in your browser. Sign in and approve this computer. Check the code matches: ${view.connecting}`)}
          <span class="pill wait"><i aria-hidden="true"></i>Waiting…</span>
          <button class="btn quiet" onclick={() => act(() => invoke('computer_backup_connect_again'))}>Open again</button>
        {:else}
          {@render row('cloud', 'Connect to Frameleaf Cloud', `Sign in to your Frameleaf account in your browser to add “${view.computer}”. The app never sees your Cloud password.`)}
          <button class="btn primary" disabled={busy || !native} onclick={() => act(() => invoke('computer_backup_connect', { restore: true }))}>Continue in browser…</button>
        {/if}
      </div>
    </div>
    <p class="foot">The app never sees your Cloud password.</p>
  </div>
  <div class="actions end">
    <button class="btn quiet" disabled={busy} onclick={() => act(async () => { await invoke('computer_backup_cancel_connect'); await invoke('computer_backup_takeover_leave'); onclose(); })}>Cancel</button>
    <button class="btn primary" disabled={busy || !view.restoring} onclick={() => { seen = true; }}>Continue</button>
  </div>
{:else if stage === 'choose'}
  <div>
    <div class="group-head"><h2 class="group-title">Which computer’s backups?</h2></div>
    <div class="group">
      {#each machines ?? [] as machine (machine.instanceId)}
        <label class="row">
          <input type="radio" name="takeover-from" checked={from === machine.instanceId} onchange={() => { from = machine.instanceId; }} />
          {@render row('computer', machine.name, `Last backup ${when(machine.lastBackupAt)}`)}
        </label>
      {:else}
        <div class="row"><span class="l"><small>{machines === null ? 'Looking in your account…' : 'No other computer in this account has backups in Frameleaf Cloud.'}</small></span>{#if machines === null && !busy}<button class="btn" onclick={look}>Try again</button>{/if}</div>
      {/each}
    </div>
    <p class="foot">{#if view.restoring?.ended}{takeoverEnded(view.restoring.ended)}{:else}The old computer stops backing up when you approve. Its backups carry on from this computer. If the old computer is still in use, it can no longer back up or restore.{/if}</p>
  </div>
  <div class="actions end">
    <button class="btn quiet" disabled={busy} onclick={leave}>Back</button>
    <button class="btn primary" disabled={busy || !from} onclick={() => act(() => invoke('computer_backup_takeover_ask', { instanceId: from }).catch(async error => {
      // Another computer's request is waiting: show that one, by its name, with why.
      if (errorCode(error) === 'computer_backup_takeover_asked') await load();
      throw error;
    }))}>Ask to restore from this computer</button>
  </div>
{:else if stage === 'waiting'}
  <div>
    <div class="group">
      <div class="row">
        {@render row('open', 'Approve this in Frameleaf Cloud', `We’ve emailed you. Open your Frameleaf Cloud account and approve this computer taking over the backups of “${view.restoring?.asked?.name ?? ''}”. The request ends after three days.`)}
        <span class="pill wait"><i aria-hidden="true"></i>Waiting…</span>
        <button class="btn primary" disabled={!native} onclick={() => act(() => invoke('computer_backup_takeover_open'))}>Open account</button>
      </div>
      <div class="row">
        <span class="l"><small role="status">{checkedLine}</small></span>
        <button class="btn" disabled={busy || checking || !native} onclick={() => check(true)}>Check now</button>
      </div>
    </div>
    <p class="foot">Only you can approve this, in your Frameleaf Cloud account. Changed your mind? Turn the request down there, or leave it to end by itself. You can close this page: the next step appears here once you approve.</p>
  </div>
  <div class="actions end">
    <button class="btn quiet" disabled={busy} onclick={onclose}>Close</button>
  </div>
{:else if stage === 'key'}
  <div>
    <div class="group-head"><h2 class="group-title">Enter that computer’s recovery key</h2></div>
    <form class="group" id="takeover-key" onsubmit={event => { event.preventDefault(); if (code.trim()) void open('computer_backup_takeover_key', { code }); }}>
      <div class="row">
        <span class="ic" aria-hidden="true"><Icon name="key" /></span>
        <span class="l"><input type="text" aria-label="Recovery key" placeholder="FLRK-…" autocomplete="off" spellcheck="false" style="width:100%" bind:value={code} /></span>
      </div>
      <div class="row">
        {@render row('lock', 'Use the locked copy in Frameleaf Cloud', 'If you kept one on the old computer, its passphrase opens it here.')}
        <button class="btn" type="button" disabled={busy} onclick={() => { passphrase = ''; asking = true; }}>Enter passphrase…</button>
      </div>
    </form>
    <p class="foot">The key you saved when Computer backup was set up on the old computer. It opens the backups here. Frameleaf never receives it.</p>
  </div>
  <div class="actions end">
    <button class="btn quiet" disabled={busy} onclick={ondisconnect}>Disconnect…</button>
    <span class="sp"></span>
    <button class="btn quiet" disabled={busy} onclick={onclose}>Close</button>
    <button class="btn primary" type="submit" form="takeover-key" disabled={busy || !code.trim()}>Open the backups</button>
  </div>
{:else if stage === 'folders'}
  <div class="group">
    <div class="row">
      {@render row('restart', 'As it was on', 'Every backup is a date you can open.')}
      <select style="width:auto;flex:none" aria-label="Backup date" bind:value={chosen} disabled={busy} onchange={() => act(show)}>
        {#each dates ?? [] as date (date.key)}<option value={date.key}>{when(date.time)}</option>{/each}
      </select>
    </div>
  </div>
  <div>
    <div class="group-head"><h2 class="group-title">What to restore</h2></div>
    <div class="group">
      {#each places as place (place.name)}
        <div class="row">
          <input type="checkbox" aria-label={`Restore ${place.name}`} checked={!!place.path && !!on[place.name]} disabled={!place.path || busy} onchange={event => { on[place.name] = (event.currentTarget as HTMLInputElement).checked; }} />
          {@render row('folder', place.name, `${place.path ? goesTo(place) : 'Choose where it goes on this computer'} · ${formatBytes(place.size)}`)}
          {#if !own(place)}<button class="btn" disabled={busy || !native} onclick={() => pick(place.name)}>Choose…</button>{/if}
        </div>
      {:else}
        <div class="row"><span class="l"><small>{busy || !opened ? 'Opening the backups…' : 'Nothing is backed up yet.'}</small></span>{#if !opened && !busy}<button class="btn" onclick={openBackups}>Try again</button>{/if}</div>
      {/each}
    </div>
    <p class="foot">A file already there is kept and renamed with today’s date. Nothing is deleted.</p>
  </div>
  <div class="actions end">
    {#if !opened && !busy}<button class="btn quiet" onclick={ondisconnect}>Disconnect…</button><span class="sp"></span>{/if}
    <button class="btn quiet" disabled={busy || !opened} onclick={onfiles}>Choose individual files</button>
    <button class="btn quiet" disabled={busy || !opened} onclick={() => { line = ''; done = true; }}>Skip for now</button>
    <button class="btn primary" disabled={busy || !names.length} onclick={restore}>Restore {formatBytes(bytes)}</button>
  </div>
{:else}
  <div class="inline-msg" role="status"><p>{line || 'Nothing was restored for now. You can bring folders or single files back later from Restore.'}</p></div>
  <div>
    <div class="group">
      <div class="row">
        {@render row('cloud', 'Carry on backing up this computer', 'Uses the same backups and the same recovery key. Only what changed is sent.')}
        <button class="btn primary" disabled={busy} onclick={onschedule}>Continue</button>
      </div>
    </div>
    <p class="foot">The first backup starts once the old computer’s access has ended. That can take up to 15 minutes after this computer picked up your approval, and Frameleaf waits by itself.</p>
  </div>
{/if}

{#if asking}
  <Sheet title="Open the locked copy" {busy} error={failure} onclose={() => { asking = false; }} onsubmit={() => open('computer_backup_takeover_copy', { passphrase })}>
    <p>If you kept one on the old computer, its passphrase opens it here.</p>
    <input type="password" aria-label="Passphrase" autocomplete="off" bind:value={passphrase} />
    {#snippet actions()}
      <button class="btn" type="button" disabled={busy} onclick={() => { asking = false; }}>Cancel</button>
      <button class="btn primary" type="submit" disabled={busy || !passphrase}>Open the backups</button>
    {/snippet}
  </Sheet>
{/if}
