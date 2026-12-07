<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import ErrorText from './ErrorText.svelte';
  import Sheet from './Sheet.svelte';
  import { connectionError } from './errors';
  import type { Connection } from './server-types';

  type Library = { id: string; server: string; name: string; active: boolean };
  let { onclose, onactivate, onadd }: {
    onclose: () => void; onactivate: (connection: Connection) => void;
    /** Opens the sign-in screens for another library: Sign in with Frameleaf, the server's own sign-in, Two-Step. */
    onadd: () => void;
  } = $props();

  let libraries = $state<Library[]>([]);
  let busy = $state(false);
  let failure = $state('');
  let notice = $state('');
  let removing = $state<Library | null>(null);

  async function run(action: () => Promise<void>) {
    busy = true; failure = ''; notice = '';
    try { await action(); }
    catch (error) { failure = connectionError(error); }
    finally { busy = false; }
  }

  async function refresh() {
    libraries = await invoke<Library[]>('approved_libraries');
  }

  onMount(() => { void run(refresh); });

  async function activate(id: string) {
    await run(async () => {
      onactivate(await invoke<Connection>('activate_approved_library', { id }));
    });
  }

  async function submit() {
    if (removing) {
      const { id } = removing;
      await run(async () => {
        const revoked = await invoke<boolean>('remove_approved_library', { id });
        removing = null;
        await refresh();
        notice = revoked
          ? 'Library removed from this computer.'
          : 'Library removed from this computer. Revoke its session from the server when it is available.';
      });
    }
  }
</script>

<Sheet
  title={removing ? 'Remove approved library?' : 'Your libraries'}
  {busy} onclose={onclose} onsubmit={submit}
>
  {#if removing}
    <p>Remove {removing.name}{removing.server ? ` at ${removing.server}` : ''} from this computer? Frameleaf removes its saved sign-in, import permissions, and offline copies.</p>
  {:else}
    <p>Switching closes Photos and parks imports and AI work for the previous library.</p>
    {#if libraries.length > 0}
      <ul class="libraries" aria-label="Your libraries">
        {#each libraries as library (library.id)}
          <li>
            <div><strong>{library.name}</strong>{#if library.server}<small>{library.server}</small>{/if}</div>
            {#if library.active}
              <span class="pill ok"><i aria-hidden="true"></i>Active</span>
            {:else}
              <button class="btn small primary" type="button" disabled={busy} onclick={() => activate(library.id)}>Switch</button>
              <button class="btn small quiet" type="button" disabled={busy} onclick={() => { removing = library; failure = ''; }}>Remove</button>
            {/if}
          </li>
        {/each}
      </ul>
    {:else if !busy && !failure}
      <p>No libraries are saved on this computer.</p>
    {/if}
  {/if}
  {#if failure}
    <div class="inline-msg error" role="alert"><p><ErrorText text={failure} /></p></div>
  {/if}
  {#if notice}<p role="status">{notice}</p>{/if}
  {#snippet actions()}
    {#if removing}
      <button class="btn" type="button" disabled={busy} onclick={() => { removing = null; void run(refresh); }}>Back</button>
      <button class="btn danger" type="submit" disabled={busy}>{busy ? 'Removing…' : 'Remove library'}</button>
    {:else}
      <button class="btn" type="button" disabled={busy} onclick={onclose}>Done</button>
      <button class="btn primary" type="button" disabled={busy} onclick={onadd}>Add library</button>
    {/if}
  {/snippet}
</Sheet>

<style>
  .libraries { list-style: none; margin: 12px 0; padding: 0; }
  .libraries li { display: flex; align-items: center; gap: 8px; padding: 10px 0; border-bottom: 1px solid var(--border); }
  .libraries li > div { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .libraries small { display: block; color: var(--muted); }
</style>
