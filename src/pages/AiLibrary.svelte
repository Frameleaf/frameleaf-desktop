<script lang="ts">
  import { untrack } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { processingPlaces, queueNames, queueProgress, queueState, type LibraryAiProcessing } from '../ai-processing';
  import { workloadName } from '../ui-state';
  import { studio } from '../studio/store.svelte';
  import StepUp from '../StepUp.svelte';
  import { noStepUp, stepUpAfterFailure, stepUpDismissed, type StepUpState } from '../sign-in-steps';
  let { native, server, accountId, admin, connected }: {
    native: boolean; server: string; accountId: string | undefined; admin: boolean; connected: boolean;
  } = $props();

  let library = $state<LibraryAiProcessing | null>(null);
  let checking = $state(false);
  let stale = $state(false);
  // The server can refuse the queues until Two-Step Verification: say so with Verify, then read them again.
  let stepUp = $state<StepUpState>(noStepUp);
  let runRefresh: (() => void) | null = null;
  function retryNow() { runRefresh?.(); }
  $effect(() => {
    if (!native || !server || !accountId || !admin || !connected) return;
    let alive = true;
    let reading = false;
    library = null;
    stale = false;
    checking = true;
    stepUp = noStepUp;
    async function refresh() {
      // While the prompt is open nothing is asked again: the server's answer would start a new verification.
      if (reading || document.hidden || untrack(() => stepUp).request) return;
      reading = true;
      let result: LibraryAiProcessing | null = null;
      let failed: unknown;
      try { result = await invoke<LibraryAiProcessing>('server_ai_processing'); }
      catch (error) { failed = error; }
      reading = false;
      if (!alive) return;
      checking = false;
      const prompt = untrack(() => stepUp);
      if (result) { library = result; stale = false; stepUp = noStepUp; }
      else { stale = !!untrack(() => library); stepUp = stepUpAfterFailure(prompt, failed, () => { stepUp = noStepUp; void refresh(); }); }
    }
    runRefresh = () => { void refresh(); };
    void refresh();
    const timer = setInterval(refresh, 20_000);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      alive = false;
      runRefresh = null;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', refresh);
    };
  });
  const placeNames: Record<string, { title: string; sub: string }> = {
    desktops: { title: 'Your computers', sub: 'Local GPU priority' },
    local: { title: 'Library server', sub: 'Server fallback' },
    cloud: { title: 'Frameleaf Cloud', sub: 'Optional cloud burst' },
  };
  const orderNodes = $derived((library?.processingOrder?.order ?? []).map((id, idx) => ({
    id,
    rank: idx + 1,
    ...(placeNames[id] ?? { title: id, sub: 'Configured route' }),
  })));
</script>

<section aria-labelledby="ai-library-title">
  <div class="group-head"><h2 id="ai-library-title" class="group-title">Library AI queues</h2></div>
  {#if stepUp.request}{#key stepUp.request}<StepUp offer={stepUp.request.offer} retry={stepUp.request.retry} onclose={() => { stepUp = stepUpDismissed; }} />{/key}{/if}
  {#if stale && library && !stepUp.request}
    <div class="inline-msg" role="status" style="margin-bottom:10px"><p>Could not refresh queue status. Showing the last reported progress.</p><button class="btn small quiet" onclick={retryNow}>Retry</button></div>
  {/if}
  <div class="group">
    {#if !connected}
      <div class="row"><span class="l"><b>Queue status unknown</b><small>Connect to the Library to see live progress.</small></span></div>
    {:else if !admin}
      <div class="row"><span class="l"><b>Queue status unknown</b><small>Library administrators can see server-wide queue progress.</small></span></div>
    {:else if checking}
      <div class="row"><span class="l" role="status">Checking Library queues…</span></div>
    {:else if !library?.queues}
      <div class="row"><span class="l">Queue status unknown</span></div>
    {:else if library.queues.length === 0}
      <div class="row"><span class="l">No active AI queues reported.</span></div>
    {:else}
      {#each library.queues as queue (queue.name)}
        {@const progress = queueProgress(queue)}
        <button type="button" class="row row-selectable row-btn" class:top={progress?.percent != null} onclick={() => studio.inspect({
          id: `queue-${queue.name}`,
          eyebrow: 'Library AI queue',
          title: queueNames[queue.name] ?? 'AI queue',
          subtitle: queueState(queue),
          tone: 'ai',
          facts: progress
            ? [
              { label: 'Running', value: queue.active.toLocaleString(), tone: queue.active > 0 ? 'ai' : 'muted' },
              { label: 'Waiting', value: queue.waiting.toLocaleString() },
              { label: 'Finished', value: `${queue.processed.toLocaleString()} / ${queue.total.toLocaleString()}` },
            ]
            : [
              { label: 'Running', value: 'Unknown', tone: 'muted' },
              { label: 'Waiting', value: 'Unknown', tone: 'muted' },
              { label: 'Finished', value: 'Unknown', tone: 'muted' },
            ],
        }, true)}>
          <span class="l">
            <b>{queueNames[queue.name] ?? 'AI queue'}</b>
            <small>{queueState(queue)}{progress ? ` · ${progress.counts}` : ''}</small>
            {#if progress?.percent != null}
              <span class="progress" role="progressbar" aria-valuenow={progress.percent} aria-valuemin="0" aria-valuemax="100" aria-label={queueNames[queue.name]} aria-valuetext={progress.finished}><span style="width:{progress.percent}%"></span></span>
            {/if}
          </span>
          <span class="muted tnum">{progress?.finished ?? 'Progress unknown'}</span>
        </button>
      {/each}
      <div class="row"><span class="l"><b>Where this work runs</b><small>Your library doesn’t report where each of these tasks runs.</small></span></div>
    {/if}
  </div>
  {#if connected && admin}
    <div class="group-head order"><h2 class="group-title">Library processing order</h2></div>
    {#if orderNodes.length}
      <div class="topo-card">
        <div class="topo-flow" role="list" aria-label="Configured order">
          {#each orderNodes as node, idx (node.id)}
            {#if idx > 0}<span class="topo-connector" class:flowing={idx === 1} aria-hidden="true"></span>{/if}
            <div class="topo-node" class:primary-node={idx === 0} role="listitem">
              <span class="topo-rank tnum">{node.rank}</span>
              <div><b>{node.title}</b><small>{node.sub}</small></div>
            </div>
          {/each}
        </div>
      </div>
    {/if}
    <div class="group" style={orderNodes.length ? 'margin-top:10px' : ''}>
      <div class="row"><span class="l"><b>Configured order</b><small>{library?.processingOrder ? processingPlaces(library.processingOrder.order) : 'Unknown'}</small></span></div>
      {#each library?.processingOrder?.workloads ?? [] as workload (workload.workload)}
        <div class="row"><span class="l"><b>{workloadName(workload.workload)}</b><small>{processingPlaces(workload.sources)}</small></span></div>
      {/each}
    </div>
  {/if}
</section>

<style>
  .order { margin-top: 16px; }
</style>
