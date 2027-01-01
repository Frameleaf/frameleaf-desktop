<script lang="ts">
  import { untrack } from 'svelte';
  import AppBanners from '../AppBanners.svelte';
  import ErrorText from '../ErrorText.svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import Icon from '../Icon.svelte';
  import WelcomeMosaic from '../studio/WelcomeMosaic.svelte';
  import AiLibrary from './AiLibrary.svelte';
  import StepUp from '../StepUp.svelte';
  import StorageMap from '../studio/StorageMap.svelte';
  import Sparkline from '../studio/Sparkline.svelte';
  import { studio } from '../studio/store.svelte';
  import type { StepUpRequest } from '../sign-in-steps';
  import { workerView, workloadReason } from '../mode-state';
  import { workloadProvider, acceleratedPackView, proGpuPackView, type AcceleratedPack, type AcceleratedPackAction, type AcceleratedPackView } from '../ai-processing';
  import { describeError, explainError } from '../errors';
  import { workloadName, workloadPill, hostOf, connectionTransport, formatBytes, formatMemoryGb, relativeTime, percent, computerWord, platformFromUserAgent, importProgress, importProgressText, type OverallProgress } from '../ui-state';
  import type { Connection, SetupStatus, ServerSummary, AttentionItem, Workload } from '../server-types';
  import { backupHealth, backupWarning, libraryHeadroom, storageWarning } from '../server-health';

  let { connection, setup, summary, native, loading = false, section = 'all', stepUp = null, onstepupclose = () => {}, onsetup, onconnection, onrefresh, onsignout, onopen }: {
    connection: Connection; setup: SetupStatus | null; summary: ServerSummary | null; native: boolean; section?: 'all' | 'ai';
    /** The server's first answer has not arrived: nothing is called unknown yet. */
    loading?: boolean;
    /** The server refused this page's summary until Two-Step Verification. */
    stepUp?: StepUpRequest | null; onstepupclose?: () => void;
    onsetup: (value: SetupStatus | null) => void; onconnection: (value: Connection) => void; onrefresh: () => Promise<void> | void; onsignout: () => void; onopen: (page: string) => void;
  } = $props();
  const computer = computerWord(platformFromUserAgent(navigator.userAgent));
  let busy = $state(false);
  let failure = $state('');
  let failureReference = $state<string | null>(null);
  function fail(error: unknown) { ({ message: failure, reference: failureReference } = describeError(error)); }
  // The backend publishes every worker status change as the worker-setup event, which App passes down as `setup`.
  const worker = $derived(workerView({ connectionState: connection.state, connectionCode: connection.code, workerSupported: connection.features.worker || connection.features.workerSession, computer, setup }));
  const connectionPill = $derived(connection.state === 'offline' ? { label: 'Server unavailable', tone: 'off' } : connection.state === 'identity-changed' ? { label: 'Identity changed', tone: 'bad' } : connection.state === 'awaiting-approval' ? { label: 'Awaiting approval', tone: 'wait' } : { label: 'Connected', tone: 'ok' });
  const control = $derived(setup?.control ?? 'running');
  const canControl = $derived(connection.mode === 'client-worker' && connection.features.workerSession);
  const dismissedAttention = $derived(new Set(summary?.attention?.dismissed ?? []));
  const attention = $derived(summary?.me?.isAdmin === true
    ? (summary.attention?.items ?? []).filter(item => !dismissedAttention.has(item.id))
    : []);
  const storage = $derived(libraryHeadroom(summary?.storage));
  const backup = $derived(backupHealth(summary));
  const healthChecked = $derived(relativeTime(summary?.attention?.checkedAt));
  const aiPaceReadout = $derived.by(() => {
    if (setup?.control === 'paused') return 'Paused';
    if (setup?.control === 'stopped') return 'Off';
    const p = setup?.pace;
    if (p && p.seconds > 0) return `${Math.round((p.tasks * 60) / p.seconds)} / min`;
    return setup?.state === 'working' ? 'Working' : 'Idle';
  });
  const transferReadout = $derived.by(() => {
    const last = studio.telemetry.transferMbPerSec.at(-1) ?? 0;
    if (last > 0) return `${last.toFixed(1)} MB/s`;
    if (studio.telemetry.importActive) return 'Importing';
    if (studio.telemetry.backupActive) return 'Active';
    return 'Idle';
  });
  const aiFinishedReadout = $derived(
    typeof setup?.completedTasks === 'number' ? setup.completedTasks.toLocaleString() : '0',
  );
  const modelFillPercent = $derived.by(() => {
    const models = setup?.models;
    if (!models || !models.totalBytes) return 0;
    return Math.min(100, Math.round((models.verifiedBytes / models.totalBytes) * 100));
  });
  const activeAccelerator = $derived.by(() => {
    const providers = setup?.providers ?? [];
    for (const p of providers) {
      if (p.provider === 'CoreMLExecutionProvider') return 'Apple graphics · CoreML';
      if (p.provider === 'CUDAExecutionProvider') return 'NVIDIA graphics · CUDA';
      if (p.provider === 'OpenVINOExecutionProvider') return 'Intel graphics · OpenVINO';
    }
    return providers.length ? 'Processor' : `This ${computer}`;
  });
  function workloadRing(state: string, active: boolean, reason?: string | null): { pct: number; color: string; label: string } {
    if (active) return { pct: 76, color: 'var(--ai)', label: 'Live' };
    switch (state) {
      case 'ready': return { pct: 100, color: 'var(--accent)', label: '100%' };
      case 'downloading': return { pct: 48, color: 'var(--ai)', label: 'Sync' };
      case 'pinned':
      case 'legacy': return { pct: 100, color: 'var(--blue)', label: 'Server' };
      case 'pro-gpu-required': return { pct: 24, color: 'var(--warning-dot)', label: 'GPU' };
      case 'unsupported':
        return reason === 'insufficient-memory'
          ? { pct: 20, color: 'var(--warning-dot)', label: 'RAM' }
          : { pct: 14, color: 'var(--off-dot)', label: 'Off' };
      case 'disabled':
      case 'unavailable': return { pct: 14, color: 'var(--off-dot)', label: 'Off' };
      default: return { pct: 35, color: 'var(--warning-dot)', label: 'Wait' };
    }
  }
  const heroState = $derived.by(() => {
    const connectionIssue = connection.state === 'offline' || connection.state === 'identity-changed' || connection.state === 'awaiting-approval';
    const backupRisk = attention.some(item => item.reason === 'not-backed-up' || item.reason === 'backup-failed' || item.reason === 'backup-behind')
      || backup?.tone === 'bad'
      || backup?.tone === 'wait';
    if (connectionIssue) {
      return {
        warn: true,
        eyebrow: `${connectionPill.label} · ${connectionTransport(connection.server)}`,
        heading: connection.state === 'identity-changed'
          ? 'Confirm your server’s identity before continuing'
          : connection.state === 'awaiting-approval'
            ? 'Waiting for server approval'
            : 'Your server could not be reached',
      };
    }
    if (backupRisk) {
      const count = attention.length;
      return {
        warn: true,
        eyebrow: count ? `${count} ${count === 1 ? 'item needs' : 'items need'} your attention` : 'Backup check needs attention',
        heading: 'Backup protection needs your attention',
      };
    }
    if (attention.length > 0) {
      return {
        warn: true,
        eyebrow: `${attention.length} ${attention.length === 1 ? 'item needs' : 'items need'} your attention`,
        heading: 'Review the items below',
      };
    }
    if (loading || !summary || (summary.me?.isAdmin === true && !backup)) {
      return {
        warn: false,
        eyebrow: loading ? `Checking library status · ${connectionTransport(connection.server)}` : `Library health unchecked · ${connectionTransport(connection.server)}`,
        heading: loading ? 'Checking your library status' : 'Backup protection has not been confirmed yet',
      };
    }
    if (!backup) {
      return {
        warn: false,
        eyebrow: `Connected · ${connectionTransport(connection.server)}`,
        heading: 'Your library is ready',
      };
    }
    return {
      warn: false,
      eyebrow: `All systems normal · ${connectionTransport(connection.server)}`,
      heading: 'Your photos are safe and ready',
    };
  });

  let lastInspectorSection = '';
  $effect(() => {
    const expectedId = section === 'ai' ? 'ai-overview' : 'server-overview';
    const sectionChanged = section !== lastInspectorSection;
    lastInspectorSection = section;
    const currentId = untrack(() => studio.inspector?.id ?? null);
    if (!sectionChanged && currentId !== null && currentId !== expectedId) return;
    if (section === 'ai') {
      studio.inspect({
        id: 'ai-overview',
        eyebrow: 'Local AI processing',
        title: worker.headline,
        subtitle: worker.detail,
        tone: 'ai',
        facts: [
          { label: 'Control', value: control === 'running' ? 'On' : control === 'paused' ? 'Paused' : 'Off', tone: control === 'running' ? 'ai' : 'muted' },
          { label: 'Tasks finished', value: aiFinishedReadout },
          { label: 'Pace', value: aiPaceReadout, tone: 'ai' },
          { label: 'Verified models', value: setup?.models ? formatBytes(setup.models.verifiedBytes) : '—' },
        ],
        note: 'Runs in an isolated local process on this computer. Closing the Studio window frees unified memory for AI processing.',
      });
    } else {
      studio.inspect({
        id: 'server-overview',
        eyebrow: 'Connected library',
        title: hostOf(connection.server),
        subtitle: `Signed in as ${connection.name} · ${connectionTransport(connection.server)}`,
        tone: 'accent',
        facts: [
          { label: 'Status', value: connectionPill.label, tone: connectionPill.tone === 'ok' ? 'ok' : 'warn' },
          { label: 'Local AI', value: aiPaceReadout, tone: 'ai' },
          { label: 'Backup health', value: backup?.label ?? (loading ? 'Checking…' : 'Unchecked'), tone: backup?.tone === 'ok' ? 'ok' : 'muted' },
          { label: 'Library drive', value: storage.usedPercent !== null ? `${storage.usedPercent}% used` : (loading ? 'Checking…' : 'Unknown') },
        ],
        actions: [{ label: 'Open Photos', primary: true, run: () => void photos() }],
      });
    }
  });

  function inspectWorkload(workload: Workload) {
    const pill = workloadPill(workload.state, workload);
    const provider = workloadProvider(setup?.providers, workload.workload);
    const runningHere = workload.state === 'ready' || workload.state === 'qualifying' || workload.state === 'eligible';
    const insufficientMemory = workload.state === 'unsupported' && workload.reason === 'insufficient-memory';
    const facts: { label: string; value: string; tone?: 'ok' | 'ai' | 'warn' | 'bad' | 'muted' }[] = [
      { label: 'State', value: pill.label, tone: pill.tone === 'ok' ? 'ok' : insufficientMemory ? 'warn' : 'muted' },
      {
        label: 'Runs on',
        value: workload.state === 'pinned' || workload.state === 'legacy'
          ? 'Your server'
          : runningHere
            ? `This ${computer}`
            : 'Not running here',
      },
    ];
    if (runningHere || provider) {
      facts.push({ label: 'Accelerator', value: provider || 'Processor' });
    }
    if (typeof workload.requiredMemoryBytes === 'number' && workload.requiredMemoryBytes > 0) {
      facts.push({ label: 'Required memory', value: formatMemoryGb(workload.requiredMemoryBytes) });
    }
    if (typeof workload.deviceMemoryBytes === 'number' && workload.deviceMemoryBytes > 0) {
      const usable = formatMemoryGb(workload.deviceMemoryBytes);
      const total = typeof workload.deviceTotalMemoryBytes === 'number' && workload.deviceTotalMemoryBytes > 0
        ? formatMemoryGb(workload.deviceTotalMemoryBytes)
        : null;
      facts.push({
        label: 'Computer memory',
        value: total && total !== usable ? `${usable} usable (${total} total)` : `${usable} usable`,
        tone: insufficientMemory ? 'warn' : undefined,
      });
    }
    const note = workload.state === 'unavailable' && workloadReason(workload.code)
      ? workloadReason(workload.code)!
      : insufficientMemory
        ? `${pill.detail}. Choose a smaller model on your server or run this task on a computer with more memory.`
        : workload.state === 'pinned'
          ? 'Not set to run on computers. Change where this task runs in your server’s machine learning settings.'
          : workload.state === 'pro-gpu-required'
            ? 'Requires the optional Pro GPU pack on a supported graphics card or Apple silicon Mac.'
            : pill.detail;
    studio.inspect({
      id: `workload-${workload.workload}`,
      eyebrow: 'AI workload',
      title: workloadName(workload.workload),
      subtitle: workload.modelNames?.length ? workload.modelNames.join(' · ') : pill.detail,
      tone: 'ai',
      facts,
      note,
    }, true);
  }

  // Photo sources summary (read-only here; the Photo sources page owns the actions).
  type Consent = { id: string; name: string; path: string; registered: boolean; allowDownload: boolean };
  type CopyJob = { sourceId: string; state: string; total: number; completed: number; logicalBytes: number; skipped: number; code: string | null; uploadRemaining: number | null; overall?: OverallProgress | null };
  let consent = $state<Consent | null>(null);
  let job = $state<CopyJob | null>(null);
  // FD-60: the GPU runtime pack this computer can download, shown where this computer does AI
  // processing. Nothing is fetched until Download.
  let pack = $state<AcceleratedPack | null>(null);
  let packBusy = $state(false);
  const packView = $derived(acceleratedPackView(pack, setup?.providers, formatBytes, code => explainError(code)));
  // The Pro GPU pack, offered the same way.
  let proPack = $state<AcceleratedPack | null>(null);
  let proPackBusy = $state(false);
  const proPackView = $derived(proGpuPackView(proPack, formatBytes, code => explainError(code)));
  function followPack(event: string, read: () => Promise<AcceleratedPack>, set: (value: AcceleratedPack) => void) {
    let shown = true;
    let unlisten: UnlistenFn | undefined;
    void (async () => {
      try {
        const stop = await listen<AcceleratedPack>(event, received => { if (shown) set(received.payload); });
        if (!shown) { stop(); return; }
        unlisten = stop;
        const status = await read();
        if (shown) set(status);
      } catch { /* the offer is best-effort: AI processing does not depend on it */ }
    })();
    return () => { shown = false; unlisten?.(); };
  }
  // App keeps this one component across My computer and AI processing, so the offer follows
  // `section` rather than the mount: the app usually opens on My computer.
  $effect(() => {
    if (!native || section !== 'ai') return;
    const stops = [
      followPack('accelerated-pack', () => invoke<AcceleratedPack>('accelerated_pack_status'), value => { pack = value; }),
      followPack('pro-gpu-pack', () => invoke<AcceleratedPack>('pro_gpu_pack_offer'), value => { proPack = value; }),
    ];
    return () => { for (const stop of stops) stop(); };
  });
  $effect(() => {
    if (!native || section !== 'all') return;
    let active = true;
    let unlisten: UnlistenFn | undefined;
    void (async () => {
      try {
        const stop = await listen<CopyJob>('photo-import', event => { if (active && event.payload.sourceId === consent?.id) job = event.payload; });
        if (!active) { stop(); return; }
        unlisten = stop;
        const found = await invoke<Consent | null>('photo_source_status').catch(() => null);
        if (!active) return;
        consent = found;
        if (found?.registered) {
          const current = await invoke<CopyJob | null>('photo_import_status').catch(() => null);
          if (active) job = current;
        } else {
          job = null;
        }
      } catch { /* the summary is best-effort */ }
    })();
    return () => { active = false; unlisten?.(); };
  });

  async function packAction(action: 'download' | 'decline' | 'cancel' | 'retry-provider') {
    if (!native || (packBusy && action !== 'cancel')) return;
    failure = '';
    if (action === 'cancel') {
      try { await invoke('cancel_accelerated_pack_download'); } catch (error) { fail(error); }
      return;
    }
    packBusy = true;
    try {
      if (action === 'download') pack = await invoke<AcceleratedPack>('download_accelerated_pack');
      else if (action === 'decline') pack = await invoke<AcceleratedPack>('decline_accelerated_pack');
      else await invoke('retry_accelerated_provider');
    } catch (error) {
      fail(error);
      pack = await invoke<AcceleratedPack>('accelerated_pack_status').catch(() => pack);
    } finally { packBusy = false; }
  }

  async function proPackAction(action: AcceleratedPackAction) {
    if (!native || (proPackBusy && action !== 'cancel')) return;
    failure = '';
    if (action === 'cancel') {
      try { await invoke('cancel_pro_gpu_pack_download'); } catch (error) { fail(error); }
      return;
    }
    proPackBusy = true;
    try {
      if (action === 'decline') proPack = await invoke<AcceleratedPack>('decline_pro_gpu_pack');
      else proPack = await invoke<AcceleratedPack>('download_pro_gpu_pack');
    } catch (error) {
      fail(error);
      proPack = await invoke<AcceleratedPack>('pro_gpu_pack_offer').catch(() => proPack);
    } finally { proPackBusy = false; }
  }

  async function photos() {
    failure = '';
    try { await invoke('open_photos'); } catch (error) { fail(error); }
  }
  async function controlWorker(target: 'running' | 'paused' | 'stopped') {
    if (!native || busy) return;
    busy = true; failure = '';
    try { onsetup(await invoke<SetupStatus>('control_worker', { control: target })); }
    catch (error) {
      fail(error);
      onsetup(await invoke<SetupStatus>('worker_setup_status').catch(() => setup));
    }
    finally { busy = false; }
  }
  // Maximum speed: more tasks at once, whatever it costs this computer's responsiveness.
  let maxSpeed = $state(false);
  $effect(() => {
    if (!native || section !== 'ai') return;
    invoke<boolean>('max_speed_status').then(value => { maxSpeed = value; }).catch(() => {});
  });
  async function setMaxSpeed(on: boolean) {
    if (!native || busy) return;
    busy = true; failure = '';
    try {
      maxSpeed = await invoke<boolean>('set_max_speed', { on });
    } catch (error) {
      fail(error);
      // The setting may be saved even when the restart after it failed.
      maxSpeed = await invoke<boolean>('max_speed_status').catch(() => maxSpeed);
    } finally {
      onsetup(await invoke<SetupStatus>('worker_setup_status').catch(() => setup));
      busy = false;
    }
  }
  async function prepareModels(allowDownload: boolean) {
    if (!native || busy) return;
    busy = true; failure = '';
    try { await invoke('prepare_models', { allowDownload }); }
    catch (error) { fail(error); }
    finally { busy = false; }
  }
  async function checkApproval() {
    if (!native || busy) return;
    busy = true; failure = '';
    try {
      const restored = await invoke<Connection | null>('restore_connection', { retry: true });
      if (restored) onconnection(restored);
      onsetup(await invoke<SetupStatus>('worker_setup_status'));
      await onrefresh();
    } catch (error) { fail(error); }
    finally { busy = false; }
  }
  function attentionText(item: AttentionItem): { title: string; detail: string; page: string } {
    switch (item.reason) {
      case 'not-backed-up':
      case 'backup-failed':
      case 'backup-behind': return backupWarning(item);
      case 'nearly-full':
      case 'out-of-space': return { ...storageWarning(item), page: 'manager' };
      case 'work-failed': return { title: 'Some server work failed', detail: item.work ? `${item.work.count.toLocaleString()} items across ${item.work.queues.map(queue => queue.name).join(', ')}.` : '', page: 'ai' };
      case 'work-paused': return { title: 'Server work is paused', detail: item.work ? `${item.work.count.toLocaleString()} items are waiting.` : '', page: 'ai' };
      case 'new-version': return { title: `Frameleaf ${item.version?.available ?? ''} is available`, detail: item.version ? `This server runs ${item.version.current}.` : '', page: 'manager' };
      default: return { title: 'Your server needs attention', detail: '', page: 'overview' };
    }
  }
</script>

{#snippet packRow(view: AcceleratedPackView | null, pack: AcceleratedPack | null, busy: boolean, act: (action: AcceleratedPackAction) => void)}
  {#if view}
    <div class="row top">
      <span class="l">
        <b>{view.title}</b>
        <small>{view.detail}</small>
        {#if view.progress !== null}
          <span class="progress" role="progressbar" aria-valuenow={view.progress} aria-valuemin="0" aria-valuemax="100" aria-label={view.title}><span style="width:{view.progress}%"></span></span>
        {/if}
      </span>
      {#each view.actions as action, index (action)}
        <button class="btn" class:primary={index === 0 && action === 'download' && !pack?.declined} class:quiet={index > 0} disabled={!native || (busy && action !== 'cancel')} onclick={() => act(action)}>{action === 'download' ? (pack?.state === 'failed' ? 'Try again' : 'Download') : action === 'decline' ? 'Not now' : action === 'cancel' ? 'Cancel' : 'Try again'}</button>
      {/each}
    </div>
  {/if}
{/snippet}

<section class="page" aria-labelledby="page-title">
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="page-title" data-tauri-drag-region>{section === 'ai' ? 'AI processing' : 'Overview'}</h1>
    <span class="pill {section === 'ai' ? worker.pill.tone : connectionPill.tone}"><i aria-hidden="true"></i>{section === 'ai' ? worker.headline : connectionPill.label}</span>
    <span class="sp" data-tauri-drag-region></span>
    {#if section === 'ai' && canControl}
      <div class="seg" role="group" aria-label="AI processing on this computer">
        <button class:on={control === 'running'} aria-pressed={control === 'running'} disabled={busy || !native} onclick={() => controlWorker('running')}>On</button>
        <button class:on={control === 'paused'} aria-pressed={control === 'paused'} disabled={busy || !native} onclick={() => controlWorker('paused')}>Paused</button>
        <button class:on={control === 'stopped'} aria-pressed={control === 'stopped'} disabled={busy || !native} onclick={() => controlWorker('stopped')}>Off</button>
      </div>
    {/if}
    <button class="btn primary" disabled={busy || !native || connection.state === 'identity-changed'} onclick={photos}><Icon name="open" />Open Photos</button>
  </header>
  <div class="body">
    <AppBanners />
    {#if failure}<div class="inline-msg error" role="alert"><p><ErrorText text={failure} reference={failureReference} /></p><button class="btn small quiet" onclick={() => { failure = ''; }}>Dismiss</button></div>{/if}
    {#if stepUp}{#key stepUp}<StepUp offer={stepUp.offer} retry={stepUp.retry} onclose={onstepupclose} />{/key}{/if}
    {#if section === 'all'}
      <!-- Photographic Library Hero Banner -->
      <div class="studio-hero photo-hero" class:warn={heroState.warn}>
        <WelcomeMosaic variant="banner" />
        <div class="photo-hero-scrim" aria-hidden="true"></div>
        <div class="studio-hero-top">
          <div class="studio-hero-copy">
            <div class="studio-eyebrow">
              <span class="live-dot" aria-hidden="true"></span>
              {heroState.eyebrow}
            </div>
            <h2>{heroState.heading}</h2>
            <p>{hostOf(connection.server)} · Signed in as {connection.name}{summary?.me?.isAdmin ? ' · Administrator' : ''}</p>
          </div>
          <div class="studio-hero-actions actions">
            <button class="btn btn-glass" type="button" onclick={() => onopen('offline')}>Keep offline</button>
            <button class="btn btn-glass" type="button" disabled={busy} onclick={onsignout}>Sign out…</button>
          </div>
        </div>
        <div class="studio-hero-stats">
          <button type="button" class="hero-stat" onclick={() => onopen('ai')}>
            <span>Local AI worker</span>
            <b class="tnum"><i class="dot-ai" aria-hidden="true"></i>{aiPaceReadout}</b>
          </button>
          <button type="button" class="hero-stat" onclick={() => onopen('backups')}>
            <span>Backup health</span>
            <b class="tnum">{backup?.label ?? (loading ? 'Checking…' : 'Unchecked')}</b>
          </button>
          <button type="button" class="hero-stat" onclick={() => onopen('manager')}>
            <span>Server version</span>
            <b class="tnum">{summary?.version?.releaseVersion ? `Update ${summary.version.releaseVersion}` : summary ? 'Up to date' : loading ? 'Checking…' : 'Unknown'}</b>
          </button>
        </div>
      </div>

      <!-- Live Telemetry Sparklines -->
      <div class="spark-grid">
        <Sparkline label="AI throughput" readout={aiPaceReadout} sub={worker.headline} values={studio.telemetry.aiItemsPerMin} color="var(--ai-ink)" onclick={() => onopen('ai')} />
        <Sparkline label="Import & sync" readout={transferReadout} sub={consent ? consent.name : 'No active folder copy'} values={studio.telemetry.transferMbPerSec} color="var(--teal)" onclick={() => onopen('sources')} />
      </div>

      {#if attention.length}
        <div>
          <div class="group-head"><h2 class="group-title">Needs attention</h2></div>
          <div class="group">
            {#each attention as item (item.id)}
              {@const text = attentionText(item)}
              <div class="row">
                <span class="ic" aria-hidden="true"><Icon name="warn" /></span>
                <span class="l"><b>{text.title}</b><small>{text.detail}</small></span>
                <span class="pill {item.level === 'now' ? 'wait' : 'off'}"><i aria-hidden="true"></i>{item.level === 'now' ? 'Now' : 'Soon'}</span>
                <button class="btn quiet" disabled={text.page === 'photos' && (!native || busy || connection.state === 'identity-changed')} onclick={() => text.page === 'photos' ? void photos() : onopen(text.page)}>{text.page === 'photos' ? 'Open Photos' : 'Open'}</button>
              </div>
            {/each}
          </div>
        </div>
      {/if}
      <div>
        <div class="group-head"><h2 class="group-title">Server health</h2></div>
        <div class="group">
          <div class="row" class:top={storage.usedPercent !== null}>
            <span class="ic" aria-hidden="true"><Icon name="server" /></span>
            <span class="l">
              <b>Library drive</b>
              <small style={storage.usedPercent !== null ? 'margin-bottom:8px' : ''}>{storage.capacity ?? (loading ? 'Checking…' : 'Available space is unknown.')}{storage.usedPercent !== null ? ` · ${storage.usedPercent}% used` : ''}</small>
              {#if storage.usedPercent !== null}<span class="progress" role="progressbar" aria-valuenow={storage.usedPercent} aria-valuemin="0" aria-valuemax="100" aria-label="Library drive used"><span style="width:{storage.usedPercent}%"></span></span>{/if}
              <StorageMap storage={summary?.storage} {onopen} />
            </span>
          </div>
          {#if setup?.models?.verifiedBytes}
            <div class="row">
              <span class="ic ai-ic" aria-hidden="true"><Icon name="sparkle" /></span>
              <span class="l"><b>Local AI models on this {computer}</b><small>Kept in this {computer}’s local app data, separate from your server’s library drive.</small></span>
              <span class="muted tnum">{formatBytes(setup.models.verifiedBytes)}</span>
              <button type="button" class="btn small quiet" onclick={() => studio.inspect({
                id: 'local-ai-models',
                eyebrow: 'This computer',
                title: 'Local AI model cache',
                subtitle: `${formatBytes(setup.models!.verifiedBytes)} verified on this ${computer}`,
                tone: 'ai',
                facts: [
                  { label: 'Verified on disk', value: formatBytes(setup.models!.verifiedBytes) },
                  { label: 'Total needed', value: formatBytes(setup.models!.totalBytes) },
                ],
                note: 'Stored in this computer’s local application-data directory and never counted toward your server’s drive usage.',
                actions: [{ label: 'Open AI processing', primary: true, run: () => onopen('ai') }],
              }, true)}>Inspect</button>
            </div>
          {/if}
          {#if backup}
            <div class="row">
              <span class="ic" aria-hidden="true"><Icon name="backup" /></span>
              <span class="l"><b>Backup check</b>{#if healthChecked !== 'never'}<small>Checked {healthChecked}</small>{/if}</span>
              <span class="pill {backup.tone}"><i aria-hidden="true"></i>{backup.label}</span>
            </div>
          {/if}
        </div>
      </div>
    {:else}
      <!-- Graphical AI Engine Stage -->
      <div class="studio-hero ai-hero">
        <div class="ai-stage-grid">
          <div class="ai-orb-header">
            <div class="ai-neural-orb" class:active={setup?.state === 'working'} aria-hidden="true">
              <Icon name="sparkle" size={22} />
            </div>
            <div class="studio-hero-copy">
              <div class="studio-eyebrow ai-eyebrow">
                {activeAccelerator}
              </div>
              <h2>{worker.headline}</h2>
              <p>{worker.detail}</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:10px;">
            <Sparkline label="Live AI throughput" readout={aiPaceReadout} sub={setup?.activeWorkload ? `Running ${workloadName(setup.activeWorkload)}` : worker.headline} values={studio.telemetry.aiItemsPerMin} color="var(--ai-ink)" />
            <div class="ai-hw-strip tnum">
              <div class="ai-mini-meter">
                <div class="ai-mini-meter-head"><span>Tasks finished</span><b>{aiFinishedReadout}</b></div>
                <div class="ai-mini-bar"><span style="width:{setup?.state === 'working' ? 74 : setup?.completedTasks ? 100 : 12}%"></span></div>
              </div>
              <div class="ai-mini-meter">
                <div class="ai-mini-meter-head"><span>Verified models</span><b>{setup?.models ? formatBytes(setup.models.verifiedBytes) : '—'}</b></div>
                <div class="ai-mini-bar ok"><span style="width:{modelFillPercent}%"></span></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    {/if}

    <div>
      <div class="group-head">
        <h2 class="group-title">{section === 'ai' ? 'This computer' : 'AI processing'}</h2>
        {#if section === 'all' && canControl}
          <div class="seg" role="group" aria-label="AI processing on this computer">
            <button class:on={control === 'running'} aria-pressed={control === 'running'} disabled={busy || !native} onclick={() => controlWorker('running')}>On</button>
            <button class:on={control === 'paused'} aria-pressed={control === 'paused'} disabled={busy || !native} onclick={() => controlWorker('paused')}>Paused</button>
            <button class:on={control === 'stopped'} aria-pressed={control === 'stopped'} disabled={busy || !native} onclick={() => controlWorker('stopped')}>Off</button>
          </div>
        {/if}
      </div>
      <div class="group" role="group" aria-label="Computer processing status">
        <div class="row">
          <span class="ic ai-ic" aria-hidden="true"><Icon name="sparkle" /></span>
          <span class="l"><b>{worker.headline}</b><small><ErrorText text={worker.detail} reference={worker.reference} /></small>{#if worker.diagnostic}<details class="more"><summary>Details</summary><p>{worker.diagnostic}</p></details>{/if}</span>
          <span class="pill {worker.pill.tone}"><i aria-hidden="true"></i>{worker.pill.label}</span>
          {#if worker.action === 'download-models'}<button class="btn" disabled={busy || !native} onclick={() => prepareModels(true)}>Download models</button>{/if}
          {#if worker.action === 'check-approval'}<button class="btn" disabled={busy || !native} onclick={checkApproval}>Check approval</button>{/if}
          {#if worker.action === 'check-server'}<button class="btn" disabled={busy || !native} onclick={checkApproval}>Check again</button>{/if}
          {#if worker.action === 'retry-setup'}<button class="btn" disabled={busy || !native} onclick={() => prepareModels(false)}>Retry setup</button>{/if}
        </div>
        {#if worker.finished}
          <div class="row"><span class="l"><b>Tasks finished</b><small>{worker.finished}</small></span></div>
        {/if}
        {#if worker.atOnce}
          <div class="row"><span class="l"><b>Tasks at once</b><small>{worker.atOnce}</small></span></div>
        {/if}
        {#if worker.pace}
          <div class="row"><span class="l"><b>Pace</b><small>{worker.pace}</small></span></div>
        {/if}
        {#if section === 'ai' && canControl}
          <div class="row">
            <span class="l"><b>Speed</b><small>{maxSpeed ? 'Maximum: as many tasks at once as this computer can take. Other apps may slow down.' : 'Balanced: leaves room for other apps.'}</small></span>
            <div class="seg" role="group" aria-label="AI processing speed">
              <button class:on={!maxSpeed} aria-pressed={!maxSpeed} disabled={busy || !native} onclick={() => setMaxSpeed(false)}>Balanced</button>
              <button class:on={maxSpeed} aria-pressed={maxSpeed} disabled={busy || !native} onclick={() => setMaxSpeed(true)}>Maximum</button>
            </div>
          </div>
        {/if}
        {#if section === 'ai'}
          {#if setup?.activeWorkload}
            <div class="row"><span class="l"><b>{workloadName(setup.activeWorkload)}</b><small>Processing on this computer</small></span></div>
          {/if}
          <div class="row" class:top={!!setup?.models?.download}>
            <span class="l">
              <b>Selected model files</b>
              <small>{setup?.models ? `${formatBytes(setup.models.verifiedBytes)} verified on this computer · ${formatBytes(setup.models.totalBytes)} needed` : setup ? 'Not known yet' : 'Checking…'}</small>
              {#if setup?.models?.download}
                {@const transfer = setup.models.download}
                {@const downloaded = percent(transfer.receivedBytes, transfer.totalBytes)}
                <small>Downloading a model file · {formatBytes(transfer.receivedBytes)} of {formatBytes(transfer.totalBytes)}</small>
                <span class="progress" role="progressbar" aria-valuenow={downloaded} aria-valuemin="0" aria-valuemax="100" aria-label="Model file download"><span style="width:{downloaded}%"></span></span>
              {/if}
            </span>
          </div>
        {/if}
        {#if section === 'ai' && canControl}
          {@render packRow(packView, pack, packBusy, packAction)}
          {@render packRow(proPackView, proPack, proPackBusy, proPackAction)}
        {/if}
        <!-- Read out when AI processing stops and needs the person; routine changes (working, idle) stay quiet. -->
        <span class="visually-hidden" role="status">{worker.attention === 'needs-you' ? `${worker.headline}. ${worker.detail}` : ''}</span>
      </div>
      {#if setup?.workloads?.length}
        <div style="margin-top:14px;">
          <div class="group-head"><h2 class="group-title">Workloads on this {computer}</h2></div>
          <div class="wl-grid">
            {#each setup.workloads as workload (workload.workload)}
              {@const pill = workloadPill(workload.state, workload)}
              {@const normalizedWorkload = workload.workload === 'enrichment' ? 'description' : workload.workload}
              {@const isActive = setup?.activeWorkload === normalizedWorkload}
              {@const ring = workloadRing(workload.state, isActive, workload.reason)}
              {@const dashOffset = 125.6 * (1 - ring.pct / 100)}
              {@const provider = workload.state !== 'unavailable' && workload.state !== 'unsupported' && workload.state !== 'pinned' && workload.state !== 'disabled' && workload.state !== 'pro-gpu-required' ? workloadProvider(setup?.providers, workload.workload) : ''}
              <button type="button" class="wl-card" class:active-wl={isActive} onclick={() => inspectWorkload(workload)}>
                <div class="wl-ring" aria-hidden="true">
                  <svg viewBox="0 0 48 48">
                    <circle class="ring-bg" cx="24" cy="24" r="20" />
                    <circle class="ring-fg" cx="24" cy="24" r="20" stroke={ring.color} stroke-dasharray="125.6" stroke-dashoffset={dashOffset} />
                  </svg>
                  <span class="wl-ring-label">{ring.label}</span>
                </div>
                <div class="wl-body">
                  <div class="wl-top">
                    <b>{workloadName(workload.workload)}</b>
                    <span class="pill {pill.tone}"><i aria-hidden="true"></i>{pill.label}</span>
                  </div>
                  <div class="wl-sub">
                    {workload.modelNames?.length ? workload.modelNames.join(' · ') : pill.detail}{workload.modelNames?.length && workload.state !== 'ready' ? ` · ${pill.detail}` : ''}{workload.state === 'unavailable' && workloadReason(workload.code) ? ` · ${workloadReason(workload.code)}` : ''}{provider ? ` · ${provider}` : ''}
                  </div>
                </div>
              </button>
            {/each}
          </div>
        </div>
      {/if}
      <p class="foot">Pausing finishes the current task first. If your server’s owner shares this {computer} with the household, it may also process other members’ photos, never Locked ones.</p>
    </div>

    {#if section === 'ai'}
      {#key connection.server}
        <AiLibrary {native} server={connection.server} accountId={summary?.me?.id} admin={summary?.me?.isAdmin === true} connected={connection.state !== 'offline' && connection.state !== 'identity-changed'} />
      {/key}
    {/if}

    {#if section === 'all'}
      <div>
        <div class="group-head">
          <h2 class="group-title">Photo sources</h2>
          <button class="btn quiet" onclick={() => onopen('sources')}>Manage…</button>
        </div>
        <div class="group">
          {#if consent}
            <div class="row" class:top={!!job && !['complete', 'cancelled'].includes(job.state)}>
              <span class="ic" aria-hidden="true"><Icon name="folder" /></span>
              <span class="l">
                <b>{consent.name}</b>
                <small style={job && !['complete', 'cancelled'].includes(job.state) ? 'margin-bottom:8px' : ''}>{consent.path}{job ? ` · ${job.state === 'complete' ? 'Copy complete' : job.state === 'cancelled' ? 'Copy cancelled' : job.state === 'copying' ? 'Copying' : job.state === 'ready' ? 'Copy prepared' : job.state === 'paused' ? 'Copy paused' : 'Copy needs attention'} · ${importProgressText(job)}${job.uploadRemaining !== null ? ` · ${formatBytes(job.uploadRemaining)} upload allowance left` : ''}` : consent.registered ? ' · Registered with your server' : ' · Registration pending'}</small>
                {#if job && !['complete', 'cancelled'].includes(job.state)}{@const progress = importProgress(job)}<span class="progress" role="progressbar" aria-valuenow={percent(progress.completed, progress.total)} aria-valuemin="0" aria-valuemax="100" aria-label="Copy progress"><span style="width:{percent(progress.completed, progress.total)}%"></span></span>{/if}
              </span>
              {#if job?.state === 'complete'}<span class="pill ok"><i aria-hidden="true"></i>Up to date</span>{:else if job?.state === 'copying'}<span class="pill wait"><i aria-hidden="true"></i>Copying</span>{:else if job}<span class="pill off"><i aria-hidden="true"></i>{job.state === 'ready' ? 'Prepared' : job.state === 'paused' ? 'Paused' : 'Attention'}</span>{/if}
              <button class="btn quiet" onclick={() => onopen('sources')}>Details</button>
            </div>
          {:else}
            <div class="row">
              <span class="ic dim" aria-hidden="true"><Icon name="folder" /></span>
              <span class="l"><b>No photo folder connected</b><small>Choose a folder to copy photos to your server. Originals stay where they are.</small></span>
              <button class="btn" onclick={() => onopen('sources')}>Add folder…</button>
            </div>
          {/if}
        </div>
        <p class="foot">Originals stay in their folders. A copy counts once your server has checked it.</p>
      </div>
    {/if}
  </div>
</section>
