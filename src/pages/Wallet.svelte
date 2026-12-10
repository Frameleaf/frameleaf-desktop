<script lang="ts">
  import AppBanners from '../AppBanners.svelte';
  import ErrorText from '../ErrorText.svelte';
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import Sheet from '../Sheet.svelte';
  import { studio } from '../studio/store.svelte';
  import { connectionError } from '../errors';
  import StepUp from '../StepUp.svelte';
  import { verificationRequired, type StepOffer } from '../sign-in-steps';
  import { formatUsd, formatUsdShort, formatWhen, relativeTime, workloadName } from '../ui-state';
  import type { WalletStatus, Wallet, Settlement } from '../server-types';

  let { native }: { native: boolean } = $props();
  let data = $state<WalletStatus | null>(null);
  let busy = $state(false);
  let saving = $state(false);
  let failure = $state('');
  let notice = $state('');
  const explain = connectionError;
  // A request the server refuses until Two-Step Verification is answered in place, then run again.
  let stepUp = $state<{ offer: StepOffer; retry: () => void } | null>(null);
  function failed(error: unknown, retry: () => void) {
    const offer = verificationRequired(error);
    if (offer) stepUp = { offer, retry }; else failure = explain(error);
  }
  const wallet = $derived<Wallet | null>(data?.wallet ?? data?.ml?.wallet ?? null);
  const settlements = $derived<Settlement[]>(data?.settlements?.items ?? []);
  const caps = [10, 20, 50, 100];
  // One Add credit button: the amount is chosen in a sheet, then paid for on frameleaf.cloud.
  const amounts = [25, 50, 100];
  let adding = $state(false);
  let amount = $state(50);
  const connection = $derived(data?.ml?.connection ?? null);
  const monthTotal = $derived.by(() => {
    const now = new Date();
    return settlements.filter(item => { const at = new Date(item.finishedAt); return at.getFullYear() === now.getFullYear() && at.getMonth() === now.getMonth(); }).reduce((sum, item) => sum + (Number.isFinite(item.costUsd) ? item.costUsd : 0), 0);
  });
  const pill = $derived(!data ? { label: busy ? 'Checking' : 'Unavailable', tone: 'off' } : connection === 'ready' ? (wallet?.autoTopUp ? { label: 'Auto-reload on', tone: 'ok' } : { label: 'Ready', tone: 'ok' }) : connection === 'not-linked' ? { label: 'Not linked', tone: 'off' } : connection === 'not-configured' ? { label: 'Not set up', tone: 'off' } : { label: 'Cloud unavailable', tone: 'wait' });
  async function load() {
    if (!native) return;
    busy = true; failure = '';
    try { data = await invoke<WalletStatus>('wallet_status'); }
    catch (error) { failed(error, () => { void load(); }); }
    finally { busy = false; }
  }
  onMount(() => { void load(); });
  async function update(change: { dailyCapUsd?: number; autoTopUp?: boolean }) {
    if (!native || saving) return;
    saving = true; failure = ''; notice = '';
    try {
      const updated = await invoke<Wallet>('update_wallet', { dailyCapUsd: change.dailyCapUsd ?? null, autoTopUp: change.autoTopUp ?? null });
      if (data) data = { ...data, wallet: updated && typeof updated === 'object' ? { ...(wallet ?? {}), ...updated } : wallet };
      notice = change.dailyCapUsd !== undefined ? `Daily cap set to ${formatUsdShort(change.dailyCapUsd)}.` : change.autoTopUp ? 'Auto-reload turned on.' : 'Auto-reload turned off.';
    } catch (error) {
      // `wallet_step_up_required` is explained once, by the error message, which carries Open settings.
      failed(error, () => { void update(change); });
    } finally { saving = false; }
  }
  async function open(url: string | null | undefined, amount?: number) {
    if (!url || !native) return;
    failure = '';
    let target = url;
    if (amount) { try { const parsed = new URL(url); parsed.searchParams.set('amount', String(amount)); target = parsed.toString(); } catch { target = url; } }
    try { await invoke('open_external', { url: target }); } catch (error) { failure = explain(error); }
  }
  function jobName(item: Settlement): string {
    const base = workloadName(item.workload);
    return item.jobName ? `${base} · ${item.jobName}` : base;
  }
  /** "about 2 minutes" of cloud computing, from the seconds the job used. */
  function computeTime(seconds: number): string {
    if (seconds < 60) return 'under a minute';
    const minutes = Math.round(seconds / 60);
    return minutes < 60 ? `${minutes} min` : `${(minutes / 60).toFixed(1)} h`;
  }
</script>

<section class="page" aria-labelledby="wallet-title">
  <header class="toolbar" data-tauri-drag-region>
    <h1 id="wallet-title" data-tauri-drag-region>AI credit</h1>
    <span class="pill {pill.tone}"><i aria-hidden="true"></i>{pill.label}</span>
    <span class="sp" data-tauri-drag-region></span>
    <button class="btn quiet" disabled={busy || !native} onclick={load}>Refresh</button>
    <button class="btn primary" disabled={!wallet?.topUpUrl || !native} onclick={() => { adding = true; }}>Add credit…</button>
  </header>
  <div class="body">
    <AppBanners />
    {#if !native}<p class="foot" style="margin:0">Open the installed desktop app to see this server’s AI credit.</p>{/if}
    {#if failure}<div class="inline-msg error" role="alert"><p><ErrorText text={failure} /></p>{#if String(failure).includes('frameleaf.cloud') && wallet?.settingsUrl}<button class="btn small" onclick={() => open(wallet?.settingsUrl)}>Open settings</button>{/if}<button class="btn small quiet" onclick={() => { failure = ''; }}>Dismiss</button></div>{/if}
    {#if stepUp}{#key stepUp}<StepUp offer={stepUp.offer} retry={stepUp.retry} onclose={() => { stepUp = null; }} />{/key}{/if}
    {#if notice}<div class="inline-msg" role="status"><p>{notice}</p>{#if notice.includes('frameleaf.cloud') && wallet?.settingsUrl}<button class="btn small" onclick={() => open(wallet?.settingsUrl)}>Open settings</button>{/if}<button class="btn small quiet" onclick={() => { notice = ''; }}>Dismiss</button></div>{/if}
    {#if data?.ml?.detail && connection !== 'ready'}<div class="inline-msg" role="status"><p>{data.ml.detail}</p></div>{/if}
    <div>
      <div class="group">
        <div class="tile">
          <div><span>Available</span><b>{formatUsd(wallet?.availableUsd)}</b><small>{wallet ? `${formatUsd(wallet.balanceUsd)} balance · ${formatUsd(wallet.heldUsd)} held for running jobs` : busy ? 'Checking…' : 'Not available right now'}</small></div>
          <div><span>Spent today</span><b>{formatUsd(wallet?.spentTodayUsd)}</b><small>{wallet?.dailyCapUsd != null ? `of ${formatUsd(wallet.dailyCapUsd)} daily cap` : 'no daily cap'}</small></div>
          <div><span>This month</span><b>{formatUsd(monthTotal)}</b><small>{settlements.length ? `${settlements.length} ${settlements.length === 1 ? 'job' : 'jobs'} listed` : 'no jobs yet'}{wallet?.updatedAt ? ` · updated ${relativeTime(wallet.updatedAt)}` : ''}</small></div>
        </div>
        <div class="row">
          <span class="l"><b>Daily cap</b><small>Cloud jobs pause for the day when reached. Nothing is sent elsewhere.{wallet?.settingsUrl ? ' Raising the cap above the account’s limit happens on frameleaf.cloud.' : ''}</small></span>
          <span class="seg" role="group" aria-label="Daily cap">
            {#each caps as cap (cap)}
              <button class:on={wallet?.dailyCapUsd === cap} aria-pressed={wallet?.dailyCapUsd === cap} disabled={saving || !native || !wallet} onclick={() => update({ dailyCapUsd: cap })}>{formatUsdShort(cap)}</button>
            {/each}
            {#if wallet?.dailyCapUsd != null && !caps.includes(wallet.dailyCapUsd)}<button class="on" aria-pressed="true" disabled>{formatUsdShort(wallet.dailyCapUsd)}</button>{/if}
          </span>
        </div>
        <div class="row">
          <span class="l"><b>Auto-reload</b><small>{wallet?.autoTopUp ? 'Adds credit with the payment method saved on the account when available credit runs low.' : 'Off. Turn it on to keep cloud jobs running when credit runs low.'}</small></span>
          {#if wallet?.settingsUrl}<button class="btn quiet" disabled={!native} onclick={() => open(wallet?.settingsUrl)}>Edit…</button>{/if}
          <button class="toggle" class:on={!!wallet?.autoTopUp} role="switch" aria-checked={!!wallet?.autoTopUp} aria-label="Auto-reload" disabled={saving || !native || !wallet} onclick={() => update({ autoTopUp: !wallet?.autoTopUp })}></button>
        </div>
      </div>
      <p class="foot">Credit is prepaid and shared by every server linked to your account. Statements and refunds are on frameleaf.cloud.</p>
    </div>
    <div>
      <div class="group-head"><h2 class="group-title">Cloud AI jobs · this month {formatUsd(monthTotal)}</h2>{#if wallet?.settingsUrl}<button class="btn quiet" disabled={!native} onclick={() => open(wallet?.settingsUrl)}>Statements</button>{/if}</div>
      <div class="group">
        {#if settlements.length === 0}
          <div class="empty">{busy ? 'Checking for cloud jobs…' : 'No cloud jobs yet.'}</div>
        {:else}
          <table class="table">
            <thead><tr><th scope="col">Finished</th><th scope="col">Job</th><th scope="col">Time used</th><th scope="col">Cost</th><th scope="col">Status</th><th scope="col" class="right"><span class="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
              {#each settlements as item (item.cloudJobId)}
                {@const inspectSettlement = () => studio.inspect({
                  id: `settlement-${item.cloudJobId}`,
                  eyebrow: 'Cloud AI job',
                  title: jobName(item),
                  subtitle: formatWhen(item.finishedAt),
                  tone: item.succeeded ? 'ai' : 'muted',
                  facts: [
                    { label: 'Final cost', value: formatUsd(item.costUsd) },
                    { label: 'Estimated', value: item.estimateUsd != null ? formatUsd(item.estimateUsd) : '—' },
                    { label: 'Compute time', value: item.gpuSeconds != null ? computeTime(item.gpuSeconds) : '—' },
                    { label: 'Status', value: item.succeeded ? 'Paid' : 'Refunded', tone: item.succeeded ? 'ok' : 'muted' },
                  ],
                  note: 'Final settlement reflects actual verified compute duration. Failures on Frameleaf’s side are refunded automatically.',
                }, true)}
                <tr onclick={inspectSettlement}>
                  <td class="nowrap">{formatWhen(item.finishedAt)}</td>
                  <td>{jobName(item)}</td>
                  <td>{item.gpuSeconds != null ? computeTime(item.gpuSeconds) : '—'}</td>
                  <td><span class="mono">{formatUsd(item.costUsd)}</span>{item.estimateUsd != null ? ` · est. ${formatUsd(item.estimateUsd)}` : ''}</td>
                  <td><span class="pill {item.succeeded ? 'ok' : 'off'}"><i aria-hidden="true"></i>{item.succeeded ? 'Paid' : 'Failed · refunded'}</span></td>
                  <td class="right"><button type="button" class="btn small quiet" aria-label={`Inspect ${jobName(item)}`} onclick={event => { event.stopPropagation(); inspectSettlement(); }}>Inspect</button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
      <p class="foot">Cost shows the final amount when a job finishes. Failures on Frameleaf’s side are refunded in full.</p>
    </div>
  </div>
</section>

{#if adding}
  <Sheet title="Add AI credit" onclose={() => { adding = false; }} onsubmit={() => { adding = false; void open(wallet?.topUpUrl, amount); }}>
    <p>Choose an amount. You pay on frameleaf.cloud in your browser; the app never sees your card.</p>
    {#each amounts as value (value)}
      <label class="check"><input type="radio" name="credit-amount" checked={amount === value} onchange={() => { amount = value; }} />{formatUsdShort(value)}</label>
    {/each}
    {#snippet actions()}
      <button class="btn" type="button" onclick={() => { adding = false; }}>Cancel</button>
      <button class="btn primary" type="submit">Continue in browser…</button>
    {/snippet}
  </Sheet>
{/if}
