<script lang="ts">
  // A modal sheet over the content: dimmed backdrop, title, body, actions. Used for confirmations and
  // password prompts. Escape and the backdrop close it unless `busy`.
  import type { Snippet } from 'svelte';
  import mark from './mark.svg';
  // An open sheet covers the page's own banner, so a failure of its action is passed as `error` and shown here.
  import ErrorText from './ErrorText.svelte';
  let { title, kind = 'plain', busy = false, wide = false, error = '', onclose, onsubmit, children, actions }: {
    title: string; kind?: 'plain' | 'warning' | 'danger'; busy?: boolean; wide?: boolean; error?: string;
    onclose?: () => void; onsubmit?: () => void; children?: Snippet; actions?: Snippet;
  } = $props();
  const uid = $props.id();
  const id = `sheet-${uid}`;
  let panel = $state<HTMLDialogElement | null>(null);
  const tabbable = 'a[href], button, input:not([type="hidden"]), select, textarea, [tabindex]';
  function controls(dialog: HTMLDialogElement) {
    return [...dialog.querySelectorAll<HTMLElement>(tabbable)]
      .filter(item => item.tabIndex >= 0 && !item.matches(':disabled') && item.getClientRects().length > 0);
  }
  $effect(() => {
    const dialog = panel;
    if (!dialog) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!dialog.open) dialog.showModal();
    const focusable = controls(dialog);
    const input = focusable.find(item => item.matches('input:not([type="checkbox"]), select, textarea'));
    (input ?? focusable[0] ?? dialog).focus();
    return () => {
      closing = true;
      if (dialog.open) dialog.close();
      if (opener?.isConnected) opener.focus();
    };
  });
  function keydown(event: KeyboardEvent) {
    if (event.key !== 'Tab' || !panel) return;
    const items = controls(panel);
    const first = items[0], last = items.at(-1);
    const focused = document.activeElement;
    if (!first || !last || !items.includes(focused as HTMLElement) ||
        focused === (event.shiftKey ? first : last)) {
      event.preventDefault();
      (event.shiftKey ? last ?? panel : first ?? panel).focus();
    }
  }
  function dismiss(event: Event) {
    event.preventDefault();
    if (!busy) onclose?.();
  }
  // WebView2 closes a dialog on a second Escape even when the first was refused: keep the owner in step.
  let closing = false;
  function closed() {
    if (closing || !panel?.isConnected) return;
    if (busy) panel.showModal(); else onclose?.();
  }
  function backdrop(event: PointerEvent) {
    if (!panel || event.target !== panel || busy) return;
    const box = panel.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) onclose?.();
  }
  function submit(event: SubmitEvent) { event.preventDefault(); if (!busy) onsubmit?.(); }
</script>

  <dialog class="sheet" class:wide aria-labelledby={id} aria-busy={busy} bind:this={panel} oncancel={dismiss} onclose={closed} onkeydown={keydown} onpointerdown={backdrop}>
    <form class="sheet-form" onsubmit={submit}>
      {#if kind !== 'plain'}
        <span class="warn" aria-hidden="true">
          <img src={mark} alt="" />
          <svg viewBox="0 0 24 24"><path d="M12 2L1.5 21h21z" fill={kind === 'danger' ? '#f16966' : '#f5b400'} stroke="#fff" stroke-width="1.5" stroke-linejoin="round"/><path d="M12 9v5M12 17.5v.5" stroke="#1d1d1f" stroke-width="2" stroke-linecap="round"/></svg>
        </span>
      {/if}
      <div class="sheet-body">
        <h2 id={id}>{title}</h2>
        {@render children?.()}
        {#if error}<p class="error-text" role="alert"><ErrorText text={error} /></p>{/if}
        {#if actions}<div class="acts">{@render actions()}</div>{/if}
      </div>
    </form>
  </dialog>
