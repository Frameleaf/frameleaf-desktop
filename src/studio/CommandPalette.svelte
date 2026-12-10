<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '../Icon.svelte';

  export type CommandItem = {
    id: string;
    group: string;
    label: string;
    shortcut?: string;
    run: () => void;
  };

  let { open = false, commands, onclose }: { open: boolean; commands: CommandItem[]; onclose: () => void } = $props();
  let query = $state('');
  let active = $state(0);
  let inputEl = $state<HTMLInputElement>();
  let panelEl = $state<HTMLDivElement>();
  let opener: HTMLElement | null = null;
  let wasOpen = false;

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(item =>
      item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q),
    );
  });

  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      query = '';
      active = 0;
      void tick().then(() => inputEl?.focus());
    } else if (!open && wasOpen) {
      wasOpen = false;
      const target = opener;
      opener = null;
      if (target?.isConnected && (!document.activeElement || document.activeElement === document.body)) {
        target.focus();
      }
    }
  });

  $effect(() => {
    if (active >= filtered.length) active = 0;
  });

  $effect(() => {
    if (!open || !panelEl || !filtered.length) return;
    const id = `cmd-opt-${filtered[active]?.id ?? ''}`;
    void tick().then(() => {
      panelEl?.querySelector<HTMLElement>(`#${CSS.escape(id)}`)?.scrollIntoView({ block: 'nearest' });
    });
  });

  function closeAndRestore() {
    const target = opener;
    opener = null;
    wasOpen = false;
    onclose();
    if (target?.isConnected) void tick().then(() => target.focus());
  }

  function execute(item: CommandItem) {
    const target = opener;
    opener = null;
    wasOpen = false;
    onclose();
    item.run();
    if (target?.isConnected) {
      void tick().then(() => {
        if (!document.activeElement || document.activeElement === document.body) target.focus();
      });
    }
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      closeAndRestore();
    } else if (event.key === 'Tab' && panelEl) {
      const focusables = [...panelEl.querySelectorAll<HTMLElement>('input, button:not(:disabled)')];
      if (!focusables.length) return;
      const idx = focusables.indexOf(document.activeElement as HTMLElement);
      event.preventDefault();
      const next = event.shiftKey
        ? (idx <= 0 ? focusables.length - 1 : idx - 1)
        : (idx < 0 || idx === focusables.length - 1 ? 0 : idx + 1);
      focusables[next]?.focus();
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length) active = (active + 1) % filtered.length;
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length) active = (active - 1 + filtered.length) % filtered.length;
    } else if (event.key === 'Enter' && event.target === inputEl && filtered[active]) {
      event.preventDefault();
      execute(filtered[active]!);
    }
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="cmd-backdrop" onclick={closeAndRestore}>
    <div bind:this={panelEl} class="cmd-panel" role="dialog" aria-modal="true" aria-label="Command palette" tabindex="-1" onclick={e => e.stopPropagation()} onkeydown={onkeydown}>
      <div class="cmd-head">
        <Icon name="search" size={16} />
        <input
          bind:this={inputEl}
          bind:value={query}
          type="search"
          role="combobox"
          aria-expanded={open}
          aria-controls="cmd-listbox"
          aria-activedescendant={filtered[active] ? `cmd-opt-${filtered[active]!.id}` : undefined}
          aria-autocomplete="list"
          aria-label="Search commands"
          placeholder="Jump to a screen, control AI, open Photos, or toggle panels…"
        />
        <kbd>Esc</kbd>
      </div>
      <div id="cmd-listbox" class="cmd-list" role="listbox" aria-label="Commands">
        {#each filtered as item, index (item.id)}
          <button
            id="cmd-opt-{item.id}"
            type="button"
            role="option"
            tabindex="-1"
            aria-selected={index === active}
            class="cmd-item"
            class:active={index === active}
            onfocus={() => { active = index; }}
            onmouseenter={() => { active = index; }}
            onclick={() => execute(item)}
          >
            <span class="cmd-group">{item.group}</span>
            <span class="cmd-label">{item.label}</span>
            {#if item.shortcut}<kbd>{item.shortcut}</kbd>{/if}
          </button>
        {:else}
          <div class="cmd-empty">No matching actions</div>
        {/each}
      </div>
    </div>
  </div>
{/if}
