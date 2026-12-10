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

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(item =>
      item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q),
    );
  });

  $effect(() => {
    if (open) {
      query = '';
      active = 0;
      void tick().then(() => inputEl?.focus());
    }
  });

  $effect(() => {
    if (active >= filtered.length) active = 0;
  });

  function execute(item: CommandItem) {
    onclose();
    item.run();
  }

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onclose();
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length) active = (active + 1) % filtered.length;
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length) active = (active - 1 + filtered.length) % filtered.length;
    } else if (event.key === 'Enter' && filtered[active]) {
      event.preventDefault();
      execute(filtered[active]!);
    }
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="cmd-backdrop" onclick={onclose}>
    <div class="cmd-panel" role="dialog" aria-modal="true" aria-label="Command palette" tabindex="-1" onclick={e => e.stopPropagation()} onkeydown={onkeydown}>
      <div class="cmd-head">
        <Icon name="search" size={16} />
        <input
          bind:this={inputEl}
          bind:value={query}
          type="search"
          aria-label="Search commands"
          placeholder="Jump to a screen, control AI, open Photos, or toggle panels…"
        />
        <kbd>Esc</kbd>
      </div>
      <div class="cmd-list" role="listbox" aria-label="Commands">
        {#each filtered as item, index (item.id)}
          <button
            type="button"
            role="option"
            aria-selected={index === active}
            class="cmd-item"
            class:active={index === active}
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
