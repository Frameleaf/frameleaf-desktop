<script lang="ts">
  import Icon from '../Icon.svelte';
  import { studio } from './store.svelte';

  let { open = false, onclose }: { open?: boolean; onclose: () => void } = $props();
  const item = $derived(studio.inspector);
</script>

{#if open}
  <aside class="inspector-pane" aria-label="Inspector">
    <div class="inspector-head">
      <span class="inspector-title">Inspector</span>
      <button class="icon-btn" type="button" aria-label="Close inspector" onclick={onclose}>
        <Icon name="close" size={14} />
      </button>
    </div>
    <div class="inspector-body">
      {#if item}
        <div class="inspector-hero">
          {#if item.eyebrow}
            <div class="inspector-eyebrow tone-{item.tone ?? 'muted'}">{item.eyebrow}</div>
          {/if}
          <h2>{item.title}</h2>
          {#if item.subtitle}
            <p class="inspector-sub">{item.subtitle}</p>
          {/if}
        </div>
        {#if item.facts?.length}
          <dl class="inspector-facts">
            {#each item.facts as fact (fact.label)}
              <div class="inspector-fact">
                <dt>{fact.label}</dt>
                <dd class="tnum tone-{fact.tone ?? 'default'}" class:selectable={fact.selectable}>{fact.value}</dd>
              </div>
            {/each}
          </dl>
        {/if}
        {#if item.path}
          <div class="inspector-well">
            <div class="inspector-label">Location</div>
            <div class="inspector-path selectable">{item.path}</div>
          </div>
        {/if}
        {#if item.note}
          <p class="inspector-note">{item.note}</p>
        {/if}
        {#if item.actions?.length}
          <div class="inspector-actions">
            {#each item.actions as action (action.label)}
              <button class="btn" class:primary={action.primary} type="button" onclick={action.run}>{action.label}</button>
            {/each}
          </div>
        {/if}
      {:else}
        <div class="inspector-empty">
          <p>Select a storage category, AI stage, folder, backup snapshot, or recovery point to inspect its details and quick actions here.</p>
        </div>
      {/if}
    </div>
  </aside>
{/if}
