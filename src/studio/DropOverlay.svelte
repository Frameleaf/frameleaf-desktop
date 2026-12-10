<script lang="ts">
  import Icon from '../Icon.svelte';
  import { studio } from './store.svelte';

  let { connected = false }: { connected?: boolean } = $props();
</script>

{#if studio.dragHover.active}
  <div class="drop-overlay" role="status" aria-live="polite">
    <div class="drop-card">
      <div class="drop-icon" aria-hidden="true">
        <Icon name="upload" size={28} />
      </div>
      {#if connected}
        <h2>{studio.dragHover.count > 1 ? `Drop ${studio.dragHover.count} items to import` : 'Drop folder or photos to import'}</h2>
        <p>Frameleaf previews your selection and lets you choose an album before copying. Originals stay untouched.</p>
      {:else}
        <h2>Sign in to import photos</h2>
        <p>Connect to your Frameleaf library first, then drop photos or folders here to import them.</p>
      {/if}
    </div>
  </div>
{/if}
