<script lang="ts">
  import { WELCOME_MOSAIC_PHOTOS } from '../assets/welcome/mosaic';

  let { variant = 'welcome' }: { variant?: 'welcome' | 'banner' } = $props();

  const columns = $derived(variant === 'banner' ? 9 : 5);
  const rows = $derived(variant === 'banner' ? 4 : 6);
  const colIndices = $derived(Array.from({ length: columns }, (_, i) => i));
  const rowIndices = $derived(Array.from({ length: rows }, (_, i) => i));
</script>

<div class="mosaic-wall" class:mosaic-banner={variant === 'banner'} aria-hidden="true">
  <div class="mosaic-tilt">
    <div class="mosaic-drift">
      {#each colIndices as col}
        <div class="mosaic-col" class:stagger={col % 2 === 1}>
          {#each rowIndices as row}
            <img
              class="mosaic-tile"
              src={WELCOME_MOSAIC_PHOTOS[(row * columns + col) % WELCOME_MOSAIC_PHOTOS.length]}
              alt=""
              decoding="async"
              draggable="false"
            />
          {/each}
        </div>
      {/each}
    </div>
  </div>
</div>
