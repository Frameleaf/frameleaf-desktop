<script lang="ts">
  // The app-wide banners (update, error, notice, saved sign-in recovery), shown by each page under its
  // title so the title stays at the top of the window. App.svelte provides them.
  import { getContext, type Snippet } from 'svelte';
  const banners = getContext<{ readonly shown: boolean; readonly content: Snippet } | undefined>('app-banners');
</script>

{#if banners?.shown}<div class="banners">{@render banners.content()}</div>{/if}
