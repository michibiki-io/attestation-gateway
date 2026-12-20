<script lang="ts">
  import type { Snippet } from 'svelte';

  let { label, children }: { label: string; children: Snippet } = $props();
</script>

<label class="floating-field">
  {@render children()}
  <span class="floating-label">{label}</span>
</label>
