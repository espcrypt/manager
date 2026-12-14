<script>
  import Spinner from './Spinner.svelte'
  let { text = 'Loading…', rows = 0 } = $props()
</script>

<div role="status" aria-live="polite">
  <div class="flex items-center justify-center gap-2.5 px-4 py-3 text-[12px] text-mute"><Spinner class="h-3.5 w-3.5" />{text}</div>
  {#if rows}
    <div class="group">
      {#each Array.from({ length: rows }) as _, i}
        <div class="item" style="opacity: {1 - i * 0.2}">
          <span class="skeleton h-7 w-7"></span>
          <span class="flex-1 space-y-1.5"><span class="skeleton block h-2 w-28"></span><span class="skeleton block h-2 w-44"></span></span>
        </div>
      {/each}
    </div>
  {/if}
</div>
