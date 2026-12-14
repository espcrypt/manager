<script>
  import { app, dismissToast } from '../store.svelte.js'
</script>

<div class="pointer-events-none fixed right-3 bottom-3 w-64 z-[60] flex flex-col gap-1.5" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <button type="button" class="rise pointer-events-auto w-full rounded-sm px-3 py-2 text-left text-[12px] shadow-lg shadow-black/60 {t.kind === 'err' ? 'bg-bad text-white' : 'bg-accent text-on-accent'}" title="Dismiss" onclick={() => dismissToast(t.id)}>{t.msg}</button>
  {/each}
</div>
