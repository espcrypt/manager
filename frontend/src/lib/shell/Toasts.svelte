<script>
  import Icon from '../ui/Icon.svelte'
  import { app, dismissToast } from '../store.svelte.js'
  import { shownJobs } from '../jobs.svelte.js'
  // Never on top of the bar at the bottom.
  let bars = $derived(Math.min(3, shownJobs().length))
</script>

<div class="pointer-events-none fixed right-4 w-80 z-[60] flex flex-col gap-2 transition-[bottom] duration-150" style="bottom:{16 + bars * 37}px" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <button type="button" class="rise pointer-events-auto flex w-full items-start gap-2.5 rounded-md border border-edge bg-[#26262f] px-3.5 py-2.5 text-left text-[13px] leading-[1.4] text-ink shadow-xl shadow-black/60" title="Dismiss" onclick={() => dismissToast(t.id)}><Icon name={t.kind === 'err' ? 'warning' : 'check'} class="mt-px h-4 w-4 shrink-0 {t.kind === 'err' ? 'text-bad' : 'text-accent'}" /><span class="min-w-0 flex-1 break-words {t.kind === 'err' ? 'toast-text' : ''}">{t.msg}</span></button>
  {/each}
</div>
