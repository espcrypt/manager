<script>
  import { slide } from 'svelte/transition'
  import { shownJobs } from '../jobs.svelte.js'
  import Icon from './Icon.svelte'
  import Spinner from './Spinner.svelte'

  // sheet: the window whose jobs these are; without it, all others.
  let { sheet = null, class: extra = '' } = $props()
  const MOST = 3
  let list = $derived(shownJobs(sheet))
  let more = $derived(list.length - MOST)

  function left(s) {
    if (!s) return ''
    if (s < 50) return `${Math.max(5, Math.ceil(s / 5) * 5)} s left`
    if (s < 5400) return `${Math.max(1, Math.round(s / 60))} min left`
    return `${Math.round(s / 3600)} h left`
  }
</script>

{#if list.length}
  <div class="shrink-0 border-t border-line bg-surface/60 {extra}" role="status" aria-live="polite" transition:slide={{ duration: 160 }}>
    {#each list.slice(0, MOST) as j (j.id)}
      {@const percent = j.total > 0 ? Math.min(100, Math.floor((j.done / j.total) * 100)) : null}
      <div class="py-2.5" transition:slide={{ duration: 160 }}>
        <div class="mb-2 flex items-center gap-2.5 text-[12.5px]">
          <span class="grid h-4 w-4 shrink-0 place-items-center text-accent">{#if j.ended}<Icon name="check" class="h-4 w-4" />{:else}<Spinner class="h-3.5 w-3.5" />{/if}</span>
          <span class="min-w-0 flex-1 truncate text-ink" title={j.text}>{j.text}</span>
          {#if j.ended}<span class="shrink-0 text-accent">Done</span>
          {:else if percent !== null}<span class="shrink-0 text-mute tabular-nums">{left(j.left)}{j.left ? ' · ' : ''}<span class="font-medium text-ink">{percent}%</span></span>{/if}
        </div>
        <div class="meter !h-1" role="progressbar" aria-label={j.text} aria-valuemin="0" aria-valuemax="100" aria-valuenow={percent ?? undefined}>
          {#if percent !== null}<div style="width:{Math.max(1, percent)}%"></div>{:else}<div class="indeterminate w-1/3"></div>{/if}
        </div>
      </div>
    {/each}
    {#if more > 0}<p class="hint -mt-0.5 pb-2.5">and {more} more</p>{/if}
  </div>
{/if}
