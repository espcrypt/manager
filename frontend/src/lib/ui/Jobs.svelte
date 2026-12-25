<script>
  import { shownJobs, reach } from '../jobs.svelte.js'
  import { fmtSpeed } from '../live.svelte.js'
  import { tr } from '../i18n.js'

  // sheet: the window whose jobs these are; without it, all others.
  let { sheet = null, class: extra = '' } = $props()
  const MOST = 3
  let list = $derived(shownJobs(sheet))
  let more = $derived(list.length - MOST)

  let now = $state(Date.now())
  let moving = $derived(list.some((j) => j.plan && !j.ended))
  $effect(() => {
    if (!moving) return
    now = Date.now()
    const t = setInterval(() => (now = Date.now()), 200)
    return () => clearInterval(t)
  })

  function left(s) {
    if (!s) return ''
    if (s < 50) return `${Math.max(5, Math.ceil(s / 5) * 5)} s left`
    if (s < 5400) return `${Math.max(1, Math.round(s / 60))} min left`
    return `${Math.round(s / 3600)} h left`
  }
  function note(j, r) {
    if (j.ended) return 'Done'
    if (r.counted) return [j.speed >= 1024 && fmtSpeed(j.speed).join(' '), left(j.left), `${Math.floor(r.part * 100)}%`].filter(Boolean).join(' · ')
    return r.steps ? `Step ${r.step} of ${r.steps}` : ''
  }
</script>

<!-- No closing animation: it stands still while another window covers this one,
     and the bar of finished work would stay. -->
{#if list.length}
  <div class="shrink-0 border-t border-line bg-surface/60 {extra}" role="status">
    {#each list.slice(0, MOST) as j (j.id)}
      {@const r = reach(j, now)}
      {@const words = note(j, r)}
      <div class="fade flex h-9 items-center gap-3 text-[12.5px]">
        <span class="max-w-[60%] shrink-0 truncate text-ink" title={tr(j.text)}>{tr(j.text)}</span>
        <div class="meter !h-1 min-w-0 flex-1" role="progressbar" aria-label={tr(j.text)} aria-valuemin="0" aria-valuemax="100" aria-valuenow={r.part === null ? undefined : Math.floor(r.part * 100)}>
          {#if r.part !== null}<div style="width:{Math.max(1, r.part * 100)}%"></div>{:else}<div class="indeterminate w-1/3"></div>{/if}
        </div>
        {#if words}<span class="shrink-0 text-right tabular-nums {j.ended ? 'text-accent' : 'text-mute'}">{words}</span>{/if}
      </div>
    {/each}
    {#if more > 0}<p class="hint -mt-1 pb-2">and {more} more</p>{/if}
  </div>
{/if}
