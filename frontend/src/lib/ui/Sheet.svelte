<script module>
  let last = 0
</script>

<script>
  import { onMount } from 'svelte'
  import { jobs } from '../jobs.svelte.js'
  import Icon from './Icon.svelte'
  import Jobs from './Jobs.svelte'
  let { title, onclose, onsubmit = null, children, footer, z = 'z-30' } = $props()
  const self = ++last
  let form

  onMount(() => {
    const before = document.activeElement
    jobs.sheets.push(self)
    const timer = setTimeout(() => {
      const target = form.querySelector('[data-focus], input:not([type=checkbox]):not([type=radio]):not(:disabled), textarea') ?? form.querySelector('footer button') ?? form
      target.focus()
    }, 30)
    return () => {
      clearTimeout(timer)
      jobs.sheets.splice(jobs.sheets.indexOf(self), 1)
      before?.focus?.()
    }
  })

  function key(e) {
    if (e.key === 'Escape' && onclose && jobs.sheets.at(-1) === self) { e.preventDefault(); onclose() }
  }
  function submit(e) {
    e.preventDefault()
    onsubmit?.(e)
  }
</script>

<svelte:window onkeydown={key} />

<div class="under-bar grid grid-rows-[minmax(0,1fr)] place-items-center fade bg-black/60 p-4 backdrop-blur-[3px] {z}" role="presentation">
  <form bind:this={form} data-sheet class="rise flex max-h-full w-[440px] max-w-full flex-col rounded-[16px] border border-edge bg-surface shadow-2xl shadow-black/60 outline-none focus:outline-none" tabindex="-1" onsubmit={submit}>
    <header class="flex shrink-0 items-center gap-2 pt-4 pr-3 pb-3 pl-5">
      <h2 class="min-w-0 flex-1 truncate text-[16px] font-semibold text-ink">{title}</h2>
      {#if onclose}<button type="button" class="btn btn-icon" title="Close (Esc)" onclick={onclose}><Icon name="x" /></button>{/if}
    </header>
    <div class="min-h-0 space-y-3.5 overflow-x-hidden overflow-y-auto px-5 pt-0.5 pb-5 [overflow-wrap:anywhere]">{@render children()}</div>
    <Jobs sheet={self} class="px-5" />
    {#if footer}<footer class="flex shrink-0 items-center gap-2 border-t border-line px-5 py-4 [&>button]:h-9 [&>button]:flex-1">{@render footer()}</footer>{/if}
  </form>
</div>
