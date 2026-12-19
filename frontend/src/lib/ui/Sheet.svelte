<script module>
  const open = []
</script>

<script>
  import { onMount } from 'svelte'
  import Icon from './Icon.svelte'
  let { title, onclose, onsubmit = null, children, footer, z = 'z-30' } = $props()
  const self = {}
  let form

  onMount(() => {
    const before = document.activeElement
    open.push(self)
    const timer = setTimeout(() => {
      const target = form.querySelector('[data-focus], input:not([type=checkbox]):not([type=radio]):not(:disabled), textarea') ?? form.querySelector('footer button') ?? form
      target.focus()
    }, 30)
    return () => {
      clearTimeout(timer)
      open.splice(open.indexOf(self), 1)
      before?.focus?.()
    }
  })

  function key(e) {
    if (e.key === 'Escape' && onclose && open.at(-1) === self) { e.preventDefault(); onclose() }
  }
  function submit(e) {
    e.preventDefault()
    onsubmit?.(e)
  }
</script>

<svelte:window onkeydown={key} />

<div class="fixed inset-0 grid place-items-center bg-black/65 p-4 {z}" role="presentation">
  <form bind:this={form} data-sheet class="rise flex max-h-full w-[400px] max-w-full flex-col rounded-lg border border-edge bg-surface shadow-2xl shadow-black/60 outline-none focus:outline-none" tabindex="-1" onsubmit={submit}>
    <header class="flex shrink-0 items-center gap-2 py-2 pr-2 pl-4">
      <h2 class="min-w-0 flex-1 truncate text-[13.5px] font-semibold text-ink">{title}</h2>
      {#if onclose}<button type="button" class="btn btn-icon" title="Close (Esc)" onclick={onclose}><Icon name="x" /></button>{/if}
    </header>
    <div class="min-h-0 space-y-3 overflow-x-hidden overflow-y-auto px-4 pb-4 [overflow-wrap:anywhere]">{@render children()}</div>
    {#if footer}<footer class="flex shrink-0 items-center gap-2 border-t border-line px-4 py-3 [&>button]:flex-1">{@render footer()}</footer>{/if}
  </form>
</div>
