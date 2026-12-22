<script>
  import Icon from './Icon.svelte'
  let { items = [], label = 'More' } = $props()
  let open = $state(false)
  let place = $state({ top: 0, right: 0, max: 0 })
  let button
  let menu = $state()

  const MARGIN = 8

  // Place the menu below the button, or above it when there is more room
  // there, and always keep it inside the window (it scrolls if it is taller).
  function position() {
    if (!button || !menu) return
    const box = button.getBoundingClientRect()
    const room = window.innerHeight - MARGIN * 2
    const height = Math.min(menu.scrollHeight, room)
    const below = window.innerHeight - MARGIN - box.bottom - 2
    const above = box.top - MARGIN - 2
    let top
    if (height <= below) top = box.bottom + 2
    else if (height <= above) top = box.top - height - 2
    else top = Math.max(MARGIN, window.innerHeight - MARGIN - height)
    const right = Math.max(MARGIN, window.innerWidth - box.right)
    place = { top, right, max: room }
  }

  function toggle(e) {
    e.stopPropagation()
    if (open) { open = false; return }
    place = { top: -9999, right: 0, max: window.innerHeight - MARGIN * 2 }
    open = true
  }

  $effect(() => {
    if (open && menu) position()
  })

  // The page scrolls inside its own panes, so listen for any scroll; a
  // scroll inside the menu itself keeps it open.
  $effect(() => {
    if (!open) return
    const onScroll = (e) => { if (!menu?.contains(e.target)) close() }
    document.addEventListener('scroll', onScroll, true)
    return () => document.removeEventListener('scroll', onScroll, true)
  })
  const close = () => (open = false)
  function key(e) {
    if (open && e.key === 'Escape') { e.preventDefault(); close(); button.focus() }
  }
</script>

<svelte:window onclick={close} onkeydown={key} onresize={close} />

<button bind:this={button} type="button" class="btn btn-icon {open ? '!bg-raised !text-ink' : ''}" title={label} aria-haspopup="menu" aria-expanded={open} onclick={toggle}><Icon name="more" /></button>
{#if open}
  <div bind:this={menu} class="fade fixed z-20 min-w-48 overflow-y-auto rounded-md border border-edge bg-[#22222a] p-1 shadow-2xl shadow-black/70" role="menu" style="top:{place.top}px; right:{place.right}px; max-height:{place.max}px">
    {#each items as item}
      <button type="button" role="menuitem" class="flex h-8 w-full items-center gap-2.5 rounded-xs px-2.5 text-left text-[13px] hover:bg-[#ffffff14] {item.danger ? 'text-bad' : 'text-ink'}" onclick={(e) => { e.stopPropagation(); close(); item.run() }}>
        <Icon name={item.icon} class="h-4 w-4 {item.danger ? '' : 'text-mute'}" />{item.label}
      </button>
    {/each}
  </div>
{/if}
