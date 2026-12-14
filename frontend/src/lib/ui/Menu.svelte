<script>
  import Icon from './Icon.svelte'
  let { items = [], label = 'More' } = $props()
  let open = $state(false)
  let place = $state({ top: 0, right: 0, up: false })
  let button

  function toggle(e) {
    e.stopPropagation()
    if (open) { open = false; return }
    const box = button.getBoundingClientRect()
    const root = parseFloat(getComputedStyle(document.documentElement).fontSize)
    const height = items.length * root * 1.875 + 10
    const up = box.bottom + height > window.innerHeight - 8
    place = { top: up ? box.top - height - 2 : box.bottom + 2, right: window.innerWidth - box.right, up }
    open = true
  }
  const close = () => (open = false)
  function key(e) {
    if (open && e.key === 'Escape') { e.preventDefault(); close(); button.focus() }
  }
</script>

<svelte:window onclick={close} onkeydown={key} onresize={close} />

<button bind:this={button} type="button" class="btn btn-icon" title={label} aria-haspopup="menu" aria-expanded={open} onclick={toggle}><Icon name="more" /></button>
{#if open}
  <div class="fixed z-20 min-w-40 rounded-sm border border-edge bg-raised py-1 shadow-xl shadow-black/60" role="menu" style="top:{place.top}px; right:{place.right}px">
    {#each items as item}
      <button type="button" role="menuitem" class="flex h-[28px] w-full items-center gap-2.5 px-3 text-left text-[12.5px] hover:bg-hover {item.danger ? 'text-bad' : 'text-ink'}" onclick={(e) => { e.stopPropagation(); close(); item.run() }}>
        <Icon name={item.icon} class="h-3.5 w-3.5 {item.danger ? '' : 'text-mute'}" />{item.label}
      </button>
    {/each}
  </div>
{/if}
