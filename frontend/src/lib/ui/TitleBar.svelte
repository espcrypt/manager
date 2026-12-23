<script>
  // The title bar of a window: the system draws none. Dragging and resizing are
  // done by the runtime, from the CSS property --wails-draggable.
  import { onMount } from 'svelte'

  // fixed: the window has one size, so only minimise and close.
  let { class: cls = 'h-9', full = $bindable(false), fixed = false, onclose, children } = $props()
  const rt = window.runtime
  const web = !!window.espcryptWeb
  const mac = !web && /Mac/.test(navigator.userAgent)
  const linux = !web && /Linux/.test(navigator.userAgent)
  let big = $state(false)
  let front = $state(true)

  async function look() {
    const [f, m] = await Promise.all([rt.WindowIsFullscreen(), rt.WindowIsMaximised()])
    full = !!f
    big = !!m
    document.documentElement.classList.toggle('framed', linux && !full && !big)
    if (mac) return
    // No edges to pull while the window fills the screen; a click in the
    // corner then reaches the close button.
    const flags = window.wails?.flags
    if (!flags) return
    flags.enableResize = !fixed && !full && !big
    if (!flags.enableResize && flags.resizeEdge) {
      flags.resizeEdge = undefined
      document.documentElement.style.cursor = ''
    }
  }

  onMount(() => {
    let timer
    // Some systems report the new state only a moment after the new size.
    const later = () => { look(); clearTimeout(timer); timer = setTimeout(look, 250) }
    later()
    window.addEventListener('resize', later)
    return () => { clearTimeout(timer); window.removeEventListener('resize', later) }
  })

  const minimise = () => rt.WindowMinimise()
  const maximise = () => { if (!full && !fixed) rt.WindowToggleMaximise() }
  const fullscreen = () => (full ? rt.WindowUnfullscreen() : rt.WindowFullscreen())
  // What has the keyboard keeps it.
  const keep = (e) => e.preventDefault()
  function double(e) {
    if (!e.target.closest('button, input, select, a')) maximise()
  }
</script>

<svelte:window onfocus={() => (front = true)} onblur={() => (front = false)} />

{#snippet light(label, color, path, run)}
  <button type="button" tabindex="-1" class="light" style:--light={color} title={label} aria-label={label} onmousedown={keep} onclick={run}>
    <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d={path} /></svg>
  </button>
{/snippet}

{#snippet control(label, path, run, extra = '')}
  <button type="button" tabindex="-1" class="control {extra}" title={label} aria-label={label} onmousedown={keep} onclick={run}>
    <svg viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1" aria-hidden="true"><path d={path} /></svg>
  </button>
{/snippet}

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="titlebar {cls} {front ? '' : 'is-back'}" style="--wails-draggable:drag" ondblclick={double}>
  {#if mac}
    <div class="lights">
      {@render light('Close', 'var(--color-bad)', 'M3.5 3.5l5 5M8.5 3.5l-5 5', onclose)}
      {@render light('Minimise', 'var(--color-warn)', 'M3 6h6', minimise)}
      {#if !fixed}{@render light(full ? 'Leave full screen' : 'Full screen', 'var(--color-fast)', 'M6 3v6M3 6h6', fullscreen)}{/if}
    </div>
  {/if}
  <div class="flex min-w-0 flex-1 items-center gap-2 {mac ? 'pr-3' : 'pr-2 pl-3.5'}">{@render children()}</div>
  {#if !mac && !full}
    <div class="flex h-full shrink-0">
      {#if !web}{@render control('Minimise', 'M0 5.5h10', minimise)}{/if}
      {#if !fixed && !web}{@render control(big ? 'Restore' : 'Maximise', big ? 'M.5 2.5h7v7h-7zM2.5 2.5v-2h7v7h-2' : 'M.5.5h9v9h-9z', maximise)}{/if}
      {@render control('Close', 'M.5.5l9 9M9.5.5l-9 9', onclose, 'control-close')}
    </div>
  {:else if !mac}<div class="w-3 shrink-0"></div>{/if}
</div>
