<script>
  import { app, Go, run, refreshStatus, shortPort, isUnlocking, askUnlock, lockBoard, mod } from '../store.svelte.js'
  import { tr } from '../i18n.js'
  import Icon from '../ui/Icon.svelte'
  import Spinner from '../ui/Spinner.svelte'
  let { phase, state: stateName, dot } = $props()

  let open = $state(false)
  let switching = $state('')
  let at = $state(-1)
  let root
  let list = $state()

  let active = $derived(app.devices.find((d) => d.active))
  let boards = $derived([...app.devices].sort((a, b) => name(a).localeCompare(name(b))))
  let problem = $derived(['', 'blocked', 'silent'].includes(app.search.problem ?? '') ? '' : app.search.problem)
  let joining = $derived((app.search.connecting ?? '').split(', ').filter(Boolean))
  let any = $derived(boards.length > 0 || joining.length > 0 || !!problem)
  let busy = $derived(phase === 'searching' || phase === 'reading' || !!switching || isUnlocking())
  let lockable = $derived((phase === 'unlocked' || phase === 'locked') && !isUnlocking() && !switching)

  const code = (d) => (d.serial ? d.serial.slice(-6) : shortPort(d.port))
  const name = (d) => `${d.chip} ${code(d)}`
  const link = (d) => (d.transport === 'wifi' ? 'Wi-Fi' : 'USB')

  $effect(() => { if (!any && open) open = false })
  $effect(() => { if (open && list) list.querySelectorAll('button')[at]?.focus() })

  function toggle() {
    at = open ? -1 : Math.max(0, boards.findIndex((d) => d.active))
    open = !open
  }
  async function choose(d) {
    open = false
    if (d.active || switching) return
    switching = d.id
    try { if (await run(() => Go.SetActiveVaultDevice(d.id))) await refreshStatus() } finally { switching = '' }
  }
  function key(e) {
    if (!open) return
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); open = false; root.querySelector('[data-picker]')?.focus() }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : -1) + boards.length) % boards.length }
  }
</script>

<svelte:window onclick={(e) => { if (open && !root?.contains(e.target)) open = false }} onblur={() => (open = false)} />

{#snippet about(d, title, sub)}
  <span class="min-w-0 flex-1">
    <span class="block truncate text-[13px] font-medium text-ink">{title}</span>
    {#if sub}<span class="block truncate text-[11.5px] text-mute">{sub}</span>{/if}
  </span>
{/snippet}

<div bind:this={root} role="presentation" class="shrink-0 border-t border-line" onkeydown={key}>
  {#if open}
    <div bind:this={list} class="fade max-h-[45vh] overflow-y-auto border-b border-line bg-surface" role="listbox" aria-label="Choose an espvault">
      {#each boards as d (d.id)}
        <button type="button" role="option" aria-selected={!!d.active} class="flex h-12 w-full items-center gap-3 border-l-2 pr-3.5 pl-3 text-left transition-colors hover:bg-[#ffffff0d] focus-visible:bg-[#ffffff0d] focus-visible:outline-none {d.active ? 'border-accent bg-accent/8' : 'border-transparent'}" onclick={() => choose(d)}>
          <Icon name="chip" class="h-4 w-4 shrink-0 {d.active ? 'text-accent' : 'text-mute'}" />
          {@render about(d, name(d), `${d.unlocked ? 'Unlocked' : 'Locked'} · ${link(d)}`)}
          {#if d.active}<Icon name="check" class="h-4 w-4 shrink-0 text-accent" />{/if}
        </button>
      {/each}
      {#each joining as who (who)}
        <div class="flex h-11 items-center gap-3 border-l-2 border-transparent pr-3.5 pl-3"><Spinner class="h-4 w-4 shrink-0" /><span class="min-w-0 flex-1 truncate text-[12px] text-mute">Connecting to {who}…</span></div>
      {/each}
      {#if problem}<div class="flex items-start gap-3 border-l-2 border-transparent py-2.5 pr-3.5 pl-3"><Icon name="wifi" class="mt-px h-4 w-4 shrink-0 text-warn" /><span class="min-w-0 flex-1 text-[11.5px] leading-4 text-mute">{tr(problem)}</span></div>{/if}
    </div>
  {/if}
  <div class="flex h-14 items-stretch">
    <button type="button" data-picker class="flex min-w-0 flex-1 items-center gap-3 pl-3.5 text-left transition-colors {any ? 'pr-1 hover:bg-[#ffffff0a]' : 'pr-3.5'} focus-visible:-outline-offset-2" title={any ? 'Your espvaults' : ''} aria-haspopup="listbox" aria-expanded={open} disabled={!any} onclick={toggle}>
      <span class="grid w-4 shrink-0 place-items-center">{#if busy}<Spinner class="h-3.5 w-3.5" />{:else}<span class="h-2 w-2 rounded-full {dot}"></span>{/if}</span>
      {#if active && phase !== 'none'}{@render about(active, name(active), `${isUnlocking() ? 'Unlocking' : stateName} · ${link(active)}`)}{:else}{@render about(null, stateName, '')}{/if}
      {#if any}<Icon name="chevron" class="h-3.5 w-3.5 shrink-0 text-mute transition-transform {open ? 'rotate-90' : '-rotate-90'}" />{/if}
    </button>
    {#if phase === 'unlocked' || phase === 'locked'}
      <button type="button" class="grid w-11 shrink-0 place-items-center text-mute transition-colors enabled:hover:bg-[#ffffff0a] enabled:hover:text-ink disabled:opacity-40 focus-visible:-outline-offset-2" title={phase === 'unlocked' ? `Lock (${mod}L)` : `Unlock (${mod}L)`} aria-label={phase === 'unlocked' ? 'Lock' : 'Unlock'} disabled={!lockable} onclick={() => (phase === 'unlocked' ? lockBoard() : askUnlock())}><Icon name={phase === 'unlocked' ? 'lock' : 'unlock'} class="h-4 w-4" /></button>
    {/if}
  </div>
</div>
