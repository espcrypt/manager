<script>
  import { onDestroy } from 'svelte'
  import { app, boardState, firmwareName, lockBoard, go, Go } from '../lib/store.svelte.js'
  import { lockAllVaults } from '../lib/vaults.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Brand from '../lib/ui/Brand.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import UnlockFields from '../lib/shell/UnlockFields.svelte'

  let { sections, recents, copied } = $props()
  let phase = $derived(boardState())
  let st = $derived(app.status)
  let active = $derived(app.devices.find((d) => d.active))

  // Health: storage, flash wear, connection and the last backup.
  let health = $state(null)
  let healthBusy = false
  async function loadHealth() {
    if (healthBusy || !active) return
    healthBusy = true
    try { health = await Go.Health() } catch { health = null }
    healthBusy = false
  }
  $effect(() => { if (active && (phase === 'unlocked' || phase === 'locked')) { void st.unlocked; void app.reload; loadHealth() } else health = null })
  const timer = setInterval(loadHealth, 30000)
  onDestroy(() => clearInterval(timer))
  const dot = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', unknown: 'bg-faint' }
  const tone = { ok: 'text-ink', warn: 'text-warn', bad: 'text-bad', unknown: 'text-mute' }
  const actions = { backup: 'mirror', update: 'esp32' }
  let attention = $derived(health?.items?.filter((i) => i.level === 'bad' || i.level === 'warn') ?? [])
  const rows = (id) => sections.find((s) => s.id === id)?.rows ?? []
  const source = (id) => sections.find((s) => s.id === id)?.source
  let vaults = $derived([...rows('vaults')].sort((a, b) => (b.button?.label === 'Lock') - (a.button?.label === 'Lock')).slice(0, 3))
  let openVaults = $derived(rows('vaults').filter((r) => r.button?.label === 'Lock').length)
  let everything = $derived(['accounts', 'codes', 'keys', 'ssh'].flatMap(rows))
  let recent = $derived(recents.map((id) => everything.find((r) => r.id === id)).filter(Boolean).slice(0, 4))
  let tiles = $derived([
    ['vaults', 'disk', 'Vaults'], ['accounts', 'password', 'Accounts'], ['keys', 'code', 'Keys'], ['ssh', 'terminal', 'SSH keys'],
  ].filter(([id]) => sections.some((s) => s.id === id)))

  const hero = {
    unlocked: ['unlock', 'Unlocked', 'bg-ok/15 text-ok'], locked: ['lock', 'Locked', 'bg-warn/15 text-warn'], none: ['usb', 'Not connected', 'bg-raised text-mute'],
    setup: ['shield', 'Choose a passphrase', 'bg-warn/15 text-warn'], storage: ['shield', 'Prepare the storage', 'bg-warn/15 text-warn'],
    reading: ['chip', 'Reading your espvault', 'bg-raised text-mute'], searching: ['wifi', 'Checking Wi-Fi', 'bg-raised text-mute'], boot: ['chip', 'Starting', 'bg-raised text-mute'],
  }
  let busy = $derived(phase === 'reading' || phase === 'searching' || phase === 'boot')
</script>

<div class="space-y-3 px-4 pt-0.5">
  <section class="rounded-lg bg-surface p-3">
    <div class="flex items-center gap-3">
      <span class="grid h-10 w-10 shrink-0 place-items-center rounded-lg {hero[phase][2]}">
        {#if busy}<Spinner class="h-5 w-5" />{:else}<Icon name={hero[phase][0]} class="h-5 w-5" />{/if}
      </span>
      <span class="min-w-0 flex-1">
        <span class="block truncate text-[14px] font-semibold text-ink">{hero[phase][1]}</span>
        <span class="block truncate text-[12px] text-mute">
          {#if active}{active.chip} · {active.serial?.slice(-6)} · {active.transport === 'wifi' ? 'Wi-Fi' : 'USB'} · {firmwareName(st.firmware)} {st.firmwareVersion ?? ''}
          {:else if phase === 'searching'}{app.search.waiting.join(', ')}
          {:else}It connects by itself{/if}
        </span>
      </span>
      {#if phase === 'unlocked'}<button type="button" class="btn" onclick={lockBoard}><Icon name="lock" /> Lock</button>
      {:else if phase === 'setup' || phase === 'storage'}<button type="button" class="btn btn-primary" onclick={() => go('security')}>Continue</button>{/if}
    </div>
    {#if phase === 'locked'}
      <div class="mt-3 space-y-1.5"><UnlockFields /></div>
    {/if}
  </section>

  {#if tiles.length}
    <div class="grid gap-2" style="grid-template-columns: repeat({tiles.length}, minmax(0, 1fr))">
      {#each tiles as [id, icon, label] (id)}
        <button type="button" class="rounded-lg bg-surface px-2.5 py-2 text-left hover:bg-raised" onclick={() => go(id)}>
          <span class="flex items-center justify-between">
            <Icon name={icon} class="h-4 w-4 text-mute" />
            <span class="text-[14px] font-semibold text-ink tabular-nums">{#if source(id)?.pending}<span class="skeleton inline-block h-3 w-4"></span>{:else}{rows(id).filter((r) => !r.note).length}{/if}</span>
          </span>
          <span class="mt-0.5 block truncate text-[12px] text-mute">{label}</span>
        </button>
      {/each}
    </div>
  {/if}

  {#if health?.items?.length}
    <section>
      <div class="flex items-center gap-2 pb-1.5">
        <h2 class="flex-1 text-[11.5px] font-semibold text-mute">Health</h2>
        <span class="flex items-center gap-1.5 text-[11px] {tone[health.level]}"><span class="h-1.5 w-1.5 rounded-full {dot[health.level]}"></span>{health.level === 'ok' ? 'All good' : `${attention.length} to look at`}</span>
      </div>
      <div class="grid grid-cols-2 gap-2">
        {#each health.items as item (item.key)}
          <button type="button" class="min-w-0 rounded-lg bg-surface px-2.5 py-2 text-left {item.action ? 'hover:bg-raised' : 'cursor-default'}" title={item.detail}
            onclick={() => item.action && go(actions[item.action])}>
            <span class="flex items-center gap-1.5 text-[11.5px] text-mute"><span class="h-1.5 w-1.5 shrink-0 rounded-full {dot[item.level]}"></span><span class="truncate">{item.title}</span></span>
            <span class="mt-0.5 block truncate text-[13px] font-semibold {tone[item.level]}">{item.value}</span>
            {#if item.percent >= 0}
              <div class="meter mt-1 !h-1"><div class={item.level === 'bad' ? '!bg-bad' : item.level === 'warn' ? '!bg-warn' : ''} style="width:{Math.max(2, item.percent)}%"></div></div>
            {/if}
            <span class="mt-0.5 block truncate text-[10.5px] text-mute">{item.detail}</span>
          </button>
        {/each}
      </div>
    </section>
  {/if}

  {#if phase === 'unlocked'}
    <section>
      <h2 class="pb-1.5 text-[11.5px] font-semibold text-mute">Recently used</h2>
      {#if recent.length}
        <div class="grid grid-cols-2 gap-2">
          {#each recent as row (row.id)}
            <button type="button" class="flex min-w-0 items-center gap-2.5 rounded-lg bg-surface px-2.5 py-1.5 text-left hover:bg-raised" title="Click to copy" onclick={() => row.press?.()}>
              <span class="mark">{#if row.brand && copied !== row.id}<Brand slug={row.brand} class="h-4 w-4" />{:else}<Icon name={copied === row.id ? 'check' : row.icon} class="h-4 w-4 {copied === row.id ? 'text-ok' : ''}" />{/if}</span>
              <span class="min-w-0 flex-1">
                <span class="title block">{row.title}</span>
                <span class="sub block {copied === row.id ? 'text-ok' : row.code || row.value ? '!text-accent tabular-nums' : ''}">{copied === row.id ? 'Copied' : row.code ? `${row.code.slice(0, 3)} ${row.code.slice(3)}` : (row.value ?? 'Click to copy')}</span>
              </span>
            </button>
          {/each}
        </div>
      {:else}
        <p class="rounded-lg bg-surface px-3 py-2.5 text-center text-[12px] text-mute">What you copy shows up here.</p>
      {/if}
    </section>
  {/if}

  {#if vaults.length}
    <section>
      <div class="flex items-center pb-1.5">
        <h2 class="flex-1 text-[11.5px] font-semibold text-mute">Vaults</h2>
        {#if openVaults > 1}<button type="button" class="btn h-8" onclick={lockAllVaults}><Icon name="lock" /> Lock all</button>{/if}
      </div>
      <div class="!mx-0 group">
        {#each vaults as row (row.id)}
          <div class="flex items-center gap-2 pr-3">
            <button type="button" class="item min-w-0 flex-1 hover:bg-raised" onclick={() => row.press?.()}>
              <span class="mark">{#if row.busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name={row.icon} class="h-4 w-4" />{/if}</span>
              <span class="min-w-0 flex-1"><span class="title block">{row.title}</span><span class="sub block {row.tone}">{row.sub}</span></span>
            </button>
            {#if row.button}<button type="button" class="btn {row.button.primary ? 'btn-primary' : ''}" disabled={row.busy || row.button.disabled} onclick={row.button.run}>{row.button.label}</button>{/if}
          </div>
          {#if row.busy}<div class="meter !h-0.5"><div class="indeterminate w-1/3"></div></div>{/if}
        {/each}
      </div>
    </section>
  {/if}
</div>
