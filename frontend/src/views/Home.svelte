<script>
  import { onDestroy } from 'svelte'
  import { app, boardState, firmwareName, lockBoard, go, Go } from '../lib/store.svelte.js'
  import { lockAllVaults } from '../lib/vaults.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Brand from '../lib/ui/Brand.svelte'
  import Live from '../lib/ui/Live.svelte'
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

<div class="space-y-5 px-6 pt-0.5">
  <section class="card p-4">
    <div class="flex items-center gap-3.5">
      <span class="grid h-12 w-12 shrink-0 place-items-center rounded-lg {hero[phase][2]}">
        {#if busy}<Spinner class="h-5 w-5" />{:else}<Icon name={hero[phase][0]} class="h-5 w-5" />{/if}
      </span>
      <span class="min-w-0 flex-1">
        <span class="block truncate text-[16px] leading-6 font-semibold text-ink">{hero[phase][1]}</span>
        <span class="block truncate text-[12.5px] text-mute">
          {#if active}{active.chip} · {active.serial?.slice(-6)} · {active.transport === 'wifi' ? 'Wi-Fi' : 'USB'} · {firmwareName(st.firmware)} {st.firmwareVersion ?? ''}
          {:else if phase === 'searching'}{app.search.waiting.join(', ')}
          {:else}It connects by itself{/if}
        </span>
      </span>
      {#if phase === 'unlocked'}<button type="button" class="btn" onclick={lockBoard}><Icon name="lock" /> Lock</button>
      {:else if phase === 'setup' || phase === 'storage'}<button type="button" class="btn btn-primary" onclick={() => go('security')}>Continue</button>{/if}
    </div>
    {#if phase === 'locked'}
      <div class="mt-4 space-y-2"><UnlockFields /></div>
    {/if}
  </section>

  {#if tiles.length}
    <div class="grid gap-3" style="grid-template-columns: repeat({tiles.length}, minmax(0, 1fr))">
      {#each tiles as [id, icon, label] (id)}
        <button type="button" class="card card-press p-3.5 text-left" onclick={() => go(id)}>
          <span class="mark"><Icon name={icon} class="h-4 w-4" /></span>
          <span class="mt-3 block text-[22px] leading-7 font-semibold text-ink tabular-nums">{#if source(id)?.pending}<span class="skeleton inline-block h-5 w-6 align-middle"></span>{:else}{rows(id).filter((r) => !r.note).length}{/if}</span>
          <span class="block truncate text-[12.5px] text-mute">{label}</span>
        </button>
      {/each}
    </div>
  {/if}

  {#if phase === 'unlocked'}
    <section>
      <h2 class="label pb-2">Recently used</h2>
      {#if recent.length}
        <div class="grid grid-cols-2 gap-3">
          {#each recent as row (row.id)}
            <button type="button" class="flex min-w-0 items-center gap-3 card card-press px-3 py-2.5 text-left" title="Click to copy" onclick={() => row.press?.()}>
              <span class="mark {row.brand ? 'mark-dim' : ''}">{#if row.brand && copied !== row.id}<Brand slug={row.brand} class="h-4 w-4" />{:else}<Icon name={copied === row.id ? 'check' : row.icon} class="h-4 w-4 {copied === row.id ? 'text-ok' : ''}" />{/if}</span>
              <span class="min-w-0 flex-1">
                <span class="title block">{row.title}</span>
                <span class="sub block {copied === row.id ? 'text-ok' : row.code || row.value ? '!text-accent tabular-nums' : ''}">{copied === row.id ? 'Copied' : row.code ? `${row.code.slice(0, 3)} ${row.code.slice(3)}` : (row.value ?? 'Click to copy')}</span>
              </span>
            </button>
          {/each}
        </div>
      {:else}
        <p class="card px-4 py-5 text-center text-[13px] text-mute">What you copy shows up here.</p>
      {/if}
    </section>
  {/if}

  {#if vaults.length}
    <section>
      <div class="flex items-center pb-2">
        <h2 class="label flex-1">Vaults</h2>
        {#if openVaults > 1}<button type="button" class="btn h-8" onclick={lockAllVaults}><Icon name="lock" /> Lock all</button>{/if}
      </div>
      <div class="!mx-0 group">
        {#each vaults as row (row.id)}
          <div class="item-press">
          <div class="flex items-center gap-2 pr-3.5">
            <button type="button" class="item min-w-0 flex-1" onclick={() => row.press?.()}>
              <span class="mark {row.icon === 'unlock' ? '' : 'mark-dim'}">{#if row.busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name={row.icon} class="h-4 w-4" />{/if}</span>
              <span class="min-w-0 flex-1"><span class="title block">{row.title}</span><span class="sub block {row.tone}">{row.sub}</span></span>
            </button>
            {#if row.button}<button type="button" class="btn min-w-[84px] {row.button.primary ? 'btn-primary' : ''}" disabled={row.busy || row.button.disabled} onclick={row.button.run}>{row.button.label}</button>{/if}
          </div>
          {#if row.live}<Live kind="vault" {...row.live} class="-mt-1 pr-3.5 pb-2.5 pl-[58px] box-content" />{/if}
          </div>
          {#if row.busy}<div class="meter !h-0.5"><div class="indeterminate w-1/3"></div></div>{/if}
        {/each}
      </div>
    </section>
  {/if}

  {#if health?.items?.length}
    <section>
      <div class="flex items-center gap-2 pb-2">
        <h2 class="label flex-1">Health</h2>
        <span class="pill {health.level === 'ok' ? 'pill-on' : health.level === 'warn' || health.level === 'bad' ? 'pill-warn' : ''}">{health.level === 'ok' ? 'All good' : `${attention.length} to look at`}</span>
      </div>
      <div class="group !mx-0">
        {#each health.items as item (item.key)}
          <button type="button" class="item !min-h-[46px] {item.action ? 'item-press' : 'cursor-default'}" title={item.detail} onclick={() => item.action && go(actions[item.action])}>
            <span class="h-2 w-2 shrink-0 rounded-full {dot[item.level]}"></span>
            <span class="min-w-0 flex-1"><span class="title block">{item.title}</span><span class="sub block">{item.detail}</span></span>
            {#if item.percent >= 0}<span class="meter w-24 shrink-0"><span class="block h-full rounded-full {item.level === 'bad' ? 'bg-bad' : item.level === 'warn' ? 'bg-warn' : 'bg-accent'}" style="width:{Math.max(2, item.percent)}%"></span></span>{/if}
            <span class="max-w-[40%] shrink-0 truncate text-right text-[13px] font-medium {tone[item.level]}">{item.value}</span>
          </button>
        {/each}
      </div>
    </section>
  {/if}
</div>
