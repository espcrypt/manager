<script>
  import { app, Go, run, cleanError } from '../../lib/store.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Icon from '../../lib/ui/Icon.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import { remember, remembered } from '../../lib/resource.svelte.js'
  let { back } = $props()

  const actions = [
    ['locked', 'Locked', '#ff0000'],
    ['unlocked', 'Unlocked', '#00ff00'],
    ['noPassphrase', 'No passphrase yet', '#ff6000'],
    ['unlocking', 'Unlocking', '#ff0000'],
    ['backupSync', 'Backup and sync', '#ff0000'],
    ['updating', 'Updating firmware', '#ff6000'],
    ['bootConfirm', 'Waiting for BOOT', '#ffffff'],
    ['wireless', 'Wireless only', '#0030ff'],
  ]
  const percent = (level) => Math.round((level * 100) / 255)
  const level = (value) => Math.round((value * 255) / 100)

  let led = $state(null)
  let values = $state({})
  let saving = $state(false)
  let loading = $state(false)
  let failed = $state('')
  let board = $derived(app.status.connected ? app.status.port : '')
  let chip = $derived(app.devices.find((d) => d.active)?.chip)

  function show(settings) {
    led = settings
    values = Object.fromEntries(actions.map(([id]) => [id, percent(settings.brightness?.[id] ?? settings.default ?? 0)]))
  }

  async function load(port) {
    led = null
    failed = ''
    if (!port) return
    const known = remembered('led:' + port)
    if (known) show(known)
    loading = !known
    const settings = await Go.GetLEDSettings().catch((e) => { if (port === board && !known) failed = cleanError(e?.message ?? e); return null })
    if (port !== board) return
    loading = false
    if (settings && port === board) show(remember('led:' + port, settings))
  }

  $effect(() => { load(board) })

  async function save(levels, message) {
    saving = true
    const settings = await run(() => Go.SetLEDBrightness(levels), message)
    if (settings) show(remember('led:' + board, settings))
    else show(led)
    saving = false
  }
  // A board with one LED of one colour: on or off per
  // state. The board always blinks while it waits for BOOT.
  const switches = actions.filter(([id]) => id !== 'bootConfirm')
  let anyOn = $derived(switches.some(([id]) => values[id] > 0))
  const all = (on) => save(Object.fromEntries(switches.map(([id]) => [id, on ? 255 : 0])), on ? 'LED on' : 'LED off')
  const reset = () => save(Object.fromEntries(actions.map(([id]) => [id, led.default])), 'LED reset')
</script>

{#snippet action()}
  <button type="button" class="btn h-8" disabled={saving || !(led?.adjustable || led?.switchable)} onclick={reset}><Icon name="refresh" /> Reset</button>
{/snippet}

<Screen title="LED" {back} {action} busy={saving}>
  {#if loading}
    <Busy text="Reading the LED settings…" rows={3} />
  {:else if led?.adjustable}
    <h2 class="head !pt-1">Brightness per state</h2>
    <div class="group">
      {#each actions as [id, label, color] (id)}
        <label class="item">
          <span class="mark mark-dim"><span class="h-3 w-3 rounded-full" style="background: {led.colors?.[id] ?? color}"></span></span>
          <span class="title w-40 shrink-0">{label}</span>
          <input type="range" min="0" max="100" class="min-w-0 flex-1" style="--fill: {values[id]}%" disabled={saving} bind:value={values[id]} onchange={() => save({ [id]: level(values[id]) })} />
          <span class="secret w-12 shrink-0 text-right">{values[id]}%</span>
        </label>
      {/each}
    </div>
    <p class="hint px-6 pt-3">0% turns a light off; the BOOT prompt stays faintly visible.{#if !led.colors} The firmware of this board is older and has fewer colours; update it to give every state its own.{/if}</p>
  {:else if led?.switchable}
    <div class="group">
      <Toggle label="Status LED" hint={anyOn ? 'Blinks in the states below' : 'Off; only blinks when the board waits for BOOT'} checked={anyOn} disabled={saving} onchange={all} />
    </div>
    {#if anyOn}
      <h2 class="head">Blink when</h2>
      <div class="group">
        {#each switches as [id, label] (id)}
          <Toggle {label} checked={values[id] > 0} disabled={saving} onchange={(on) => save({ [id]: on ? 255 : 0 })} />
        {/each}
      </div>
    {/if}
  {:else if failed}
    <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">{failed}</span><button type="button" class="btn h-7" onclick={() => load(board)}>Retry</button></div>
  {:else}
    <p class="hint px-6 py-8 text-center">{#if !board}Connect your espvault first.{:else}This board has no LED to set.{#if !['ESP32-C3', 'ESP32-C6'].includes(chip)}&nbsp;If it does have one, update its firmware first.{/if}{/if}</p>
  {/if}
</Screen>
