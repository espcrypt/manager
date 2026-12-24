<script>
  import { onMount, untrack } from 'svelte'
  import { EventsOn } from '../wailsjs/runtime/runtime.js'
  import { app, Go, startEvents, refreshStatus, run, askUnlock, boardState, lockBoard, isUnlocking, shortPort, go, mod } from './lib/store.svelte.js'
  import { forgetCached } from './lib/resource.svelte.js'
  import { loadServerVaults, forgetServerVaults } from './lib/serverVaults.svelte.js'
  import { loadMachines, forgetMachines } from './lib/machines.svelte.js'
  import { canSSH } from './lib/actions.js'
  import { takeFiles } from './lib/files.js'
  import Icon from './lib/ui/Icon.svelte'
  import Logo from './lib/ui/Logo.svelte'
  import TitleBar from './lib/ui/TitleBar.svelte'
  import Spinner from './lib/ui/Spinner.svelte'
  import Jobs from './lib/ui/Jobs.svelte'
  import PinSheet from './lib/shell/PinSheet.svelte'
  import DialogSheet from './lib/shell/DialogSheet.svelte'
  import Toasts from './lib/shell/Toasts.svelte'
  import WebLayer from './lib/shell/WebLayer.svelte'
  import Sheets from './lib/sheets/Sheets.svelte'
  import Secrets from './views/Secrets.svelte'
  import Device from './views/Device.svelte'
  import Settings from './views/Settings.svelte'
  import CodeSigning from './views/CodeSigning.svelte'
  import Setup from './views/Setup.svelte'
  import Machines from './views/Machines.svelte'
  import Servers from './views/Servers.svelte'

  // In a browser (espcrypt --web) the window is not ours.
  const web = !!window.espcryptWeb
  const top = [['home', 'home', 'Home'], ['vaults', 'disk', 'Vaults', 'Storage'], ['servers', 'server', 'Servers'], ['machines', 'vm', 'Virtual machines'], ['codes', 'password', 'Passwords & 2FA', 'Secrets'], ['passkeys', 'key', 'Passkeys'], ['keys', 'code', 'Static keys'], ['ssh', 'terminal', 'SSH keys'], ['rsa', 'shield', 'Keys & certs'], ['codesign', 'file', 'Code signing']]
  const bottom = [['device', 'chip', 'Device'], ['settings', 'sliders', 'Settings']]

  let update = $state(null)
  let updating = $state(false)
  onMount(() => EventsOn('update:available', (u) => { update = u }))
  async function installUpdate() {
    updating = true
    if (!(await run(() => Go.InstallUpdate(), 'Installing; espcrypt restarts'))) updating = false
  }

  let phase = $derived(boardState())
  $effect(() => { app.filesWaiting; untrack(takeFiles) })
  $effect(() => { if ((phase === 'storage' || phase === 'setup') && !app.setupDone) app.setupRunning = true })
  let active = $derived(app.devices.find((d) => d.active))
  let visible = $derived(top.filter(([id]) => (id !== 'ssh' || canSSH()) && (id !== 'passkeys' || app.status.passkey) && (id !== 'codesign' || app.status.certificates)))
  let all = $derived([...visible, ...bottom])
  const names = { boot: 'Starting', reading: 'Reading', searching: 'Checking Wi-Fi', none: 'Not connected', storage: 'Set up', setup: 'Set up', locked: 'Locked', unlocked: 'Unlocked' }
  const dots = { unlocked: 'bg-ok', locked: 'bg-warn', setup: 'bg-warn', storage: 'bg-warn', reading: 'bg-warn', searching: 'bg-warn', none: 'bg-faint', boot: 'bg-faint' }
  $effect(() => { if (phase === 'locked' || phase === 'none') forgetCached('slots', 'accounts', 'keys', 'keyfiles', 'passkeys', 'rsa', 'pwcheck') })
  $effect(() => { if (phase === 'unlocked') app.askedFor = '' })
  let serverKey = $derived(phase === 'unlocked' ? 'on ' + app.status.serial : ['locked', 'none', 'setup', 'storage'].includes(phase) ? 'off' : '')
  $effect(() => {
    const key = serverKey
    if (!key) return
    untrack(() => {
      forgetMachines()
      if (key === 'off') return forgetServerVaults()
      loadServerVaults()
      loadMachines(true)
    })
  })
  onMount(() => {
    const load = () => { if (phase === 'unlocked') loadServerVaults() }
    const offs = [EventsOn('servers:changed', load), EventsOn('vaults:changed', load)]
    const timer = setInterval(() => { if (document.visibilityState === 'visible') load() }, 60000)
    return () => { for (const off of offs) off(); clearInterval(timer) }
  })

  function open(id) {
    app.tab = id
    app.screen = ''
  }
  async function selectDevice(e) {
    const id = e.currentTarget.value
    if (await run(() => Go.SetActiveVaultDevice(id))) await refreshStatus()
  }

  const portSeen = {}
  const wasVault = new Set()
  let now = $state(Date.now())
  onMount(() => { const t = setInterval(() => (now = Date.now()), 2000); return () => clearInterval(t) })
  let newBoards = $derived(app.ports.filter((p) => {
    for (const d of app.devices) wasVault.add(d.port)
    if (!p.likely || p.passkey || p.known || wasVault.has(p.name) || app.devices.some((d) => d.port === p.name)) return false
    portSeen[p.name] ??= now
    return now - portSeen[p.name] > 12000
  }))

  onMount(() => {
    let timer
    // After another language was chosen: back to where that was.
    const page = sessionStorage.getItem('page')
    if (page) { sessionStorage.removeItem('page'); go(page) }
    ;(async () => {
      startEvents()
      app.logs = (await Go.GetLogs().catch(() => [])) ?? []
      await refreshStatus()
      timer = setInterval(refreshStatus, 2000)
    })()
    return () => clearInterval(timer)
  })

  function shortcut(e) {
    if (!(e.metaKey || e.ctrlKey) || app.dialog || app.pinPrompt || app.sheet) return
    const k = e.key.toLowerCase()
    if (k === 'k' || k === 'f') { e.preventDefault(); if (!document.querySelector('[data-search]')) open('home'); setTimeout(() => document.querySelector('[data-search]')?.focus(), 20) }
    else if (k === 'l') { e.preventDefault(); if (phase === 'unlocked') lockBoard(); else if (phase === 'locked') askUnlock() }
    else if (k === 'r') { e.preventDefault(); app.reload++; refreshStatus() }
    else if (k === ',') { e.preventDefault(); open('settings') }
    else if (k >= '1' && k <= '9') { const target = all[Number(k) - 1]; if (target) { e.preventDefault(); open(target[0]) } }
    else if (k === 'w' && !web) { e.preventDefault(); run(() => Go.HideWindow()) }
  }
</script>

<svelte:window onkeydown={shortcut} />

{#snippet navButton([id, icon, label, group])}
  {#if group}<p class="px-2.5 pt-3 pb-1 text-[11.5px] font-medium text-faint">{group}</p>{/if}
  <button type="button" class="nav" title={label} aria-label={label} aria-current={app.tab === id ? 'page' : undefined} onclick={() => open(id)}>
    <Icon name={icon} class="h-4 w-4 shrink-0" /><span class="truncate">{label}</span>
  </button>
{/snippet}

<div class="flex h-full flex-col bg-rail">
{#if !web}<TitleBar class="h-(--bar)" fixed onclose={() => run(() => Go.CloseWindow())}>
  <Logo class="h-4 w-auto text-accent" /><span class="truncate text-[13px] font-semibold text-ink">espcrypt</span>
</TitleBar>{/if}
<div class="flex min-h-0 flex-1">
  <aside class="flex w-[196px] shrink-0 flex-col border-r border-line" style="--wails-draggable:drag">
    {#if web}<div class="flex shrink-0 items-center gap-2 px-5 pt-4 pb-1"><Logo class="h-4 w-auto text-accent" /><span class="truncate text-[13px] font-semibold text-ink">espcrypt</span></div>{/if}
    <nav class="flex min-h-0 flex-1 flex-col gap-px overflow-y-auto px-2.5 py-2.5">
      {#each visible as item (item[0])}{@render navButton(item)}{/each}
    </nav>
    <div class="shrink-0 space-y-px px-2.5 py-2">{#each bottom as item (item[0])}{@render navButton(item)}{/each}</div>
    <div class="shrink-0 space-y-1.5 border-t border-line p-2.5">
      {#if app.devices.length > 1}
        <select class="input !h-8 text-[12.5px]" value={active?.id ?? ''} onchange={selectDevice} aria-label="Active espvault">
          <option value="">Choose…</option>
          {#each app.devices as d (d.id)}<option value={d.id}>{d.chip} {d.serial ? d.serial.slice(-6) : shortPort(d.port)}{d.transport !== 'usb' ? ' · Wi-Fi' : ''}</option>{/each}
        </select>
      {/if}
      <button type="button" class="flex w-full items-center gap-2.5 rounded-sm px-2.5 py-1.5 text-left transition-colors enabled:hover:bg-[#ffffff0a]" title={phase === 'unlocked' ? `Lock (${mod}L)` : phase === 'locked' ? `Unlock (${mod}L)` : (active?.label ?? '')} disabled={(phase !== 'unlocked' && phase !== 'locked') || isUnlocking()} onclick={() => (phase === 'unlocked' ? lockBoard() : askUnlock())}>
        <span class="grid w-4 shrink-0 place-items-center">{#if phase === 'searching' || phase === 'reading' || isUnlocking()}<Spinner class="h-3.5 w-3.5" />{:else}<span class="h-2 w-2 rounded-full {dots[phase]}"></span>{/if}</span>
        <span class="min-w-0 flex-1">
          <span class="block truncate text-[13px] font-medium text-ink">{isUnlocking() ? 'Unlocking' : names[phase]}</span>
          {#if active && phase !== 'none'}<span class="block truncate text-[11.5px] text-mute">{active.chip} · {active.transport === 'wifi' ? 'Wi-Fi' : 'USB'}</span>{/if}
        </span>
        {#if phase === 'unlocked'}<Icon name="lock" class="h-4 w-4 text-mute" />{:else if phase === 'locked'}<Icon name="unlock" class="h-4 w-4 text-mute" />{/if}
      </button>
    </div>
  </aside>

    <main class="flex min-w-0 flex-1 flex-col overflow-hidden bg-bg">
      {#if update?.available}
        <div class="flex shrink-0 items-center gap-2 border-b border-line bg-accent/10 py-2 pr-4 pl-6 text-[13px] text-ink">
          <span class="min-w-0 flex-1 truncate">Version {update.latest} is available</span>
          <button type="button" class="btn btn-quiet h-7" disabled={updating} onclick={() => (update = null)}>Later</button>
          <button type="button" class="btn btn-primary h-7" disabled={updating} onclick={installUpdate}>{updating ? 'Updating…' : 'Update'}</button>
        </div>
      {/if}
      {#if newBoards.length && !(app.tab === 'device' && app.screen === 'firmware')}
        <div class="note !mt-4 flex items-center gap-2">
          <span class="min-w-0 flex-1">New ESP32 board on {shortPort(newBoards[0].name)}</span>
          <button type="button" class="btn h-7" onclick={() => { app.flashPort = newBoards[0].name; go('esp32') }}>Install</button>
        </div>
      {/if}

      {#if app.tab === 'device'}<Device />{:else if app.tab === 'settings'}<Settings />{:else if app.tab === 'codesign'}<CodeSigning />{:else if app.tab === 'machines'}<Machines />{:else if app.tab === 'servers'}<Servers />{:else}<Secrets />{/if}

      <Jobs class="px-6" />
    </main>
</div>
</div>

{#if (phase === 'storage' || phase === 'setup' || app.setupRunning) && !app.setupDone}
  <Setup finish={() => { app.setupDone = true; app.setupRunning = false }} />
{/if}
<Sheets />
<PinSheet />
<DialogSheet />
{#if web}<WebLayer />{/if}
<Toasts />
