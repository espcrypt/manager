<script>
  import { kb, storageRows, fullest as fullestRow } from './lib/storage.js'
  import { onMount } from 'svelte'
  import { app, Go, startEvents, refreshStatus, run, shortPort, transportLabel, firmwareName, isUnlocking } from './lib/store.svelte.js'
  import Icon from './lib/Icon.svelte'
  import Logo from './lib/Logo.svelte'
  import { EventsOn } from '../wailsjs/runtime/runtime.js'
  import Dashboard from './pages/Dashboard.svelte'
  import Vaults from './pages/Vaults.svelte'
  import Slots from './pages/Slots.svelte'
  import SSH from './pages/SSH.svelte'
  import Passkeys from './pages/Passkeys.svelte'
  import ESP32 from './pages/ESP32.svelte'
  import Security from './pages/Security.svelte'
  import Mirror from './pages/Mirror.svelte'
  import Wireless from './pages/Wireless.svelte'
  import Settings from './pages/Settings.svelte'
  import Log from './pages/Log.svelte'

  let update = $state(null)
  let appVersion = $state('')
  let updating = $state(false)
  onMount(async () => { appVersion = await Go.AppVersion() })
  onMount(() => EventsOn('update:available', (u) => { update = u }))
  async function installUpdate() {
    updating = true
    const ok = await run(() => Go.InstallUpdate(), 'Installing; espcrypt restarts')
    if (!ok) updating = false
  }

  const nav = [
    { id: 'dashboard', label: 'Home', icon: 'home', comp: Dashboard, intro: 'Set up your espvault and see how everything is doing.' },
    { group: 'Secrets' },
    { id: 'vaults', label: 'Vaults', icon: 'lock', comp: Vaults, intro: 'Encrypted drives that open only while your espvault is connected and unlocked.' },
    { id: 'slots', label: 'Slots', icon: 'clock', comp: Slots, intro: 'One-time codes and static passwords, stored encrypted on your espvault.' },
    { id: 'ssh', label: 'SSH keys', icon: 'terminal', comp: SSH, intro: 'Keys made on your espvault. ssh and git sign in with them; the private keys never leave it.' },
    { id: 'passkeys', label: 'Passkeys', icon: 'key', comp: Passkeys, intro: 'Passkeys and the security-key PIN. Browsers, Windows and macOS use the espvault directly.' },
    { group: 'espvault' },
    { id: 'esp32', label: 'Firmware', icon: 'chip', comp: ESP32, intro: 'Install espcrypt on an ESP32 board, or update the firmware of your espvault.' },
    { id: 'security', label: 'Passphrase', icon: 'shield', comp: Security, intro: 'The passphrase that encrypts everything stored on your espvault, and how much room is left.' },
    { id: 'mirror', label: 'Backup & sync', icon: 'sync', comp: Mirror, intro: 'Keep a second espvault as an exact copy, or save an encrypted backup file.' },
    { id: 'wireless', label: 'Wireless', icon: 'wifi', comp: Wireless, intro: 'Reach paired espvaults over Wi-Fi or Bluetooth when they are not plugged in.' },
    { group: 'App' },
    { id: 'settings', label: 'Settings', icon: 'cog', comp: Settings, intro: 'Vault locking and app updates.' },
    { id: 'log', label: 'Activity', icon: 'list', comp: Log, intro: 'Everything the app did, with timestamps.' },
  ]

  // Old page ids (notifications, links) map to where that content lives now.
  const moved = { keyfiles: ['vaults', 'keyfiles'], totp: ['slots'] }
  $effect(() => {
    const m = moved[app.page]
    if (!m) return
    if (m[1]) app.vaultsTab = m[1]
    app.page = m[0]
  })

  // Passkeys need espcrypt (ESP32-S3); SSH keys are also in espcrypt lite from
  // 0.1.14 on, which reports them with `ssh: true`.
  let fullFirmware = $derived(!app.status.connected || app.status.firmware === 'espcrypt' || app.status.firmware === 'vaultkey' || app.status.passkey)
  let hasSSH = $derived(fullFirmware || app.status.ssh)
  let hidden = $derived([...(hasSSH ? [] : ['ssh']), ...(fullFirmware ? [] : ['passkeys'])])
  let visibleNav = $derived(nav.filter((n) => !hidden.includes(n.id)))
  let page = $derived(nav.find((n) => n.id === app.page) ?? nav[0])
  let Current = $derived(page.comp)
  $effect(() => {
    if (hidden.includes(app.page)) app.page = 'dashboard'
  })
  // Over Bluetooth or Wi-Fi the espvault is for vaults (and their keyfiles)
  // and SSH keys; the rest needs it on USB. App pages (settings, activity)
  // stay open.
  const wirelessPages = ['vaults', 'ssh', 'settings', 'log']
  let wirelessOnly = $derived(!!active && !!active.transport && active.transport !== 'usb')
  let blockedPage = (id) => wirelessOnly && !wirelessPages.includes(id)
  $effect(() => {
    if (blockedPage(app.page)) app.page = 'vaults'
  })

  let pinInput = $state('')
  let confirmInput = $state('')
  let unlocking = $state(false)
  let st = $derived(app.status)
  let active = $derived(app.devices.find((device) => device.active))
  // A board that just appeared, restarted or is still answering its first
  // status is not "new" yet: only offer to install espcrypt once a port has
  // stayed without an espvault for 12 seconds, and never for a port that was
  // an espvault earlier in this session.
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

  async function selectDevice(e) {
    const id = e.currentTarget.value
    if (await run(() => Go.SetActiveVaultDevice(id))) await refreshStatus()
  }

  onMount(async () => {
    startEvents()
    app.logs = (await Go.GetLogs()) ?? []
    await refreshStatus()
    if ((!app.status.connected || app.status.pin?.notInitialized) && !app.openRequest) app.page = 'dashboard'
    const t = setInterval(refreshStatus, 2000)
    return () => clearInterval(t)
  })

  // The board the prompt is for: a given one, or the active one.
  let pinDevice = $derived(app.pinPrompt?.deviceId ? app.devices.find((d) => d.id === app.pinPrompt.deviceId) : null)
  let pinTargetHere = $derived(app.pinPrompt?.deviceId ? !!pinDevice : st.connected)
  let pinTargetUnlocked = $derived(app.pinPrompt?.deviceId ? !!pinDevice?.unlocked : !!st.pin?.verified)
  let pinError = $state('')
  // Busy while this dialog unlocks, or while the app is already unlocking the board.
  let pinBusy = $derived(unlocking || isUnlocking(app.pinPrompt?.deviceId))
  let activeUnlocking = $derived(isUnlocking())

  function closePin(result) {
    const p = app.pinPrompt
    app.pinPrompt = null
    pinInput = ''
    pinError = ''
    p?.resolve?.(result)
  }

  // Unlocked some other way meanwhile (another prompt, "stay unlocked", the
  // mirror): nothing left to ask.
  $effect(() => {
    if (app.pinPrompt && !unlocking && pinTargetUnlocked) closePin(true)
  })

  async function unlock(e) {
    e?.preventDefault()
    if (pinBusy || !pinInput || !pinTargetHere) return
    unlocking = true
    pinError = ''
    const deviceId = app.pinPrompt?.deviceId
    let ok = false
    // The board answers within about 20 s (longer after wrong tries, it waits
    // up to a minute); never leave the dialog on "Unlocking…" for good.
    let timer
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('The espvault did not answer. Unplug it, plug it back in and try again.')), 130000) })
    try {
      await Promise.race([deviceId ? Go.UnlockVaultDevice(deviceId, pinInput) : Go.Login(pinInput), timeout])
      ok = true
    } catch (err) {
      pinError = String(err?.message ?? err).replace(/^Error: /, '').replace(/^VAULT_[A-Z_]+(\[[^\]]*\])?: /, '')
    } finally {
      clearTimeout(timer)
    }
    pinInput = ''
    unlocking = false
    refreshStatus()
    // The board said yes: close, even if a cached status is a moment behind.
    if (ok && app.pinPrompt) closePin(true)
  }
  const cancelPin = () => closePin(false)

  const normName = (s) => (s ?? '').normalize('NFC').replace(/[‘’]/g, "'").replace(/[“”]/g, '"')
    .replace(/\s+/g, ' ').trim().toLowerCase()
  let confirmOk = $derived(!app.dialog?.typeToConfirm || normName(confirmInput) === normName(app.dialog.typeToConfirm))

  function closeDialog(result) {
    if (app.dialog && app.dialog.input !== undefined) result = result ? app.dialog.input : null
    app.dialog?.resolve(result)
    app.dialog = null
    confirmInput = ''
  }

  let fake = $state(0)
  $effect(() => {
    if (!app.progress) { fake = 0; return }
    if (app.progress.total > 0) return
    fake = 3
    const t = setInterval(() => { fake = Math.min(95, fake + (95 - fake) * 0.06) }, 250)
    return () => clearInterval(t)
  })
  let pct = $derived(app.progress ? Math.round(app.progress.total > 0 ? Math.min(100, (app.progress.done / app.progress.total) * 100) : fake) : 0)

  // Room left on the espvault: the passphrase-encrypted container (keyfiles,
  // SSH keys, slots) and the flash storage it shares with passkeys.
  const lastStorage = {}
  let storage = $derived.by(() => {
    const key = active?.id ?? st.serial ?? ''
    const s = st.storage
    if (s && (s.totalEntries || s.maxContainerBytes)) { lastStorage[key] = s; return s }
    return st.connected ? lastStorage[key] ?? null : null
  })
  let storageRowsNow = $derived(storageRows(storage))
  let fullest = $derived(fullestRow(storageRowsNow))

  let lockState = $derived(!st.connected ? 'offline' : st.pin?.notInitialized ? 'setup' : st.pin?.verified ? 'unlocked' : 'locked')
  const lockText = { offline: 'Not connected', setup: 'Needs setup', unlocked: 'Unlocked', locked: 'Locked' }
  const lockDot = { offline: 'bg-neutral-600', setup: 'bg-amber-400', unlocked: 'bg-emerald-400', locked: 'bg-amber-400' }
</script>

<svelte:window onkeydown={(e) => { if (e.key !== 'Escape') return; if (app.dialog) closeDialog(false); else if (app.pinPrompt) cancelPin() }} />

<div class="flex h-full bg-base">
  <aside class="flex w-60 shrink-0 flex-col border-r border-line bg-sidebar">
    <div class="flex h-16 shrink-0 items-center gap-2.5 px-5">
      <Logo class="h-6 w-6 shrink-0 text-violet-400" />
      <span class="font-mono text-[15px] font-medium tracking-tight text-white">espcrypt</span>
    </div>

    <nav class="min-h-0 flex-1 overflow-y-auto px-3 pb-4">
      {#each visibleNav as n}
        {#if n.group}
          <div class="px-3 pt-6 pb-1.5 text-[12px] font-medium text-neutral-500">{n.group}</div>
        {:else}
          <button
            class="group flex h-9 w-full items-center gap-3 rounded-md px-3 text-left text-[13.5px] transition-colors {app.page === n.id ? 'bg-white/[0.07] font-medium text-white' : 'text-neutral-400 hover:bg-white/[0.04] hover:text-neutral-100'} disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
            aria-current={app.page === n.id ? 'page' : undefined}
            disabled={blockedPage(n.id)}
            title={blockedPage(n.id) ? `Connect the espvault by USB for this; over ${transportLabel(active.transport)} only Vaults and SSH keys work` : undefined}
            onclick={() => (app.page = n.id)}>
            <Icon name={n.icon} class="h-[17px] w-[17px] {app.page === n.id ? 'text-violet-400' : 'text-neutral-500 group-hover:text-neutral-300'}" />
            {n.label}
          </button>
        {/if}
      {/each}
    </nav>

    {#if st.connected}
    <button class="shrink-0 border-t border-line px-5 pt-4 pb-1 text-left outline-none" onclick={() => (app.page = 'security')} title={storageRowsNow.map((r) => `${r.label}: ${kb(r.used)} of ${kb(r.max)}`).join(' · ')}>
      <div class="flex items-baseline justify-between gap-2 text-[12px]">
        <span class="font-medium text-neutral-400">Storage</span>
        <span class="text-neutral-300 tabular-nums">{fullest ? `${kb(fullest.used)} of ${kb(fullest.max)}` : '–'}</span>
      </div>
      <div class="mt-1.5 h-1 overflow-hidden rounded-full bg-white/[0.07]">{#if fullest}<div class="h-full rounded-full {fullest.pct >= 0.95 ? 'bg-rose-400' : fullest.pct >= 0.8 ? 'bg-amber-400' : 'bg-violet-400'}" style="width:{Math.max(3, fullest.pct * 100)}%"></div>{/if}</div>
      <div class="mt-1.5 text-[11.5px] text-neutral-500">{fullest ? `${kb(fullest.max - fullest.used)} free on your espvault` : 'Reading…'}</div>
    </button>
    {/if}
    <div class="shrink-0 p-3 {st.connected ? '' : 'border-t border-line'}">
      <div class="rounded-lg bg-white/[0.03] p-3">
        <div class="flex items-center gap-2 text-[13px]">
          <span class="dot {lockDot[lockState]}"></span>
          <span class="font-medium text-neutral-100">espvault</span>
          <span class="ml-auto text-[12px] text-neutral-400">{lockState === 'locked' && activeUnlocking ? 'Unlocking…' : lockText[lockState]}</span>
        </div>
        {#if app.devices.length > 1}
          <select class="input input-sm mt-2.5 w-full" value={active?.id ?? ''} onchange={selectDevice} aria-label="Active espvault">
            <option value="">Choose an espvault</option>
            {#each app.devices as device (device.id)}
              <option value={device.id}>{device.chip} · {device.serial ? device.serial.slice(-6) : shortPort(device.port)}{device.mirrorRole ? ` · mirror: ${device.mirrorRole}` : ''}{device.transport && device.transport !== 'usb' ? ` · ${transportLabel(device.transport)}` : ''}</option>
            {/each}
          </select>
        {:else if active}
          <div class="mt-1.5 truncate text-[12px] text-neutral-500" title={active.label}>{active.chip} · <span class="font-mono">{active.serial ? active.serial.slice(-6) : shortPort(active.port)}</span> · {firmwareName(active.firmware)}{active.mirrorRole ? ` · mirror: ${active.mirrorRole}` : ''}{active.transport && active.transport !== 'usb' ? ` · ${transportLabel(active.transport)}` : ''}</div>
        {:else}
          <div class="mt-1.5 text-[12px] text-neutral-500">Plug in your espvault by USB.</div>
        {/if}
      </div>
      <div class="mt-2 flex items-center justify-between px-1 text-[12px]">
        <button class="text-neutral-500 transition-colors hover:text-neutral-200" onclick={() => (app.page = 'settings')} title="App updates">{appVersion === 'dev' ? 'Development build' : appVersion ? `espcrypt ${appVersion}` : ''}{#if update?.available}<span class="ml-1.5 text-violet-300">· update</span>{/if}</button>
        <button class="text-neutral-500 transition-colors hover:text-neutral-200" onclick={() => Go.QuitApp()}>Quit</button>
      </div>
    </div>
  </aside>

  <main class="relative flex min-w-0 flex-1 flex-col overflow-x-hidden">
    <header class="shrink-0 border-b border-line" style="--wails-draggable:drag">
      <div class="mx-auto flex max-w-[1120px] items-center justify-between gap-6 px-10 py-6">
        <div class="min-w-0">
          <h1 class="text-[22px] font-semibold tracking-tight text-white">{page.label}</h1>
          {#if page.intro}<p class="page-intro mt-1">{page.intro}</p>{/if}
        </div>
        <div class="flex shrink-0 items-center gap-2" style="--wails-draggable:no-drag">
          {#if lockState === 'locked'}
            <button class="btn btn-primary" disabled={activeUnlocking} onclick={() => (app.pinPrompt = { reason: '' })}><Icon name="unlock" /> {activeUnlocking ? 'Unlocking…' : 'Unlock'}</button>
          {:else if lockState === 'unlocked'}
            <button class="btn" onclick={() => run(async () => { await Go.Logout(); await refreshStatus() }, 'espvault locked')}><Icon name="lock" /> Lock</button>
          {/if}
        </div>
      </div>
    </header>
    {#if update?.available}
      <div class="border-b border-violet-500/25 bg-violet-500/[0.07]">
        <div class="mx-auto flex max-w-[1120px] items-center gap-3 px-10 py-2.5 text-[13px]">
          <span class="flex-1">espcrypt {update.latest} is available <span class="text-neutral-400">(you have {update.current})</span></span>
          <button class="btn btn-sm btn-ghost" disabled={updating} onclick={() => (update = null)}>Later</button>
          <button class="btn btn-sm btn-primary" disabled={updating} onclick={installUpdate}>{updating ? 'Updating…' : 'Update now'}</button>
        </div>
      </div>
    {/if}
    <div class="flex-1 overflow-y-auto">
      <div class="mx-auto max-w-[1120px] px-10 py-8">
        {#if newBoards.length && app.page !== 'esp32'}
          <div class="callout callout-info mb-6 flex flex-wrap items-center gap-4">
            <Icon name="chip" class="h-5 w-5 shrink-0 text-violet-300" />
            <div class="flex-1"><span class="font-medium">{newBoards.length === 1 ? `New ESP32 board on ${shortPort(newBoards[0].name)}.` : `${newBoards.length} new ESP32 boards.`}</span> Install espcrypt to turn {newBoards.length === 1 ? 'it' : 'them'} into an espvault.</div>
            <button class="btn btn-sm btn-primary" onclick={() => { app.flashPort = newBoards[0].name; app.page = 'esp32' }}><Icon name="bolt" /> Install firmware</button>
          </div>
        {/if}
        <Current />
      </div>
    </div>

    {#if app.progress}
      <div class="flex items-center gap-4 border-t border-line bg-sidebar px-10 py-3" role="status" aria-live="polite">
        <div class="h-1.5 flex-1 overflow-hidden rounded-full bg-white/[0.07]">
          <div class="h-full rounded-full bg-violet-500 transition-all duration-300" style="width:{pct}%"></div>
        </div>
        {#if app.progress.text}<span class="max-w-[45%] truncate text-xs text-neutral-300">{app.progress.text}</span>{/if}
        <span class="w-10 text-right text-xs text-neutral-300 tabular-nums">{pct}%</span>
      </div>
    {/if}
  </main>
</div>

<div class="pointer-events-none fixed right-5 bottom-5 z-50 flex w-96 flex-col gap-2">
  {#each app.toasts as t (t.id)}
    <div class="pointer-events-auto flex items-start gap-3 rounded-lg border px-4 py-3 text-[13px] shadow-2xl shadow-black/50 backdrop-blur {t.kind === 'err' ? 'border-rose-500/40 bg-[#1c1013]/95 text-rose-100' : 'border-line-strong bg-surface-2/95 text-neutral-100'}">
      <span class="dot mt-1.5 {t.kind === 'err' ? 'bg-rose-400' : 'bg-violet-400'}"></span>
      {t.msg}
    </div>
  {/each}
</div>

{#if app.pinPrompt}
  <div class="modal-backdrop z-40">
    <form class="modal w-[26rem]" onsubmit={unlock}>
      <div class="card-title mb-1"><Icon name="unlock" /> Unlock {app.pinPrompt.label ?? 'your espvault'}</div>
      <p class="hint mb-4">{app.pinPrompt.reason || 'Enter the passphrase of your espvault.'}</p>
      {#if !pinTargetHere}<p class="mb-3 text-sm text-amber-200">Connect {app.pinPrompt.label ?? 'your espvault'} first. This closes by itself once it is unlocked.</p>{/if}
      <label class="label" for="pin">Passphrase</label>
      <input id="pin" class="input h-10 text-[15px]" type="password" bind:value={pinInput} autocomplete="off" disabled={pinBusy} oninput={() => (pinError = '')} />
      {#if pinError}<p class="mt-2 text-sm text-rose-300">{pinError}</p>{/if}
      {#if unlocking}<p class="hint mt-2">Checking the passphrase on the espvault. After wrong tries it first waits (up to a minute), and an ESP32-C3 takes a while longer: keep it plugged in.</p>{:else if pinBusy}<p class="hint mt-2">The app is already unlocking this espvault with the remembered passphrase. This closes by itself once it is unlocked.</p>{/if}
      {#if !app.pinPrompt.deviceId && st.pin?.text && st.pin?.retries >= 0}<p class="hint mt-2">{st.pin.retries} attempts left.</p>{/if}
      <div class="mt-5 flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={cancelPin}>Cancel</button>
        <button type="submit" class="btn btn-primary" disabled={!pinInput || pinBusy || !pinTargetHere}>{pinBusy ? 'Unlocking…' : 'Unlock'}</button>
      </div>
    </form>
  </div>
{/if}

{#if app.dialog}
  <div class="modal-backdrop z-50">
    <form class="modal w-[30rem]" onsubmit={(e) => { e.preventDefault(); if (confirmOk) closeDialog(true) }}>
      <div class="card-title mb-3">{app.dialog.title}</div>
      {#if app.dialog.message}<p class="mb-4 text-[13.5px] leading-relaxed whitespace-pre-line text-neutral-300">{app.dialog.message}</p>{/if}
      {#if app.dialog.input !== undefined}
        <input class="input mb-4" type={app.dialog.secret ? 'password' : 'text'} bind:value={app.dialog.input} />
      {/if}
      {#if app.dialog.typeToConfirm}
        <label class="label" for="cf">Type <span class="font-mono text-rose-300">{app.dialog.typeToConfirm}</span> to confirm</label>
        <input id="cf" class="input mb-4" bind:value={confirmInput} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" />
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={() => closeDialog(false)}>Cancel</button>
        <button type="submit" class="btn {app.dialog.danger ? 'btn-danger' : 'btn-primary'}" disabled={!confirmOk}>{app.dialog.confirmText}</button>
      </div>
    </form>
  </div>
{/if}
