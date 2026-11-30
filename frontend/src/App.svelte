<script>
  let update = $state(null)
  let appVersion = $state('')
  onMount(async () => { appVersion = await Go.AppVersion() })
  let updating = $state(false)
  onMount(() => EventsOn('update:available', (u) => { update = u }))
  async function installUpdate() {
    updating = true
    const ok = await run(() => Go.InstallUpdate(), 'Installing; espcrypt restarts')
    if (!ok) updating = false
  }
  import { onMount } from 'svelte'
  import { app, Go, startEvents, refreshStatus, run, shortPort, transportLabel } from './lib/store.svelte.js'
  import Icon from './lib/Icon.svelte'
  import Logo from './lib/Logo.svelte'
  import { EventsOn } from '../wailsjs/runtime/runtime.js'
  import Vaults from './pages/Vaults.svelte'
  import Dashboard from './pages/Dashboard.svelte'
  import Keyfiles from './pages/Keyfiles.svelte'
  import SSH from './pages/SSH.svelte'
  import Passkeys from './pages/Passkeys.svelte'
  import TOTP from './pages/TOTP.svelte'
  import Mirror from './pages/Mirror.svelte'
  import Wireless from './pages/Wireless.svelte'
  import ESP32 from './pages/ESP32.svelte'
  import Security from './pages/Security.svelte'
  import Log from './pages/Log.svelte'

  const nav = [
    { id: 'dashboard', label: 'Overview', icon: 'dashboard', comp: Dashboard, intro: 'Set up your espcrypt and see how it is doing.' },
    { group: 'Vault' },
    { id: 'vaults', label: 'Vaults', icon: 'lock', comp: Vaults, intro: 'Create and unlock encrypted VeraCrypt containers with your espcrypt keyfiles.' },
    { id: 'keyfiles', label: 'Keyfiles', icon: 'file', comp: Keyfiles, intro: 'VeraCrypt keyfiles in the passphrase-encrypted device container. Vault keyfiles are created automatically.' },
    { id: 'ssh', label: 'SSH keys', icon: 'terminal', comp: SSH, intro: 'SSH keys generated on your ESP32: ssh and git sign in with them, and the private keys never leave the chip.' },
    { id: 'passkeys', label: 'Passkeys', icon: 'key', comp: Passkeys, intro: 'Passkeys, PIN and security-key settings of espcrypt on ESP32-S3. Windows, macOS and browsers use the key directly.' },
    { id: 'totp', label: 'TOTP', icon: 'cert', comp: TOTP, intro: 'Up to eight TOTP secrets in the encrypted device Vault.' },
    { group: 'Device' },
    { id: 'esp32', label: 'Firmware', icon: 'chip', comp: ESP32, intro: 'Install and update signed espcrypt firmware on ESP32-C3, ESP32-C6 and ESP32-S3.' },
    { id: 'mirror', label: 'Backup & mirror', icon: 'database', comp: Mirror, intro: 'Keep a second ESP32 as an exact, automatically synced copy, or save an encrypted backup file.' },
    { id: 'wireless', label: 'Wireless', icon: 'wifi', comp: Wireless, intro: 'Reach paired ESP32 boards over Wi-Fi when they are not plugged in. Pair once over USB.' },
    { group: 'App' },
    { id: 'security', label: 'Security & updates', icon: 'shield', comp: Security, intro: 'Vault passphrase, vault locking, app updates and the security profile.' },
    { id: 'log', label: 'Activity log', icon: 'list', comp: Log, intro: 'Everything the app did, with timestamps.' },
  ]
  let page = $derived(nav.find((n) => n.id === app.page) ?? nav[0])
  // Passkeys need the full espcrypt firmware (ESP32-S3); SSH keys are also in
  // espcrypt lite, which reports them with `ssh: true`.
  let fullFirmware = $derived(!app.status.connected || app.status.firmware === 'espcrypt' || app.status.passkey)
  let hasSSH = $derived(fullFirmware || app.status.ssh)
  let hidden = $derived([...(hasSSH ? [] : ['ssh']), ...(fullFirmware ? [] : ['passkeys'])])
  let visibleNav = $derived(nav.filter((n) => !hidden.includes(n.id)))
  let Current = $derived(page.comp ?? Vaults)

  let pinInput = $state('')
  let confirmInput = $state('')
  let unlocking = $state(false)
  let activeDeviceId = $derived(app.devices.find((device) => device.active)?.id ?? '')

  $effect(() => {
    if (hidden.includes(app.page)) app.page = 'dashboard'
  })

  async function selectDevice(e) {
    const id = e.currentTarget.value
    if (await run(() => Go.SetActiveVaultDevice(id))) await refreshStatus()
  }
  async function selectSecond(e) {
    const id = e.currentTarget.value
    if (await run(() => Go.SetSecondVaultDevice(id))) await refreshStatus()
  }
  let secondDevice = $derived(app.devices.find((d) => d.second))
  let newBoards = $derived(app.ports.filter((p) => p.likely && !p.passkey && !app.devices.some((d) => d.port === p.name)))
  let otherDevices = $derived(app.devices.filter((d) => !d.active))
  const shortLabel = (d) => `${d.chip} · ${d.serial ? d.serial.slice(-6) : d.port}`

  onMount(async () => {
    startEvents()
    app.logs = (await Go.GetLogs()) ?? []
    await refreshStatus()
    if ((!app.status.connected || app.status.pin?.notInitialized) && !app.openRequest) app.page = 'dashboard'
    const t = setInterval(refreshStatus, 4000)
    return () => clearInterval(t)
  })

  async function unlock(e) {
    e.preventDefault()
    if (unlocking || !pinInput) return
    unlocking = true
    const deviceId = app.pinPrompt?.deviceId
    const ok = await run(() => (deviceId ? Go.UnlockVaultDevice(deviceId, pinInput) : Go.Login(pinInput)))
    unlocking = false
    pinInput = ''
    await refreshStatus()
    const unlocked = deviceId ? app.devices.find((d) => d.id === deviceId)?.unlocked : app.status.pin?.verified
    if (ok && unlocked) {
      const p = app.pinPrompt
      app.pinPrompt = null
      p?.resolve?.(true)
    }
  }
  function cancelPin() {
    const p = app.pinPrompt
    app.pinPrompt = null
    p?.resolve?.(false)
  }

  const normName = (s) => (s ?? '').normalize('NFC').replace(/[‘’]/g, "'").replace(/[“”]/g, '"')
    .replace(/\s+/g, ' ').trim().toLowerCase()
  let confirmOk = $derived(!app.dialog?.typeToConfirm || normName(confirmInput) === normName(app.dialog.typeToConfirm))

  function closeDialog(result) {
    if (app.dialog && app.dialog.input !== undefined) result = result ? app.dialog.input : null
    app.dialog?.resolve(result)
    app.dialog = null
    confirmInput = ''
  }

  let st = $derived(app.status)

  let fake = $state(0)
  $effect(() => {
    if (!app.progress) { fake = 0; return }
    if (app.progress.total > 0) return
    fake = 3
    const t = setInterval(() => { fake = Math.min(95, fake + (95 - fake) * 0.06) }, 250)
    return () => clearInterval(t)
  })
  let pct = $derived(app.progress ? Math.round(app.progress.total > 0 ? Math.min(100, (app.progress.done / app.progress.total) * 100) : fake) : 0)
</script>

<svelte:window onkeydown={(e) => { if (e.key !== 'Escape') return; if (app.dialog) closeDialog(false); else if (app.pinPrompt) cancelPin() }} />

<div class="flex h-full bg-base">
  <aside class="flex w-64 shrink-0 flex-col border-r border-line bg-sidebar">
    <div class="flex h-16 shrink-0 items-center gap-3 px-5">
      <Logo class="h-7 w-7 shrink-0 text-violet-400" />
      <div class="min-w-0 leading-tight">
        <div class="text-[15px] font-semibold tracking-tight text-white">espcrypt</div>
        <div class="truncate text-[11px] text-neutral-500">{st.connected ? (st.firmware || 'espcrypt') : 'Hardware key manager'}</div>
      </div>
    </div>

    <nav class="min-h-0 flex-1 overflow-y-auto px-3 pt-1 pb-4">
      {#each visibleNav as n}
        {#if n.group}
          <div class="px-3 pt-5 pb-2 text-[10.5px] font-semibold tracking-[0.1em] text-neutral-600 uppercase">{n.group}</div>
        {:else}
          <button
            class="group relative flex h-9 w-full items-center gap-3 rounded-md px-3 text-left text-[13px] transition-colors {app.page === n.id ? 'bg-white/[0.07] font-medium text-white' : 'text-neutral-400 hover:bg-white/[0.04] hover:text-neutral-100'}"
            aria-current={app.page === n.id ? 'page' : undefined}
            onclick={() => (app.page = n.id)}>
            {#if app.page === n.id}<span class="absolute top-2 bottom-2 left-0 w-[3px] rounded-r bg-violet-500"></span>{/if}
            <Icon name={n.icon} class="h-[17px] w-[17px] {app.page === n.id ? 'text-violet-400' : 'text-neutral-500 group-hover:text-neutral-300'}" />
            {n.label}
          </button>
        {/if}
      {/each}
    </nav>

    <div class="shrink-0 space-y-3 border-t border-line p-4 text-xs">
      <div class="rounded-md border border-line bg-white/[0.02] p-3">
        <div class="mb-2 flex items-center justify-between gap-2">
          <span class="text-[11px] font-semibold tracking-[0.06em] text-neutral-500 uppercase">Active chip</span>
          <span class="flex items-center gap-1.5 text-[11px] {st.connected ? (st.pin?.verified ? 'text-violet-300' : 'text-amber-300') : 'text-neutral-500'}">
            <span class="h-1.5 w-1.5 rounded-full {st.connected ? (st.pin?.verified ? 'bg-violet-400' : 'bg-amber-400') : 'bg-neutral-600'}"></span>{st.connected ? (st.pin?.verified ? 'Unlocked' : 'Locked') : 'Offline'}
          </span>
        </div>
        <select class="input input-sm w-full" value={activeDeviceId} onchange={selectDevice} aria-label="Select active espcrypt" title={app.devices.find((d) => d.active)?.label ?? ''}>
          <option value="">{app.devices.length ? 'No active chip' : 'No chip connected'}</option>
          {#each app.devices as device (device.id)}
            <option value={device.id} title={`${device.label} · ${device.port}`}>{device.chip} · {device.serial ? device.serial.slice(-6) : shortPort(device.port)}{device.transport && device.transport !== 'usb' ? ` · ${transportLabel(device.transport)}` : ''}</option>
          {/each}
        </select>
        {#if app.keyMode === 2}
          <div class="mt-3 flex items-center justify-between text-neutral-500"><span>Second chip</span><span class="badge badge-muted">2-ESP</span></div>
          <select class="input input-sm mt-1.5 w-full" value={secondDevice?.id ?? ''} onchange={selectSecond} aria-label="Select second espcrypt" disabled={!otherDevices.length}>
            {#if !otherDevices.length}<option value="">Connect a second chip</option>{/if}
            {#each otherDevices as device (device.id)}
              <option value={device.id} title={`${device.label} · ${device.port}`}>{shortLabel(device)}</option>
            {/each}
          </select>
          {#if secondDevice}
            <div class="mt-2 flex justify-end">
              {#if secondDevice.unlocked}
                <button class="badge badge-ok" title="Lock the second chip" onclick={() => run(async () => { await Go.LockVaultDevice(secondDevice.id); await refreshStatus() }, `${shortLabel(secondDevice)} locked`)}>unlocked</button>
              {:else}
                <button class="badge badge-warn" title="Unlock the second chip" onclick={() => (app.pinPrompt = { reason: '', deviceId: secondDevice.id, label: secondDevice.label })}>locked · unlock</button>
              {/if}
            </div>
          {/if}
        {/if}
      </div>
      <div class="flex items-center justify-between px-1 text-[11px]">
        <button class="text-neutral-500 transition-colors hover:text-neutral-200" onclick={() => (app.page = 'security')} title="App updates">{appVersion === 'dev' ? 'Development build' : appVersion ? `v${appVersion}` : ''}{#if update?.available}<span class="ml-1.5 text-violet-300">· update</span>{/if}</button>
        <button class="text-neutral-500 transition-colors hover:text-neutral-200" onclick={() => Go.QuitApp()}>Quit</button>
      </div>
    </div>
  </aside>

  <main class="relative flex min-w-0 flex-1 flex-col overflow-x-hidden">
    <header class="shrink-0 border-b border-line" style="--wails-draggable:drag">
      <div class="mx-auto flex max-w-[1200px] items-center justify-between gap-6 px-10 py-5">
        <div class="min-w-0">
          <h1 class="text-[20px] font-semibold tracking-tight text-white">{page.label}</h1>
          {#if page.intro}<p class="page-intro mt-1">{page.intro}</p>{/if}
        </div>
        <div class="flex shrink-0 items-center gap-2" style="--wails-draggable:no-drag">
          {#if st.connected && !st.pin?.verified && !st.pin?.notInitialized}
            <button class="btn btn-primary" onclick={() => (app.pinPrompt = { reason: '' })}><Icon name="unlock" /> Unlock</button>
          {:else if st.pin?.verified}
            <button class="btn" onclick={() => run(async () => { await Go.Logout(); await refreshStatus() }, 'Vault locked')}><Icon name="lock" /> Lock</button>
          {/if}
        </div>
      </div>
    </header>
    {#if update?.available}
      <div class="border-b border-violet-500/25 bg-violet-500/[0.07]">
        <div class="mx-auto flex max-w-[1200px] items-center gap-3 px-10 py-2.5 text-[13px]">
          <span class="flex-1">espcrypt {update.latest} is available <span class="text-neutral-400">(you have {update.current})</span></span>
          <button class="btn btn-sm btn-ghost" disabled={updating} onclick={() => (update = null)}>Later</button>
          <button class="btn btn-sm btn-primary" disabled={updating} onclick={installUpdate}>{updating ? 'Updating…' : 'Update now'}</button>
        </div>
      </div>
    {/if}
    <div class="flex-1 overflow-y-auto">
      <div class="mx-auto max-w-[1200px] px-10 py-8">
        {#if newBoards.length && app.page !== 'esp32'}
          <div class="callout callout-info mb-6 flex flex-wrap items-center gap-4">
            <Icon name="chip" class="h-5 w-5 shrink-0 text-violet-300" />
            <div class="flex-1"><span class="font-medium">{newBoards.length === 1 ? `New ESP32 board on ${newBoards[0].name}` : `${newBoards.length} new ESP32 boards (${newBoards.map((p) => p.name).join(', ')})`}.</span> {newBoards.length === 1 ? 'It does not run espcrypt firmware yet; install it to use the board.' : 'They do not run espcrypt firmware yet; install it to use the boards.'}</div>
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
        <span class="w-10 text-right font-mono text-xs text-neutral-300 tabular-nums">{pct}%</span>
      </div>
    {/if}
  </main>
</div>

<div class="pointer-events-none fixed right-5 bottom-5 z-50 flex w-96 flex-col gap-2">
  {#each app.toasts as t (t.id)}
    <div class="pointer-events-auto flex items-start gap-3 rounded-lg border px-4 py-3 text-[13px] shadow-2xl shadow-black/50 backdrop-blur {t.kind === 'err' ? 'border-rose-500/40 bg-[#1c1013]/95 text-rose-100' : 'border-line-strong bg-surface-2/95 text-neutral-100'}">
      <span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full {t.kind === 'err' ? 'bg-rose-400' : 'bg-violet-400'}"></span>
      {t.msg}
    </div>
  {/each}
</div>

{#if app.pinPrompt}
  <div class="fixed inset-0 z-40 grid place-items-center bg-black/70 backdrop-blur-sm">
    <form class="card w-[26rem] border-line-strong shadow-2xl shadow-black/60" onsubmit={unlock}>
      <div class="card-title"><Icon name="unlock" /> Unlock {app.pinPrompt.label ?? 'espcrypt'}</div>
      {#if app.pinPrompt.reason}<p class="hint mb-3">{app.pinPrompt.reason}</p>{/if}
      {#if !app.pinPrompt.deviceId && !st.connected}<p class="mb-3 text-sm text-amber-200">Connect your custom espcrypt first.</p>{/if}
      <label class="label" for="pin">Vault passphrase</label>
      <input id="pin" class="input text-lg" type="password" bind:value={pinInput} autocomplete="off"
        onkeydown={(e) => { if (e.key === 'Enter' && pinInput && !unlocking) unlock(e) }} />
      {#if !app.pinPrompt.deviceId && st.pin?.retries >= 0}<p class="hint mt-2">{st.pin.retries} attempts left.</p>{/if}
      <div class="mt-4 flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={cancelPin}>Cancel</button>
        <button type="submit" class="btn btn-primary" disabled={!pinInput || unlocking || (!app.pinPrompt.deviceId && !st.connected)}>{unlocking ? 'Unlocking…' : 'Unlock'}</button>
      </div>
    </form>
  </div>
{/if}

{#if app.dialog}
  <div class="fixed inset-0 z-50 grid place-items-center bg-black/70 backdrop-blur-sm">
    <form class="card w-[30rem] border-line-strong shadow-2xl shadow-black/60" onsubmit={(e) => { e.preventDefault(); if (confirmOk) closeDialog(true) }}>
      <div class="card-title">{app.dialog.title}</div>
      {#if app.dialog.message}<p class="mb-4 text-sm whitespace-pre-line text-neutral-300">{app.dialog.message}</p>{/if}
      {#if app.dialog.input !== undefined}
        <input class="input mb-4" type={app.dialog.secret ? 'password' : 'text'} bind:value={app.dialog.input} />
      {/if}
      {#if app.dialog.typeToConfirm}
        <label class="label" for="cf">Type <span class="font-mono normal-case tracking-normal text-rose-300">{app.dialog.typeToConfirm}</span> to confirm</label>
        <input id="cf" class="input mb-4" bind:value={confirmInput} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" />
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={() => closeDialog(false)}>Cancel</button>
        <button type="submit" class="btn {app.dialog.danger ? 'btn-danger' : 'btn-primary'}"
          disabled={!confirmOk}>{app.dialog.confirmText}</button>
      </div>
    </form>
  </div>
{/if}
