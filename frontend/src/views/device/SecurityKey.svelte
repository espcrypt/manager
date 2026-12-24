<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, activeDevice, selectBoardByPort, go } from '../../lib/store.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Row from '../../lib/ui/Row.svelte'
  import { remember, remembered } from '../../lib/resource.svelte.js'
  import { tr } from '../../lib/i18n.js'
  let { back } = $props()
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Password from '../../lib/ui/Password.svelte'

  let devices = $state(remembered('securitykeys') ?? [])
  let port = $state('')
  let loaded = $state(!!remembered('securitykeys'))
  let busy = $state('')
  let pin = $state({ old: '', first: '', repeat: '' })
  let dev = $derived(devices.find((d) => d.port === port))
  let st = $derived(dev?.status)

  async function loadDevices() {
    devices = remember('securitykeys', (await Go.ListPasskeyDevices().catch(() => [])) ?? [])
    if (!devices.some((d) => d.port === port)) port = preferredPort()
    loaded = true
  }
  function preferredPort() {
    const a = activeDevice()?.port
    return devices.some((d) => d.port === a) ? a : devices[0]?.port ?? ''
  }
  let lastActive = ''
  $effect(() => {
    const a = activeDevice()?.port ?? ''
    if (a !== lastActive) {
      lastActive = a
      if (devices.some((d) => d.port === a)) port = a
    }
  })
  function pick(e) {
    port = e.currentTarget.value
    selectBoardByPort(port)
  }

  onMount(() => {
    if (!devices.some((d) => d.port === port)) port = preferredPort()
    loadDevices()
    const timer = setInterval(loadDevices, 20000)
    return () => clearInterval(timer)
  })

  async function withBusy(name, fn, ok) {
    busy = name
    const r = await run(fn, ok)
    busy = ''
    await loadDevices()
    return r
  }

  async function savePIN(e) {
    e.preventDefault()
    if (pin.first !== pin.repeat) return run(() => Promise.reject('The PINs do not match'))
    const ok = await withBusy('pin', () => (st.pinSet ? Go.ChangePasskeyPIN(port, pin.old, pin.first) : Go.SetPasskeyPIN(port, pin.first)), st.pinSet ? 'PIN changed' : 'PIN set')
    if (ok) pin = { old: '', first: '', repeat: '' }
  }

  async function toggleTouch() {
    const mode = st.touch === 'button' ? 'auto' : 'button'
    await withBusy('touch', () => Go.SetPasskeyTouch(port, mode), mode === 'auto' ? 'Button press is now optional' : 'Button press required')
  }

  async function reset() {
    if (!(await ask({ title: 'Erase all passkeys?', danger: true, confirmText: 'Erase, then press BOOT',
      message: 'Every passkey and the PIN on this key are erased for good. Accounts that use it for sign-in or 2FA need another method. Press BOOT on the espvault within 30 seconds to confirm.' }))) return
    await withBusy('reset', () => Go.ResetPasskeyDevice(port), 'Security key erased')
  }

  const fmtId = (d) => d.status?.deviceId ? d.status.deviceId.slice(-6) : d.port
</script>

<Screen title="Security key" {back} busy={!!busy}>
  {#if !loaded}
    <Busy text="Looking for security keys…" rows={2} />
  {:else if dev?.error}
    {#if devices.length > 1}<div class="px-3 py-2"><select class="input" value={port} onchange={pick} aria-label="Security key">{#each devices as d (d.port)}<option value={d.port}>{fmtId(d)}</option>{/each}</select></div>{/if}
    <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">{tr(dev.error)}</span><button type="button" class="btn h-7" onclick={loadDevices}>Retry</button></div>
  {:else if !devices.length || !dev || !st}
    <p class="hint px-6 py-8 text-center">{app.status.connected ? 'Passkeys need an espvault with espcrypt on an ESP32-S3.' : 'Connect your espvault first.'}</p>
  {:else}
    <div class="group mt-1">
      {#if devices.length > 1}<div class="px-3 py-2"><select class="input" value={port} onchange={pick} aria-label="Security key">{#each devices as d (d.port)}<option value={d.port}>{fmtId(d)}</option>{/each}</select></div>{/if}
      <Row title={`${st.credentials} of ${st.maxCredentials} passkeys`} sub={st.pinSet ? `PIN set · ${st.pinRetries} tries left` : 'No PIN yet'}>
        {#snippet right()}<button type="button" class="btn h-7" onclick={() => run(() => Go.WinkPasskeyDevice(port))}>Blink</button>{/snippet}
      </Row>
      <Row title="Show the passkeys" onclick={() => go('passkeys')} />
      {#if st.extensions?.length}<Row title="Works with" sub={`Passkeys, ${st.extensions.includes('hmac-secret') ? 'unlocking password managers (PRF), ' : ''}${st.extensions.includes('credProtect') ? 'PIN-protected passkeys, ' : ''}${st.extensions.includes('largeBlobKey') ? 'small data stored per passkey (largeBlob)' : ''}`.replace(/, $/, '')} />{/if}
      <Row title="Sign in to sudo with the espvault" sub="Linux and macOS, with pam-u2f" onclick={() => (app.sheet = { type: 'pam' })} />
      <Toggle label="Press BOOT to sign in" checked={st.touch === 'button'} disabled={!!busy} onchange={toggleTouch} />
    </div>
    <h2 class="head">{st.pinSet ? 'Change PIN' : 'Set a PIN'}</h2>
    <form class="card mx-6 mt-1 space-y-3 p-4" onsubmit={savePIN}>
      {#if st.pinSet}<Password class="input" autocomplete="off" placeholder="Current PIN" bind:value={pin.old} />{/if}
      <Password class="input" autocomplete="off" placeholder="New PIN (4–63)" bind:value={pin.first} />
      <Password class="input" autocomplete="off" placeholder="Repeat new PIN" bind:value={pin.repeat} />
      <button class="btn btn-primary btn-wide" disabled={!!busy || pin.first.length < 4 || pin.first.length > 63 || (st.pinSet && !pin.old)}>{#if busy === 'pin'}<Spinner class="h-3.5 w-3.5" />{/if}{st.pinSet ? 'Change PIN' : 'Set PIN'}</button>
    </form>
    <div class="px-6 pt-4"><button type="button" class="btn btn-quiet btn-wide text-bad" disabled={!!busy} onclick={reset}>{busy === 'reset' ? 'Press BOOT…' : 'Erase security key'}</button></div>
  {/if}
</Screen>
