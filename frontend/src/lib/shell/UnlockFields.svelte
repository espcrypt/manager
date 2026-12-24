<script>
  import { app, Go, isUnlocking, refreshStatus, cleanError, run } from '../store.svelte.js'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Password from '../ui/Password.svelte'

  let { deviceId = undefined, label = 'your espvault', auto = false, done = () => {} } = $props()
  let asked = false
  let focused = $state(document.hasFocus())
  let value = $state('')
  // Off every time: on someone else's computer nothing may be kept unasked.
  let keep = $state(false)
  let unlocking = $state(false)
  let error = $state('')
  let quick = $state(null)
  let here = $derived(deviceId ? app.devices.some((d) => d.id === deviceId) : app.status.connected)
  let busy = $derived(unlocking || isUnlocking(deviceId))
  let serial = $derived(app.status.serial)
  let wifi = $derived((deviceId ? app.devices.find((d) => d.id === deviceId) : app.devices.find((d) => d.active))?.transport === 'wifi')
  let seconds = $state(0)

  $effect(() => {
    if (!busy) { seconds = 0; return }
    const started = Date.now()
    const timer = setInterval(() => (seconds = Math.round((Date.now() - started) / 1000)), 250)
    return () => clearInterval(timer)
  })

  async function look() { quick = await Go.QuickUnlockStatus(deviceId ?? '').catch(() => null) }
  $effect(() => { serial; here; look() })
  $effect(() => {
    if (asked || !focused || !quick?.saved || !here || busy) return
    if (!auto && (quick.held || app.askedFor === (serial || 'board'))) return
    asked = true
    app.askedFor = serial || 'board'
    saved()
  })

  async function attempt(work) {
    if (busy || !here) return
    unlocking = true
    error = ''
    let ok = false
    let timer
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('The espvault did not answer. Unplug it, plug it back in and try again.')), 130000) })
    try {
      await Promise.race([work(), timeout])
      ok = true
    } catch (e) {
      const message = cleanError(String(e?.message ?? e).replace(/^Error: /, ''))
      if (message !== 'cancelled') error = message
    } finally {
      clearTimeout(timer)
    }
    unlocking = false
    await refreshStatus()
    if (ok) done()
    else look()
  }
  const saved = () => attempt(() => Go.QuickUnlock(deviceId ?? ''))
  async function unlock() {
    if (!value) return
    const passphrase = value
    value = ''
    await attempt(() => (deviceId ? Go.UnlockVaultDevice(deviceId, passphrase, keep) : Go.Login(passphrase, keep)))
  }
  async function forget() {
    await run(() => Go.ForgetQuickUnlock(deviceId ?? ''), 'Your passphrase is erased from this computer')
    look()
  }
  function key(e) {
    if (e.key === 'Enter') { e.preventDefault(); unlock() }
  }
</script>

<svelte:window onfocus={() => (focused = true)} />

{#if quick?.saved}
  <button type="button" class="btn btn-primary btn-wide !h-9" data-focus disabled={busy || !here} onclick={saved}>{#if busy}<Spinner class="h-4 w-4" /> Unlocking…{:else}<Icon name="shield" /> Unlock with {quick.name}{/if}</button>
  <p class="hint text-center">or type your passphrase · <button type="button" class="underline hover:text-ink" disabled={busy || !here} onclick={forget}>forget it on this computer</button></p>
{/if}
<Password class="input input-lg text-center" bind:value data-focus={quick?.saved ? undefined : ''} placeholder="Passphrase" autocomplete="off" disabled={busy} oninput={() => (error = '')} onkeydown={key} aria-label="Passphrase" />
{#if error}<p class="text-center text-[12px] text-bad">{error}</p>{/if}
{#if !here}<p class="text-center text-[12px] text-warn">Connect {label} first.</p>{/if}
{#if quick?.enabled && !quick.saved}
  <label class="check justify-center"><input type="checkbox" bind:checked={keep} disabled={busy} /> Next time unlock with {quick.name}</label>
  {#if keep}<p class="hint text-center">Keeps your passphrase on this computer, behind {quick.name}. Only do this on your own computer.</p>{/if}
{/if}
{#if value || !quick?.saved}
  <button type="button" class="btn btn-wide {quick?.saved ? '' : 'btn-primary'}" disabled={!value || busy || !here} onclick={unlock}>{#if busy}<Spinner class="h-3.5 w-3.5" /> Unlocking…{:else}Unlock{/if}</button>
{/if}
{#if busy}
  <div class="pt-1" role="status" aria-live="polite">
    <div class="meter"><div class="indeterminate w-1/3"></div></div>
    <p class="hint mt-1.5 flex justify-between gap-2"><span class="truncate">{wifi ? 'Checking your passphrase on the espvault over Wi-Fi…' : 'Checking your passphrase on the espvault…'}</span><span class="tabular-nums">{seconds} s</span></p>
    {#if seconds > 8}<p class="hint">Still working. After wrong tries it waits up to a minute first.</p>{/if}
  </div>
{:else if !deviceId && app.status.pin?.retries >= 0 && app.status.pin?.retries < 10}<p class="hint text-center">{app.status.pin.retries} attempts left</p>{/if}
