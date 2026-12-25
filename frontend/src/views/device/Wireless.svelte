<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, refreshStatus, activeDevice, cleanError } from '../../lib/store.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Row from '../../lib/ui/Row.svelte'
  import { remember, remembered, forgetCached } from '../../lib/resource.svelte.js'
  let { back } = $props()
  import Icon from '../../lib/ui/Icon.svelte'
  import Password from '../../lib/ui/Password.svelte'

  let dev = $derived(activeDevice())
  // Over Wi-Fi the settings can be read, but changing them,
  // pairing and a new name need the espvault on USB.
  let wireless = $derived(!!dev?.transport && dev.transport !== 'usb')
  let info = $state(null)
  let loading = $state(false)
  let busy = $state('')
  let failed = $state('')
  let form = $state({ mode: 'off', ssid: '', password: '' })
  let dirtyPassword = $state(false)
  let loadedFor = ''
  const known = activeDevice()
  if (known && remembered('wireless:' + known.id)) {
    info = remembered('wireless:' + known.id)
    loadedFor = known.id
    form = { mode: modeOf(info.radio?.features), ssid: info.radio?.ssid ?? '', password: '' }
  }

  async function load(force = false) {
    if (!dev) { info = null; return }
    if (!force && loadedFor === dev.id && info) return
    loading = true
    const id = dev.id
    failed = ''
    let r = null
    let problem = ''
    try { r = await Go.GetWireless(id) } catch (e) { problem = cleanError(e?.message ?? e) }
    if (dev?.id !== id) return
    loadedFor = id
    loading = false
    if (!r) { failed = problem || 'The espvault did not answer.'; if (Date.now() < app.restartingUntil) setTimeout(() => { if (!info) load(true) }, 3000); return }
    // Not over what is being typed.
    const typing = info && changed
    info = remember('wireless:' + id, r)
    if (typing) return
    form = { mode: modeOf(r?.radio?.features), ssid: r?.radio?.ssid ?? '', password: '' }
    dirtyPassword = false
  }
  $effect(() => { if (dev?.id !== loadedFor) load(true) })
  onMount(() => { if (known) load(true) })

  function modeOf(features) {
    if (features?.wifiMirror) return 'wifi'
    return 'off'
  }
  const modes = [
    { id: 'off', label: 'Off', icon: 'x' },
    { id: 'wifi', label: 'Wi-Fi', icon: 'wifi' },
  ]

  let radio = $derived(info?.radio)
  let signal = $derived(!radio?.rssi ? '' : radio.rssi >= -60 ? ' · good signal' : radio.rssi >= -72 ? ' · fair signal' : ' · weak signal, put it closer to the router')
  let changed = $derived(!!radio && (form.mode !== modeOf(radio.features) || (form.mode === 'wifi' && (form.ssid.trim() !== (radio.ssid ?? '') || dirtyPassword))))
  let needsNetwork = $derived(form.mode === 'wifi' && !form.ssid.trim())

  function reloadSoon() {
    app.restartingUntil = Date.now() + 25000
    forgetCached('wireless')
    info = null
    loadedFor = ''
    setTimeout(() => { refreshStatus(); load(true) }, 6000)
  }

  async function save() {
    const cfg = { features: { wifiMirror: form.mode === 'wifi' }, ssid: form.ssid, password: dirtyPassword ? form.password : null }
    busy = 'save'
    const ok = await run(() => Go.SetWireless(dev.id, cfg), 'Saved; the espvault restarts')
    busy = ''
    if (ok) reloadSoon()
  }

  // Safe mode: the same settings saved again clear it; no BOOT press needed.
  async function retryRadio() {
    busy = 'retry'
    const cfg = { features: { wifiMirror: !!radio.features?.wifiMirror }, ssid: null, password: null }
    const ok = await run(() => Go.SetWireless(dev.id, cfg), 'Radio turned back on; the espvault restarts')
    busy = ''
    if (ok) reloadSoon()
  }

  async function newName() {
    if (!(await ask({ title: 'Give this espvault a new random name?', confirmText: 'New name', message: 'The name is how this espvault shows up on your network.' }))) return
    busy = 'name'
    const ok = await run(() => Go.SetWireless(dev.id, { features: {}, ssid: null, password: null, newName: true }), 'New name set; the espvault restarts')
    busy = ''
    if (ok) reloadSoon()
  }

  async function pair() {
    busy = 'pair'
    const ok = await run(() => Go.PairWireless(dev.id), 'This computer is paired')
    busy = ''
    if (ok) reloadSoon()
  }

  async function unpair(c) {
    const self = c.kid === info.pairedAs
    if (!(await ask({ title: self ? 'Unpair this computer?' : `Remove ${c.label}?`, danger: true, board: 'confirm', confirmText: 'Remove',
      message: self ? 'This computer then reaches the espvault only over USB, until you pair it again.' : `${c.label} can no longer reach this espvault over Wi-Fi. The espvault restarts.` }))) return
    busy = 'unpair'
    const ok = await run(() => Go.UnpairWireless(dev.id, c.kid), 'Pairing removed')
    busy = ''
    if (ok) reloadSoon()
  }
</script>

<Screen title="Wireless" {back} busy={!!busy}>
  {#if !dev}
    <p class="hint px-6 py-8 text-center">Connect your espvault first.</p>
  {:else if loading && !info}
    <Busy text="Reading the settings…" rows={2} />
  {:else if failed && !info}
    {#if Date.now() < app.restartingUntil}<Busy text="The espvault restarts…" rows={2} />
    {:else}<div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">{failed}</span><button type="button" class="btn h-7" onclick={() => load(true)}>Retry</button></div>{/if}
  {:else if info && !info.supported}
    <p class="note note-warn">{wireless ? 'Plug the espvault in by USB to see these settings.' : 'This firmware has no Wi-Fi.'}</p>
  {:else if info && radio}
    <div class="group mt-1">
      <Row title={radio.name} sub={radio.wifiConnected ? `On ${radio.ssid} · ${radio.ip}${signal}` : radio.features?.wifiMirror ? 'Not on the network yet' : 'Wi-Fi off'}>
        {#snippet right()}<button type="button" class="btn" disabled={!!busy || wireless} onclick={newName}>New name</button>{/snippet}
      </Row>
    </div>
    {#if wireless}<p class="note">Connected over Wi-Fi. Changing these needs the espvault on USB.</p>{/if}
    {#if radio.safeMode}
      <div class="note note-warn">Wi-Fi is off after three crashes. <button type="button" class="btn ml-2 h-8" disabled={!!busy || wireless} onclick={retryRadio}>Turn it back on</button></div>
    {/if}
    {#if radio.tooWarm}<p class="note note-warn">Wi-Fi is off for a while because the espvault got too warm. It comes back by itself; over USB it keeps working.</p>{/if}
    {#if info.lastCrash}<p class="note note-warn break-all">Last crash: {info.lastCrash}</p>{/if}

    <div class="card mx-6 mt-1 space-y-3 p-4">
      <div class="seg">{#each modes as m (m.id)}<button type="button" aria-pressed={form.mode === m.id} disabled={!!busy || wireless} onclick={() => (form.mode = m.id)}>{m.label}</button>{/each}</div>
      {#if form.mode === 'wifi'}
        <input class="input" disabled={!!busy || wireless} bind:value={form.ssid} placeholder="Network name (2.4 GHz)" autocomplete="off" spellcheck="false" aria-label="Network name" />
        <Password class="input" disabled={!!busy || wireless} bind:value={form.password} oninput={() => (dirtyPassword = true)} placeholder={radio.ssid ? 'Password unchanged' : 'Wi-Fi password'} autocomplete="off" aria-label="Wi-Fi password" />
      {/if}
      {#if changed}
        <button type="button" class="btn btn-primary btn-wide" disabled={needsNetwork || !!busy || wireless} onclick={save}>{#if busy === 'save'}<Spinner class="h-3.5 w-3.5" />{/if}Save</button>
      {/if}
    </div>

    <h2 class="head">Paired computers</h2>
    <div class="group">
      {#each radio.clients ?? [] as c (c.kid)}
        <Row icon="key" title={c.label} sub={c.kid === info.pairedAs ? 'This computer' : c.kid}>
          {#snippet right()}<button type="button" class="btn btn-icon" title="Remove" disabled={!!busy || wireless} onclick={() => unpair(c)}><Icon name="trash" /></button>{/snippet}
        </Row>
      {:else}
        <p class="hint px-3 py-3">No computer is paired yet.</p>
      {/each}
    </div>
    <div class="px-6 pt-2"><button type="button" class="btn btn-wide {info.paired ? '' : 'btn-primary'}" disabled={!!busy || wireless} onclick={pair}>{#if busy === 'pair'}<Spinner class="h-3.5 w-3.5" /> Pairing…{:else}{info.paired ? 'Pair this computer again' : 'Pair this computer'}{/if}</button></div>
  {/if}
</Screen>

