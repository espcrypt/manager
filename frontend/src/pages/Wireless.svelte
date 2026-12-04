<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, refreshStatus, activeDevice } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let dev = $derived(activeDevice())
  let info = $state(null)
  let loading = $state(false)
  let busy = $state('')
  let confirming = $state(false)
  let form = $state({ mirror: false, ble: false, ssid: '', password: '' })
  let dirtyPassword = $state(false)
  let loadedFor = ''

  async function load(force = false) {
    if (!dev) { info = null; return }
    if (!force && loadedFor === dev.id && info) return
    loading = true
    const id = dev.id
    const r = await Go.GetWireless(id).catch((e) => { run(() => Promise.reject(e)); return null })
    if (dev?.id !== id) return
    info = r
    loadedFor = id
    loading = false
    form = { mirror: !!r?.radio?.features?.wifiMirror, ble: !!r?.radio?.features?.ble, ssid: r?.radio?.ssid ?? '', password: '' }
    dirtyPassword = false
  }
  $effect(() => { if (dev?.id !== loadedFor) load(true) })
  onMount(() => EventsOn('wireless:confirm', (v) => { confirming = v }))

  let radio = $derived(info?.radio)
  let changed = $derived(!!radio && (form.mirror !== !!radio.features?.wifiMirror || form.ble !== !!radio.features?.ble || form.ssid.trim() !== (radio.ssid ?? '') || dirtyPassword))
  let needsNetwork = $derived(form.mirror && !form.ssid.trim())

  function reloadSoon() {
    info = null
    loadedFor = ''
    setTimeout(() => { refreshStatus(); load(true) }, 6000)
  }

  async function save() {
    const cfg = { features: { wifiMirror: form.mirror, ble: form.ble }, ssid: form.ssid, password: dirtyPassword ? form.password : null }
    busy = 'save'
    const ok = await run(() => Go.SetWireless(dev.id, cfg), 'Saved; the espvault restarts')
    busy = ''
    if (ok) reloadSoon()
  }

  // Safe mode: the same settings saved again clear it; no BOOT press needed.
  async function retryRadio() {
    busy = 'retry'
    const cfg = { features: { wifiMirror: !!radio.features?.wifiMirror, ble: !!radio.features?.ble }, ssid: null, password: null }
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
    if (ok) load(true)
  }

  async function unpair(c) {
    const self = c.kid === info.pairedAs
    if (!(await ask({ title: self ? 'Unpair this computer?' : `Remove ${c.label}?`, danger: true, confirmText: 'Remove',
      message: self ? 'This computer then reaches the espvault only over USB, until you pair it again.' : `${c.label} can no longer reach this espvault over Wi-Fi or Bluetooth. The espvault restarts.` }))) return
    busy = 'unpair'
    const ok = await run(() => Go.UnpairWireless(dev.id, c.kid), 'Pairing removed')
    busy = ''
    if (ok) reloadSoon()
  }
</script>

{#if !dev}
  <div class="card text-[13px] text-neutral-400">Connect your espvault first.</div>
{:else if loading && !info}
  <div class="card text-sm text-neutral-400">Reading the settings of {dev.label}…</div>
{:else if info && !info.supported}
  <div class="callout callout-warn">
    <div class="font-medium">Wi-Fi sync is unavailable in this firmware build</div>
    <div class="mt-1 text-amber-100/80">The board can store Wi-Fi settings, but this build has no Wi-Fi network service. Wi-Fi pairing and mirror sync will not work; USB mirror sync is still available.</div>
  </div>
{:else if info && radio}
  <section class="card mb-6">
    <div class="flex flex-wrap items-center gap-3">
      <div class="icon-tile icon-tile-accent h-11 w-11"><Icon name="wifi" class="h-5 w-5" /></div>
      <div class="min-w-48 flex-1">
        <div class="font-mono font-medium text-neutral-50">{radio.name}</div>
        <div class="text-xs text-neutral-400">{dev.label}{radio.wifiConnected ? ` · on ${radio.ssid} (${radio.ip})` : radio.features?.wifiMirror ? ' · not on the network yet' : ' · Wi-Fi off'}{radio.bleConnected ? ' · Bluetooth connected' : radio.bleActive ? ' · Bluetooth on' : ''}</div>
      </div>
      {#if info.paired}<span class="badge badge-ok">this computer is paired</span>{:else}<span class="badge badge-muted">not paired</span>{/if}
      <button class="btn btn-sm btn-ghost" disabled={!!busy} onclick={newName} title="Give this espvault a new random name"><Icon name="refresh" /> New name</button>
    </div>
    {#if radio.safeMode}
      <div class="callout callout-warn mt-4 flex flex-wrap items-center gap-3">
        <div class="min-w-0 flex-1">The espvault crashed three times in a row right after starting its radio, so it now starts without Wi-Fi and Bluetooth.{info.lastCrash ? '' : ' Update the firmware: newer firmware only counts real crashes, not unplugging.'}</div>
        <button class="btn btn-sm" disabled={!!busy} onclick={retryRadio}><Icon name="refresh" /> {busy === 'retry' ? 'Restarting…' : 'Turn the radio back on'}</button>
      </div>
    {/if}
    {#if info.lastCrash}
      <p class="callout callout-warn mt-4 font-mono text-xs break-all">Last crash: {info.lastCrash}</p>
    {/if}
  </section>

  <section class="card mb-6">
    <div class="card-title mb-4"><Icon name="sync" /> Sync over Wi-Fi</div>
    <label class="check items-start"><input type="checkbox" class="mt-0.5 shrink-0" disabled={!!busy} bind:checked={form.mirror} />
      <span><span class="font-medium">Keep the synced copy up to date over Wi-Fi</span><span class="hint block">A mirrored espvault that is not plugged in, for example the backup elsewhere in the house, stays in sync while it is on the same network. A paired computer can also open vaults, keyfiles and SSH keys over Wi-Fi once you unlock with the passphrase. A board on USB is always preferred.</span></span></label>
    <div class="mt-4 grid gap-3 sm:grid-cols-2">
      <div><label class="label" for="ssid">Network name</label>
        <input id="ssid" class="input" disabled={!!busy} bind:value={form.ssid} placeholder="Wi-Fi name (2.4 GHz)" autocomplete="off" spellcheck="false" /></div>
      <div><label class="label" for="wpass">Password</label>
        <input id="wpass" class="input" type="password" disabled={!!busy} bind:value={form.password} oninput={() => (dirtyPassword = true)}
          placeholder={radio.ssid ? 'unchanged' : 'Wi-Fi password'} autocomplete="off" /></div>
    </div>
    {#if needsNetwork}<p class="mt-2 text-xs text-amber-300">Enter the Wi-Fi network the espvault should join.</p>{/if}
    <ul class="hint mt-4 list-disc space-y-1 pl-5">
      <li>Turn this on for both espvaults of the mirror, and pair this computer with both.</li>
      <li>The mirrored data stays encrypted with your passphrase. Only paired apps can connect (encrypted, X25519 + AES-256-GCM), and turning Wi-Fi on or pairing needs a press of BOOT.</li>
      <li>The Wi-Fi password is stored on the espvault unencrypted, like on any Wi-Fi device.</li>
    </ul>
  </section>

  <section class="card mb-6">
    <div class="card-title mb-4"><Icon name="lock" /> Vaults over Bluetooth</div>
    <label class="check items-start {radio.bleSupported ? '' : 'opacity-50'}"><input type="checkbox" class="mt-0.5 shrink-0" disabled={!!busy || !radio.bleSupported} bind:checked={form.ble} />
      <span><span class="font-medium">Open vaults with this espvault over Bluetooth</span><span class="hint block">A paired computer nearby can then unlock vaults with this espvault without a USB cable. Over Bluetooth only Vaults can be used; everything else needs USB.</span></span></label>
    {#if !radio.bleSupported}<p class="mt-2 text-xs text-amber-300">Update the firmware of this espvault to use Bluetooth (ESP32-C3, C6 or S3).</p>{/if}
    {#if form.ble && form.mirror}<p class="mt-2 text-xs text-amber-300">The radio does one thing at a time: while Sync over Wi-Fi is on, Bluetooth stays off.</p>{/if}
    <ul class="hint mt-4 list-disc space-y-1 pl-5">
      <li>Only computers paired below can connect. Pairing happens over USB, never over the air.</li>
      <li>Everything over Bluetooth is end-to-end encrypted with the pairing key (X25519 + AES-256-GCM): someone listening in or pretending to be the espvault or your computer gets nothing. The vault still needs your passphrase.</li>
      <li>Turning Bluetooth on needs a press of BOOT.</li>
    </ul>
  </section>

  <section class="card">
    <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div class="card-title"><Icon name="key" /> Paired computers</div>
      <button class="btn btn-sm {info.paired ? '' : 'btn-primary'}" disabled={!!busy} onclick={pair}><Icon name="plus" /> {busy === 'pair' ? 'Press BOOT…' : info.paired ? 'Pair this computer again' : 'Pair this computer'}</button>
    </div>
    {#if radio.clients?.length}
      <div class="list">
        {#each radio.clients as c (c.kid)}
          <div class="flex items-center gap-3 py-2.5">
            <div class="row-icon h-8 w-8 text-violet-300"><Icon name="key" /></div>
            <div class="min-w-0 flex-1"><div class="truncate text-sm">{c.label}{c.kid === info.pairedAs ? ' (this computer)' : ''}</div><div class="font-mono text-xs text-neutral-500">{c.kid}</div></div>
            <button class="btn btn-sm btn-ghost-danger" disabled={!!busy} onclick={() => unpair(c)}>Remove</button>
          </div>
        {/each}
      </div>
    {:else}
      <p class="text-sm text-neutral-400">No computer is paired yet. Pair this one so it can reach the espvault over Wi-Fi or Bluetooth.</p>
    {/if}
  </section>

  <div class="sticky bottom-0 z-10 -mx-10 -mb-8 mt-6 flex flex-wrap items-center gap-3 border-t border-line bg-base/95 px-10 py-3 backdrop-blur">
    <div class="min-w-0 flex-1 text-sm">
      {#if needsNetwork}<span class="text-amber-300">Enter the Wi-Fi network first.</span>
      {:else if changed}<span class="font-medium text-neutral-100">Unsaved changes.</span> <span class="text-neutral-400">Saving asks for a press of BOOT on the espvault, which then restarts.</span>
      {:else}<span class="text-neutral-500">No changes.</span>{/if}
    </div>
    {#if changed}<button class="btn btn-ghost" disabled={!!busy} onclick={() => load(true)}>Undo</button>{/if}
    <button class="btn btn-primary" disabled={!changed || needsNetwork || !!busy} onclick={save}><Icon name="check" /> {busy === 'save' ? 'Saving…' : 'Save'}</button>
  </div>
{/if}

{#if confirming}
  <div class="fixed inset-0 z-40 grid place-items-center bg-black/60 backdrop-blur-sm">
    <div class="modal w-96 text-center">
      <div class="mx-auto mb-3 h-3 w-3 animate-pulse rounded-full bg-white"></div>
      <div class="font-medium">Press BOOT on the espvault</div>
      <p class="hint mt-2">Its LED flashes white while it waits (30 seconds), like a security key waiting for a touch.</p>
    </div>
  </div>
{/if}
