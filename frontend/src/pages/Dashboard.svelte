<script>
  import { onMount } from 'svelte'
  import { app, Go, run, refreshStatus, firmwareName, shortPort, isUnlocking } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let ports = $state([])
  let port = $state('')
  let vaults = $state([])
  let vcInstalled = $state(false)

  async function load() {
    ports = (await Go.ListSerialPorts().catch(() => [])) ?? []
    if (!port || !ports.some((p) => p.name === port)) port = ports.find((p) => p.likely)?.name ?? ports[0]?.name ?? ''
    vaults = (await Go.ListVaults().catch(() => [])) ?? []
    vcInstalled = (await Go.VCInfo().catch(() => ({ installed: false }))).installed
  }
  onMount(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  })

  let st = $derived(app.status)
  let active = $derived(app.devices.find((d) => d.active))
  let storageReady = $derived(st.vaultStorageReady)
  let initialized = $derived(storageReady && st.pin && !st.pin.notInitialized)
  let steps = $derived([
    { done: st.connected, title: 'Connect your espvault', text: 'Plug it in by USB. A new ESP32 board first gets espcrypt from the Firmware page.', page: 'esp32', action: 'Open Firmware' },
    { done: !!initialized, title: 'Choose a passphrase', text: 'It encrypts everything stored on the espvault.', page: 'security', action: 'Set passphrase' },
    { done: !!st.pin?.verified, title: 'Unlock', text: 'Enter the passphrase to use your vaults, slots and SSH keys.', unlock: true, action: 'Unlock' },
    { done: vcInstalled, title: 'Install VeraCrypt', text: 'Vaults are VeraCrypt containers; the app installs it for you.', page: 'vaults', action: 'Install' },
    { done: vaults.length > 0, title: 'Create your first vault', text: 'An encrypted drive that opens only with your espvault.', page: 'vaults', action: 'New vault' },
  ])
  let next = $derived(steps.findIndex((s) => !s.done))
  let doneCount = $derived(steps.filter((s) => s.done).length)
  let openCount = $derived(vaults.filter((v) => v.mounted).length)

  async function connect() {
    if (await run(() => Go.ConnectVaultDevice(port), 'espvault connected')) await refreshStatus()
  }
  function go(s) {
    if (s.unlock) app.pinPrompt = { reason: '' }
    else app.page = s.page
  }

  let tiles = $derived([
    { page: 'vaults', icon: 'lock', title: 'Vaults', text: vaults.length ? `${vaults.length} vault${vaults.length === 1 ? '' : 's'}${openCount ? ` · ${openCount} open` : ''}` : 'None yet' },
    { page: 'slots', icon: 'clock', title: 'Slots', text: 'Codes and passwords' },
    ...(st.ssh || st.firmware === 'espcrypt' || st.passkey ? [{ page: 'ssh', icon: 'terminal', title: 'SSH keys', text: st.agent?.running ? 'Agent on' : 'Agent off' }] : []),
    { page: 'mirror', icon: 'sync', title: 'Backup & sync', text: 'Copy to a second espvault' },
  ])
</script>

{#if next >= 0}
  <section class="card mb-6">
    <div class="card-head">
      <div>
        <div class="card-title">Get started</div>
        <p class="card-desc">{doneCount} of {steps.length} done</p>
      </div>
      <div class="mt-2 h-1.5 w-40 overflow-hidden rounded-full bg-white/[0.07]"><div class="h-full rounded-full bg-violet-500 transition-all" style="width:{(doneCount / steps.length) * 100}%"></div></div>
    </div>
    <ol class="space-y-2">
      {#each steps as s, i}
        <li class="step {i === next ? 'border-violet-500/40 bg-violet-500/[0.05]' : s.done ? 'border-transparent' : ''}">
          <div class="step-num {s.done ? 'bg-violet-500/20 text-violet-300' : i === next ? 'bg-violet-500 text-white' : 'bg-white/[0.06] text-neutral-400'}">
            {#if s.done}<Icon name="check" class="h-4 w-4" />{:else}{i + 1}{/if}
          </div>
          <div class="min-w-0 flex-1">
            <div class="text-[14px] font-medium {s.done ? 'text-neutral-500 line-through decoration-neutral-600' : 'text-neutral-50'}">{s.title}</div>
            {#if !s.done}<div class="mt-0.5 text-[12.5px] text-neutral-400">{s.text}</div>{/if}
          </div>
          {#if i === next}<button class="btn btn-sm btn-primary self-center" disabled={s.unlock && isUnlocking()} onclick={() => go(s)}>{s.unlock && isUnlocking() ? 'Unlocking…' : s.action}</button>{/if}
        </li>
      {/each}
    </ol>
  </section>
{/if}

<section class="card mb-6">
  {#if st.connected}
    <div class="flex flex-wrap items-center gap-4">
      <div class="icon-tile icon-tile-accent h-11 w-11"><Icon name="chip" class="h-5 w-5" /></div>
      <div class="min-w-48 flex-1">
        <div class="flex items-center gap-2">
          <span class="text-[15px] font-semibold text-neutral-50">espvault</span>
          <span class="badge {st.pin?.verified ? 'badge-ok' : 'badge-warn'}">{st.pin?.notInitialized ? 'Needs a passphrase' : st.pin?.verified ? 'Unlocked' : 'Locked'}</span>
        </div>
        <div class="mt-0.5 text-[13px] text-neutral-400">{active?.chip ?? st.deviceType} · <span class="font-mono">{st.serial || shortPort(st.port)}</span></div>
      </div>
      <div class="flex gap-2">
        <button class="btn btn-sm" onclick={() => (app.page = 'esp32')}><Icon name="upload" /> Firmware</button>
        <button class="btn btn-sm btn-ghost" onclick={() => run(async () => { await Go.Disconnect(); await refreshStatus() })}>Disconnect</button>
      </div>
    </div>
    <dl class="mt-5 grid grid-cols-2 gap-4 border-t border-line pt-5 text-[13px] lg:grid-cols-4">
      <div><dt class="text-neutral-500">Firmware</dt><dd class="mt-1 text-neutral-100">{firmwareName(st.firmware)} <span class="font-mono text-neutral-400">{st.firmwareVersion || ''}</span></dd></div>
      <div><dt class="text-neutral-500">Board</dt><dd class="mt-1 text-neutral-100">{active?.chip ?? st.deviceType}</dd></div>
      <div><dt class="text-neutral-500">Connected on</dt><dd class="mt-1 font-mono text-neutral-100">{shortPort(st.port)}</dd></div>
      <div><dt class="text-neutral-500">Passphrase</dt><dd class="mt-1 text-neutral-100">{st.pin?.notInitialized ? 'Not set' : st.pin?.verified ? 'Unlocked' : `Locked${st.pin?.retries >= 0 ? ` · ${st.pin.retries} tries left` : ''}`}</dd></div>
    </dl>
  {:else}
    <div class="flex flex-wrap items-center gap-4">
      <div class="icon-tile h-11 w-11"><Icon name="usb" class="h-5 w-5" /></div>
      <div class="min-w-56 flex-1">
        <div class="text-[15px] font-semibold text-neutral-50">No espvault connected</div>
        <div class="mt-0.5 text-[13px] text-neutral-400">Plug it in by USB; it connects by itself. If it doesn't, choose its port.</div>
      </div>
      <div class="flex flex-wrap gap-2">
        <select class="input w-56" bind:value={port} aria-label="Port">
          <option value="">{ports.length ? 'Choose a port' : 'No ports found'}</option>
          {#each ports as p}<option value={p.name}>{shortPort(p.name)} · {p.kind}</option>{/each}
        </select>
        <button class="btn btn-primary" disabled={!port} onclick={connect}>Connect</button>
      </div>
    </div>
    <div class="mt-5 border-t border-line pt-4 text-[13px] text-neutral-400">New ESP32 board? <button class="text-violet-300 hover:text-violet-200" onclick={() => (app.page = 'esp32')}>Install espcrypt on it</button> to turn it into an espvault.</div>
  {/if}
</section>

<section class="grid grid-cols-2 gap-3 {tiles.length === 3 ? 'lg:grid-cols-3' : 'lg:grid-cols-4'}">
  {#each tiles as t}
    <button class="card flex flex-col items-start gap-3 p-5 text-left transition-colors hover:border-white/15 hover:bg-surface-2" onclick={() => (app.page = t.page)}>
      <span class="icon-tile icon-tile-accent h-9 w-9"><Icon name={t.icon} class="h-[18px] w-[18px]" /></span>
      <span>
        <span class="block text-[14px] font-medium text-neutral-50">{t.title}</span>
        <span class="mt-0.5 block text-[12.5px] text-neutral-400">{t.text}</span>
      </span>
    </button>
  {/each}
</section>
