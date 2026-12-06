<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, refreshStatus, selectBoardByPort, shortPort, firmwareName, transportLabel } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let ports = $state([])
  let opt = $state({ port: '', reset: 'auto', baud: 460800 })
  let chip = $state(null)
  let busy = $state('')
  let releases = $state([])
  let releasesLoaded = $state(false)
  let customFactory = $state('')
  let customOta = $state('')
  let showAdvanced = $state(false)
  let firmware = $state('espcrypt lite')
  let manualFirmware = $state(false)
  let passkeyTouch = $state(true)

  let st = $derived(app.status)
  let selected = $derived(ports.find((p) => p.name === opt.port))
  let noPort = $derived(!opt.port || !!busy)
  let factoryBlocked = $derived(!!chip && (!chip.securityInfoAvailable || chip.secureBoot || chip.flashEncrypted))
  let registered = $derived(app.devices.find((device) => device.port === opt.port))
  let activeDevice = $derived(app.devices.find((d) => d.active))
  // Firmware goes over USB: over the air an update is slow and, if the link
  // drops, has to start again (the TUI does the same).
  let overAir = $derived(!!activeDevice?.transport && activeDevice.transport !== 'usb')
  let activeFirmware = $derived(firmwareName(st.firmware))
  let activeBundle = $derived(releases.find((b) => b.firmware === activeFirmware && b.chip === activeDevice?.chip))
  let fwBundles = $derived(releases.filter((b) => b.firmware === firmware))
  // The chip of the chosen board, from Identify or from what it reported as an espvault.
  let boardChip = $derived(chip?.chip ?? registered?.chip ?? (selected?.passkey && !selected?.vault ? 'ESP32-S3' : ''))
  let suggested = $derived(boardChip ? (boardChip === 'ESP32-S3' ? 'espcrypt' : 'espcrypt lite') : '')
  let chipBundle = $derived(boardChip ? fwBundles.find((b) => b.chip === boardChip) : null)
  let passkeyBlocked = $derived(firmware === 'espcrypt' && !!boardChip && boardChip !== 'ESP32-S3')
  // Release images without an ESP-IDF app descriptor would not boot; never offer them.
  let installable = $derived(!!customFactory || (boardChip ? !!chipBundle?.bootable : fwBundles.some((b) => b.bootable)))
  let updatable = $derived(!!customOta || !!activeBundle?.bootable)
  let newer = $derived(!!activeBundle?.version && newerThan(activeBundle.version, st.firmwareVersion))
  const fileName = (p) => p.split(/[\\/]/).pop()
  const releaseName = (b) => [b.version || b.release, b.built].filter(Boolean).join(' · ')

  function newerThan(v, base) {
    const p = (s) => String(s ?? '').replace(/^v/, '').split(/[.+-]/).slice(0, 3).map((n) => parseInt(n, 10) || 0)
    const a = p(v), b = p(base)
    for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i]
    return false
  }

  // Follow the board unless the firmware was picked by hand for this port.
  let firmwarePort = ''
  $effect(() => {
    if (opt.port !== firmwarePort) { firmwarePort = opt.port; manualFirmware = false }
  })
  $effect(() => {
    if (!manualFirmware && suggested && firmware !== suggested) firmware = suggested
  })
  function chooseFirmware(f) {
    firmware = f
    manualFirmware = true
  }

  let missingSince = 0
  async function loadPorts() {
    const list = (await Go.ListSerialPorts().catch(() => [])) ?? []
    const gone = opt.port && !list.some((p) => p.name === opt.port)
    if (gone && (busy || Date.now() - (missingSince ||= Date.now()) < 6000)) {
      const keep = ports.find((p) => p.name === opt.port)
      ports = keep ? [...list, keep] : list
      return
    }
    if (!gone) missingSince = 0
    ports = list
    if (busy) return
    if (app.flashPort && ports.some((p) => p.name === app.flashPort)) {
      if (opt.port !== app.flashPort) opt.port = app.flashPort
      app.flashPort = ''
    }
    const fresh = ports.find((p) => p.likely && !(p.passkey && !p.vault) && !app.devices.some((d) => d.port === p.name))
    const active = activeDevice?.port
    const activeListed = ports.some((p) => p.name === active) ? active : ''
    if (!opt.port || !ports.some((p) => p.name === opt.port)) opt.port = fresh?.name || activeListed || ports.find((p) => p.likely)?.name || ''
  }
  function pickPort(e) {
    opt.port = e.currentTarget.value
    selectBoardByPort(opt.port)
  }
  let chipPort = ''
  $effect(() => { if (opt.port !== chipPort) chip = null })
  onMount(() => {
    loadPorts()
    if (app.flashFirmware) {
      const f = ['vaultkey', 'espcrypt'].includes(app.flashFirmware) ? 'espcrypt' : 'espcrypt lite'
      app.flashFirmware = ''
      setTimeout(() => chooseFirmware(f), 0)
    }
    Go.ListFirmwareReleases().then((b) => (releases = b ?? [])).catch(() => {}).finally(() => (releasesLoaded = true))
    const t = setInterval(loadPorts, 2500)
    return () => clearInterval(t)
  })

  async function withBusy(name, fn, ok) {
    busy = name
    const r = await run(fn, ok)
    busy = ''
    return r
  }

  async function identify() {
    const port = opt.port
    const result = await withBusy('identify', () => Go.ESPChipInfo($state.snapshot(opt)))
    if (result && result !== true && opt.port === port) {
      chipPort = port
      chip = result
      manualFirmware = false
    }
  }

  async function pickFile(kind) {
    const path = await run(() => Go.PickFirmwareFile())
    if (path && path !== true) {
      if (kind === 'factory') customFactory = path
      else customOta = path
    }
  }

  async function connect() {
    const action = registered
      ? () => Go.SetActiveVaultDevice(registered.id)
      : () => Go.ConnectVaultDevice(opt.port)
    const message = registered ? 'Active espvault selected' : 'espvault connected'
    if (await withBusy('connect', action, message)) await refreshStatus()
  }

  async function flashFactory() {
    const what = customFactory ? `The custom image ${fileName(customFactory)}` : `The latest ${firmware}`
    const hasData = registered || selected?.passkey
    const erases = registered
      ? `${shortPort(opt.port)} is an espvault (${registered.label}). Its stored data and passphrase are erased for good.`
      : selected?.passkey
        ? `${shortPort(opt.port)} runs legacy security-key firmware. Its passkeys and PIN are erased for good; sites that use them will no longer accept this key.`
        : 'Everything on the board is erased.'
    const role = firmware === 'espcrypt'
      ? 'Afterwards the board is an espvault running espcrypt: vaults, SSH keys, slots and passkeys.'
      : 'Afterwards the board is an espvault running espcrypt lite: vaults, SSH keys and slots.'
    const confirmed = await ask({ title: `Install ${firmware} on ${shortPort(opt.port)}`, danger: true, confirmText: 'Erase and install', typeToConfirm: hasData ? 'ERASE FLASH' : '',
      message: `${what} is installed on the ESP32 on ${shortPort(opt.port)}. ${erases} ${role} No eFuses are programmed, so the board stays reflashable.` })
    if (!confirmed) return
    const ok = await withBusy('factory', () => Go.FlashFirmware({ ...$state.snapshot(opt), firmware, file: customFactory }),
      `${firmware} installed; the espvault restarts and connects`)
    if (ok) {
      chip = null
      if (firmware === 'espcrypt' && !passkeyTouch) applyTouchDefault()
    }
    await refreshStatus()
  }

  async function applyTouchDefault() {
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 1500))
      const keys = (await Go.ListPasskeyDevices().catch(() => [])) ?? []
      const fresh = keys.find((k) => !k.error && k.status?.credentials === 0 && k.status?.touch === 'button')
      if (fresh) {
        await run(() => Go.SetPasskeyTouch(fresh.port, 'auto'), 'Security key ready: button press is optional')
        return
      }
    }
  }

  async function updateFirmware() {
    const what = customOta ? fileName(customOta) : `${activeFirmware} ${activeBundle?.version ?? ''}`.trim()
    if (!(await ask({ title: `Update ${activeDevice?.label ?? 'espvault'}`, confirmText: 'Update',
      message: `Install ${what} on the active espvault. Keyfiles, SSH keys, slots and the passphrase are kept. The espvault checks the signature, restarts and reconnects; open vaults are locked first.` }))) return
    await withBusy('ota', () => Go.UpdateVaultFirmware(customOta), 'Update accepted; the espvault is restarting')
    await refreshStatus()
  }

  const portLabel = (p) => {
    const d = app.devices.find((x) => x.port === p.name)
    return `${shortPort(p.name)} · ${d ? `espvault ${d.chip}` : p.passkey && !p.vault ? 'security key' : p.likely ? 'ESP32 board' : p.kind}`
  }
</script>

<!-- 1. The espvault that is in use: version and update -->
<section class="card mb-6">
  {#if activeDevice}
    <div class="flex flex-wrap items-center gap-5">
      <div class="icon-tile icon-tile-accent h-11 w-11"><Icon name="chip" class="h-5 w-5" /></div>
      <div class="min-w-56 flex-1">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-[15px] font-semibold text-neutral-50">{activeFirmware} <span class="font-mono text-[14px] font-normal text-neutral-300">{st.firmwareVersion || ''}</span></span>
          {#if customOta}<span class="badge badge-muted">custom update chosen</span>
          {:else if releasesLoaded && newer}<span class="badge badge-ok">Update available</span>
          {:else if releasesLoaded && activeBundle?.bootable}<span class="badge badge-muted">Up to date</span>{/if}
        </div>
        <div class="mt-0.5 text-[13px] text-neutral-400">
          espvault · {activeDevice.chip} · <span class="font-mono">{activeDevice.serial ? activeDevice.serial.slice(-6) : shortPort(activeDevice.port)}</span>
          {#if customOta} · <span class="font-mono">{fileName(customOta)}</span> <button class="text-violet-300 hover:text-violet-200" onclick={() => (customOta = '')}>use latest</button>
          {:else if !releasesLoaded} · checking for updates…
          {:else if activeBundle && !activeBundle.bootable} · <span class="text-rose-300">{releaseName(activeBundle)} cannot boot, not offered</span>
          {:else if activeBundle && newer} · <span class="text-violet-200">{activeFirmware} <span class="font-mono">{activeBundle.version}</span> is available</span>
          {:else if !activeBundle} · <span class="text-amber-300">no release found for {activeDevice.chip}</span>{/if}
        </div>
      </div>
      <button class="btn {newer || customOta ? 'btn-primary' : ''}" disabled={!st.connected || !!busy || !updatable || overAir} title={overAir ? `Connected over ${transportLabel(activeDevice.transport)}: plug the espvault in by USB to update it` : undefined} onclick={updateFirmware}>
        <Icon name="upload" /> {busy === 'ota' ? 'Updating…' : customOta ? 'Install update' : newer ? `Update to ${activeBundle.version}` : 'Reinstall latest'}
      </button>
    </div>
    <p class="hint mt-4">Updating keeps everything stored on the espvault. Open vaults are locked first.</p>
  {:else}
    <div class="flex items-center gap-4">
      <div class="icon-tile h-11 w-11"><Icon name="usb" class="h-5 w-5" /></div>
      <div>
        <div class="text-[15px] font-semibold text-neutral-50">No espvault connected</div>
        <div class="mt-0.5 text-[13px] text-neutral-400">Plug in your espvault to update it, or install espcrypt on a new ESP32 board below.</div>
      </div>
    </div>
  {/if}
</section>

<!-- 2. Install on a board (erases it) -->
<section class="card">
  <div class="card-title mb-1"><Icon name="bolt" /> Install espcrypt on a board</div>
  <p class="card-desc mb-6">Turns an ESP32 board into an espvault. Installing erases the board.</p>

  <div class="space-y-6">
    <div>
      <div class="label">1. Board</div>
      <div class="flex flex-wrap gap-2">
        <select class="input max-w-md min-w-60 flex-1" value={opt.port} onchange={pickPort} aria-label="Serial port" title={opt.port}>
          <option value="">{ports.length ? 'Choose a board' : 'No boards found; plug one in by USB'}</option>
          {#each ports as p}<option value={p.name}>{portLabel(p)}</option>{/each}
        </select>
        <button class="btn" disabled={noPort} onclick={identify}><Icon name="chip" /> {busy === 'identify' ? 'Reading…' : 'Identify'}</button>
      </div>
      {#if selected}
        <div class="mt-2.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-neutral-400">
          <span>{#if registered}espvault running {firmwareName(registered.firmware)}{:else if selected.passkey && !selected.vault}Legacy security-key firmware{:else}No espcrypt on this board yet{/if}</span>
          {#if chip}
            <span class="badge badge-muted">{chip.chip}</span>
            <span class="badge badge-muted">{chip.flashMb} MB flash</span>
            {#if chip.securityInfoAvailable}
              {#if chip.secureBoot}<span class="badge badge-warn">Secure Boot on</span>{/if}
              {#if chip.flashEncrypted}<span class="badge badge-warn">Flash encryption on</span>{/if}
            {/if}
          {:else if !registered}<span>· click Identify to read the chip</span>{/if}
        </div>
      {/if}
    </div>

    <div>
      <div class="label">2. Firmware</div>
      <div class="grid gap-3 md:grid-cols-2">
        {#each [['espcrypt lite', 'ESP32-C3 · C6', 'Vaults, SSH keys and slots copied from the app. Asks for a BOOT press to confirm.'], ['espcrypt', 'ESP32-S3', 'Vaults, SSH keys, passkeys, and slots typed with BOOT.']] as [f, chips, text]}
          <button type="button" class="choice {firmware === f ? 'choice-on' : ''}" onclick={() => chooseFirmware(f)} aria-pressed={firmware === f}>
            <div class="flex items-center justify-between gap-2">
              <span class="text-[14px] font-semibold text-neutral-50">{f}</span>
              <span class="flex items-center gap-1.5">{#if suggested === f}<span class="badge badge-ok">fits this board</span>{/if}<span class="badge badge-muted">{chips}</span></span>
            </div>
            <p class="mt-1.5 text-[12.5px] leading-relaxed text-neutral-400">{text}</p>
          </button>
        {/each}
      </div>
      {#if firmware === 'espcrypt'}
        <label class="check mt-3 items-start"><input type="checkbox" class="mt-0.5 shrink-0" bind:checked={passkeyTouch} />
          <span>Require a BOOT press for every passkey sign-in<span class="hint block">Turn off for a board without a reachable button. You can change this later on the Passkeys page.</span></span></label>
      {/if}
      <p class="mt-3 text-[12.5px] text-neutral-400">
        {#if customFactory}Custom image <span class="font-mono text-neutral-200">{fileName(customFactory)}</span> · <button class="text-violet-300 hover:text-violet-200" onclick={() => (customFactory = '')}>use the latest release</button>
        {:else if !releasesLoaded}Checking the latest release…
        {:else if fwBundles.length}Latest release: {#each fwBundles as b, i}{i ? ', ' : ''}<span class={b.chip === boardChip ? 'text-neutral-100' : ''}>{b.chip} <span class="font-mono">{releaseName(b) || 'latest'}</span></span>{#if !b.bootable} <span class="text-rose-300">(cannot boot)</span>{/if}{/each}
        {:else}<span class="text-amber-300">The firmware could not be downloaded. Connect to the internet once, or choose an image under Advanced.</span>{/if}
      </p>
    </div>

    {#if passkeyBlocked || (boardChip && !chipBundle && !customFactory && releasesLoaded) || (!installable && fwBundles.length) || factoryBlocked || registered || (selected?.passkey && !selected?.vault)}
      <div class="space-y-2">
        {#if passkeyBlocked}<div class="callout callout-warn">espcrypt has passkeys and needs an ESP32-S3. This board is an {boardChip}: choose espcrypt lite.</div>
        {:else if boardChip && !chipBundle && !customFactory && releasesLoaded}<div class="callout callout-warn">There is no {firmware} build for {boardChip}.</div>
        {:else if !installable && fwBundles.length}<div class="callout callout-warn">The latest {firmware} release{boardChip ? ` for ${boardChip}` : ''} cannot boot, so it is not installed. Wait for a fixed release or choose an image under Advanced.</div>{/if}
        {#if factoryBlocked}<div class="callout callout-err">This chip has Secure Boot or flash encryption on (or its state could not be read), so it cannot be erased and reflashed here.</div>{/if}
        {#if registered}<div class="callout callout-warn">This board is already an espvault. Installing erases everything stored on it{registered.active ? '; to keep it, use Update above' : ''}.</div>
        {:else if selected?.passkey && !selected?.vault}<div class="callout callout-warn">This board runs legacy security-key firmware. Installing erases its passkeys.</div>{/if}
      </div>
    {/if}

    <div class="flex flex-wrap items-center justify-end gap-3 border-t border-line pt-5">
      <span class="mr-auto text-[12.5px] text-neutral-500">No eFuses are written; the board stays reflashable.</span>
      <button class="btn {registered ? 'btn-danger' : 'btn-primary'}" disabled={noPort || factoryBlocked || passkeyBlocked || !installable} onclick={flashFactory}>
        <Icon name="bolt" /> {busy === 'factory' ? 'Installing…' : `${registered ? 'Erase and install' : 'Install'} ${firmware}${opt.port ? ' on ' + shortPort(opt.port) : ''}`}
      </button>
    </div>
  </div>
</section>

<details class="card mt-6" bind:open={showAdvanced}>
  <summary class="card-title cursor-pointer"><Icon name="cog" /> Advanced <span class="ml-auto text-[12.5px] font-normal text-neutral-500">{showAdvanced ? 'Hide' : 'Custom images, reset method'}</span></summary>
  <div class="mt-6 grid gap-6 md:grid-cols-2">
    <div>
      <div class="label">Custom factory image (*.bin)</div>
      <button class="btn btn-sm" onclick={() => pickFile('factory')}>Choose file…</button>
      <p class="hint mt-1.5">Used by Install instead of the latest release.</p>
    </div>
    <div>
      <div class="label">Custom signed update (*.bin)</div>
      <button class="btn btn-sm" onclick={() => pickFile('ota')}>Choose file…</button>
      <p class="hint mt-1.5">Used by Update; it must carry the espcrypt signature.</p>
    </div>
    <div>
      <label class="label" for="reset">Bootloader reset method</label>
      <select id="reset" class="input input-sm max-w-64" bind:value={opt.reset}>
        <option value="auto">Automatic</option><option value="usbjtag">Native USB</option><option value="classic">USB-UART DTR/RTS</option><option value="manual">Already in download mode</option>
      </select>
    </div>
    {#if selected && (!registered || !registered.active)}
      <div>
        <div class="label">{registered ? 'Use this espvault' : 'Connect this board by hand'}</div>
        <button class="btn btn-sm" disabled={noPort} onclick={connect}>{registered ? 'Make active' : 'Connect'}</button>
      </div>
    {/if}
  </div>
  <ul class="mt-6 list-disc space-y-1.5 pl-5 text-[12.5px] text-neutral-400">
    <li>Secure Boot and flash encryption stay off and no eFuses are written, so every board remains reflashable through ROM download mode. After every ROM action the board is restarted into its firmware.</li>
    <li>Updates are signed with an RSA-3072 key; the espvault refuses updates with another signature. A full install works regardless, but erases the board.</li>
  </ul>
</details>
