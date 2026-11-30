<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, refreshStatus, selectBoardByPort, shortPort } from '../lib/store.svelte.js'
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
  let passkeyTouch = $state(true)
  let st = $derived(app.status)
  let selected = $derived(ports.find((p) => p.name === opt.port))
  let noPort = $derived(!opt.port || !!busy)
  let factoryBlocked = $derived(!!chip && (!chip.securityInfoAvailable || chip.secureBoot || chip.flashEncrypted))
  let registered = $derived(app.devices.find((device) => device.port === opt.port))
  let activeDevice = $derived(app.devices.find((d) => d.active))
  let activeFirmware = $derived(st.firmware === 'vaultkey' ? 'espcrypt' : st.firmware === 'vault' ? 'espcrypt lite' : (st.firmware || 'espcrypt lite'))
  let activeBundle = $derived(releases.find((b) => b.firmware === activeFirmware && b.chip === activeDevice?.chip))
  let fwBundles = $derived(releases.filter((b) => b.firmware === firmware))
  let chipBundle = $derived(chip ? fwBundles.find((b) => b.chip === chip.chip) : null)
  let passkeyBlocked = $derived(firmware === 'espcrypt' && chip && chip.chip !== 'ESP32-S3')
  // Release images without an ESP-IDF app descriptor would not boot; never offer them.
  let installable = $derived(!!customFactory || (chip ? !!chipBundle?.bootable : fwBundles.some((b) => b.bootable)))
  let updatable = $derived(!!customOta || !!activeBundle?.bootable)
  let fwName = $derived(firmware)
  const fileName = (p) => p.split(/[\\/]/).pop()
  const releaseName = (b) => [b.version || b.release, b.built].filter(Boolean).join(' · ')
  const describe = (b) => [b.chip, releaseName(b)].filter(Boolean).join(' · ')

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
  let lastActive = ''
  $effect(() => {
    const a = activeDevice?.port ?? ''
    if (a !== lastActive) {
      lastActive = a
      if (a && !busy && ports.some((p) => p.name === a)) opt.port = a
    }
  })
  function pickPort(e) {
    opt.port = e.currentTarget.value
    selectBoardByPort(opt.port)
  }
  let chipPort = ''
  $effect(() => { if (opt.port !== chipPort) chip = null })
  onMount(() => {
    if (app.flashFirmware) { firmware = ['vaultkey', 'espcrypt'].includes(app.flashFirmware) ? 'espcrypt' : 'espcrypt lite'; app.flashFirmware = '' }
    loadPorts()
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
      firmware = result.chip === 'ESP32-S3' ? 'espcrypt' : 'espcrypt lite'
    }
  }

  async function chooseFirmware(kind) {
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
    const message = registered ? 'Active espcrypt selected' : 'espcrypt registered'
    if (await withBusy('connect', action, message)) await refreshStatus()
  }

  async function flashFactory() {
    const what = customFactory ? `The custom image ${fileName(customFactory)}` : `The latest ${fwName} firmware`
    const hasData = registered || selected?.passkey
    const erases = registered
      ? `${opt.port} already runs ${registered.firmware || activeFirmware} (${registered.label}). Its stored data and passphrase are erased for good.`
      : selected?.passkey
        ? `${opt.port} runs legacy security-key firmware. Its passkeys and PIN are erased for good; sites that use them will no longer accept this key.`
        : 'Everything on the board is erased.'
    const role = firmware === 'espcrypt'
      ? 'Afterwards the board is espcrypt: the Vault, passkeys, SSH keys and the security features connect to this app.'
      : 'Afterwards the board is espcrypt lite: the Vault and SSH keys connect to this app.'
    const confirmed = await ask({ title: `Install ${fwName} firmware on ${opt.port}`, danger: true, confirmText: 'Erase and install', typeToConfirm: hasData ? 'ERASE FLASH' : '',
      message: `${what} is installed on the ESP32 on ${opt.port}. ${erases} ${role} No eFuses are programmed, so the board stays reflashable.` })
    if (!confirmed) return
    const ok = await withBusy('factory', () => Go.FlashFirmware({ ...$state.snapshot(opt), firmware, file: customFactory }),
      `${fwName} firmware installed; the board restarts and connects`)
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
    const what = customOta ? fileName(customOta) : `the latest firmware${activeBundle?.version ? ' ' + activeBundle.version : ''}`
    if (!(await ask({ title: `Update ${activeDevice?.label ?? 'espcrypt'}`, confirmText: 'Update',
      message: `Install ${what} on the active espcrypt. Keyfiles, SSH keys and the passphrase are kept. The board checks the signature, restarts and reconnects; open vaults are locked first.` }))) return
    await withBusy('ota', () => Go.UpdateVaultFirmware(customOta), 'Update accepted; the board is restarting')
    await refreshStatus()
  }
</script>

<section class="card mb-6">
  <div class="flex flex-wrap items-center gap-6">
    <div class="icon-tile h-12 w-12 {selected?.likely ? 'icon-tile-accent' : ''}"><Icon name="usb" class="h-5 w-5" /></div>
    <div class="min-w-64 flex-1">
      <div class="text-[15px] font-semibold text-white">{#if registered}{registered.chip} · {registered.serial ? registered.serial.slice(-6) : registered.port}{:else if selected?.passkey && !selected?.vault}ESP32-S3 on {shortPort(selected.name)}{:else if selected}ESP32 on {shortPort(selected.name)}{:else}No ESP32 connected{/if}</div>
      <div class="mt-0.5 text-[13px] text-neutral-400">{#if registered}Runs {registered.firmware || activeFirmware}{:else if selected?.passkey && !selected?.vault}Runs legacy security-key firmware{:else if selected}No espcrypt firmware yet{:else}Plug in an ESP32-C3, ESP32-C6 or ESP32-S3 board by USB.{/if}</div>
      {#if selected || chip}
        <div class="mt-2.5 flex flex-wrap gap-1.5">
          {#if selected}<span class="badge badge-muted">{selected.kind}</span>{/if}
          {#if chip}
            <span class="badge badge-muted">{chip.chip}</span>
            <span class="badge badge-muted">{chip.flashMb} MB flash</span>
            {#if chip.securityInfoAvailable}
              <span class="badge {chip.secureBoot ? 'badge-warn' : 'badge-muted'}">Secure Boot {chip.secureBoot ? 'on' : 'off'}</span>
              <span class="badge {chip.flashEncrypted ? 'badge-warn' : 'badge-muted'}">Flash encryption {chip.flashEncrypted ? 'on' : 'off'}</span>
            {/if}
          {/if}
        </div>
      {/if}
    </div>
    <div class="flex w-full flex-wrap items-center gap-2 lg:w-auto">
      <select class="input min-w-0 flex-1 lg:w-72 lg:flex-none" value={opt.port} onchange={pickPort} aria-label="Serial port" title={opt.port}>
        <option value="">{ports.length ? 'Choose port' : 'No ports found'}</option>
        {#each ports as p}<option value={p.name} title={p.name}>{shortPort(p.name)} · {app.devices.find((d) => d.port === p.name)?.label ?? p.kind}</option>{/each}
      </select>
      <button class="btn" disabled={noPort} onclick={identify}><Icon name="chip" /> {busy === 'identify' ? 'Reading…' : 'Identify'}</button>
      {#if registered}<button class="btn" disabled={noPort || registered.active} onclick={connect}>{registered.active ? 'Active' : 'Make active'}</button>{/if}
    </div>
  </div>
</section>

<div class="grid gap-6 xl:grid-cols-2">
  <section class="card flex flex-col">
    <div class="card-title"><Icon name="bolt" /> Install firmware</div>
    <div class="mb-6 grid gap-3 sm:grid-cols-2">
      <button type="button" class="choice {firmware === 'espcrypt lite' ? 'choice-on' : ''}" onclick={() => (firmware = 'espcrypt lite')} aria-pressed={firmware === 'espcrypt lite'}>
        <div class="flex items-center justify-between gap-2"><span class="text-sm font-semibold text-white">espcrypt lite</span><span class="badge badge-muted">C3 · C6</span></div>
        <p class="mt-1.5 text-xs leading-relaxed text-neutral-400">Vault and SSH keys. No button needed.</p>
      </button>
      <button type="button" class="choice {firmware === 'espcrypt' ? 'choice-on' : ''}" onclick={() => (firmware = 'espcrypt')} aria-pressed={firmware === 'espcrypt'}>
        <div class="flex items-center justify-between gap-2"><span class="text-sm font-semibold text-white">espcrypt</span><span class="badge badge-muted">S3</span></div>
        <p class="mt-1.5 text-xs leading-relaxed text-neutral-400">Vault, SSH keys, passkeys and security-key features.</p>
      </button>
    </div>
    {#if firmware === 'espcrypt'}
      <label class="check mb-6"><input type="checkbox" class="shrink-0" bind:checked={passkeyTouch} /> <span>Require a BOOT button press for every passkey sign-in <span class="text-neutral-500">(turn off for boards without a reachable button; changeable later on the Passkeys page)</span></span></label>
    {/if}
    <div class="mb-6 overflow-hidden rounded-md border border-line">
      {#if customFactory}
        <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[13px]"><span class="truncate" title={customFactory}><span class="text-neutral-500">Custom image</span> <span class="ml-1 text-neutral-100">{fileName(customFactory)}</span></span><button class="btn btn-sm btn-ghost" onclick={() => (customFactory = '')}>Use latest</button></div>
      {:else if fwBundles.length}
        <div class="border-b border-line bg-white/[0.02] px-4 py-2 text-[11px] font-semibold tracking-[0.06em] text-neutral-500 uppercase">Latest {fwName} release</div>
        {#each fwBundles as b}
          <div class="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5 text-[13px] last:border-0 {chipBundle === b ? 'bg-violet-500/[0.06]' : ''}">
            <span class={chipBundle === b ? 'font-medium text-violet-200' : 'text-neutral-200'}>{b.chip}</span>
            <span class="flex items-center gap-2">{#if !b.bootable}<span class="badge badge-err" title="This release image has no ESP-IDF app descriptor; the bootloader would refuse it">not bootable</span>{/if}<span class="font-mono text-xs text-neutral-500">{releaseName(b) || 'latest'}</span></span>
          </div>
        {/each}
      {:else if !releasesLoaded}
        <div class="px-4 py-3 text-[13px] text-neutral-400">Checking the latest release…</div>
      {:else}
        <div class="px-4 py-3 text-[13px] text-amber-300">The firmware could not be downloaded. Connect to the internet once, or choose an image under Advanced.</div>
      {/if}
    </div>
    <p class="hint mb-6">A board runs one firmware at a time; switching erases it. The factory image comes from the espcrypt/firmware release and the chip type is detected automatically. No eFuses are programmed, so the board stays reflashable.</p>
    <div class="mt-auto space-y-3">
      {#if passkeyBlocked}<div class="callout callout-warn">espcrypt includes passkeys and needs an ESP32-S3. Choose espcrypt lite for this {chip.chip}.</div>
      {:else if chip && !chipBundle && !customFactory}<div class="callout callout-warn">No {fwName} build is available for {chip.chip}.</div>
      {:else if !installable && fwBundles.length}<div class="callout callout-warn">The latest {fwName} release{chip ? ` for ${chip.chip}` : ''} cannot boot (no ESP-IDF app descriptor), so it is not installed. Wait for a fixed release or choose an image under Advanced.</div>{/if}
      {#if factoryBlocked}<div class="callout border-rose-500/30 bg-rose-500/[0.07] text-rose-100">This chip has hardware Secure Boot or flash encryption enabled (or its state could not be read), so it cannot be erased and reflashed here.</div>{/if}
      {#if registered}<div class="callout callout-warn">{shortPort(opt.port)} already runs espcrypt firmware. Installing erases its stored data{firmware === activeFirmware ? '; use Update to keep it' : ''}.</div>
      {:else if selected?.passkey && !selected?.vault}<div class="callout callout-warn">{shortPort(opt.port)} runs legacy security-key firmware. Installing erases its passkeys; the app restarts it into flash mode first.</div>{/if}
      <button class="btn btn-primary w-full" disabled={noPort || factoryBlocked || passkeyBlocked || !installable} onclick={flashFactory}><Icon name="bolt" /> {busy === 'factory' ? 'Installing…' : `Install ${fwName}${opt.port ? ' on ' + shortPort(opt.port) : ''}`}</button>
    </div>
  </section>

  <section class="card flex flex-col">
    <div class="card-title"><Icon name="upload" /> Update {activeFirmware}</div>
    <p class="hint mb-6">Updates the active espcrypt to the latest signed image from the espcrypt/firmware release. Keyfiles, SSH keys and the passphrase are kept; open vaults are locked first.</p>
    <div class="mb-6 overflow-hidden rounded-md border border-line text-[13px]">
      {#if !activeDevice}
        <div class="px-4 py-3 text-neutral-400">Connect a board that runs espcrypt firmware and make it active.</div>
      {:else if customOta}
        <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3"><span class="truncate" title={customOta}><span class="text-neutral-500">Custom update</span> <span class="ml-1 text-neutral-100">{fileName(customOta)}</span></span><button class="btn btn-sm btn-ghost" onclick={() => (customOta = '')}>Use latest</button></div>
      {:else}
        <div class="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5"><span class="shrink-0 text-neutral-500">Installed</span><span class="truncate font-mono text-xs text-neutral-300">{activeDevice.label}{st.firmwareVersion ? ` · ${st.firmwareVersion}` : ''}{st.firmwareBuilt ? ` · ${st.firmwareBuilt}` : ''}</span></div>
        <div class="flex items-center justify-between gap-3 px-4 py-2.5"><span class="shrink-0 text-neutral-500">Available</span>{#if !releasesLoaded}<span class="text-xs text-neutral-500">Checking…</span>{:else if activeBundle && !activeBundle.bootable}<span class="badge badge-err">{releaseName(activeBundle)} cannot boot · not offered</span>{:else if activeBundle}<span class="truncate font-mono text-xs text-violet-200">{describe(activeBundle)}</span>{:else}<span class="text-xs text-amber-300">No update for {activeDevice.chip}</span>{/if}</div>
      {/if}
    </div>
    <div class="mt-auto">
      <button class="btn btn-primary w-full" disabled={!st.connected || !!busy || !updatable} onclick={updateFirmware}><Icon name="upload" /> {busy === 'ota' ? 'Updating…' : 'Update firmware'}</button>
    </div>
  </section>
</div>

<details class="card mt-6" bind:open={showAdvanced}>
  <summary class="flex cursor-pointer items-center gap-2.5 text-[15px] font-semibold text-neutral-100"><Icon name="shield" class="h-4 w-4 text-violet-400" /> Advanced <span class="ml-auto text-xs font-normal text-neutral-500">{showAdvanced ? 'Hide' : 'Custom images, reset method'}</span></summary>
  <div class="mt-6 grid gap-6 md:grid-cols-2">
    <div>
      <div class="label">Custom factory image (*.bin)</div>
      <button class="btn btn-sm" onclick={() => chooseFirmware('factory')}>Choose file…</button>
    </div>
    <div>
      <div class="label">Custom signed update (*.bin)</div>
      <button class="btn btn-sm" onclick={() => chooseFirmware('ota')}>Choose file…</button>
    </div>
    <div>
      <label class="label" for="reset">Bootloader reset method</label>
      <select id="reset" class="input input-sm w-64" bind:value={opt.reset}>
        <option value="auto">Automatic</option><option value="usbjtag">Native USB</option><option value="classic">USB-UART DTR/RTS</option><option value="manual">Already in download mode</option>
      </select>
    </div>
    {#if !registered && selected}
      <div>
        <div class="label">Register this port by hand</div>
        <button class="btn btn-sm" disabled={noPort} onclick={connect}>Register board</button>
      </div>
    {/if}
  </div>
  <ul class="mt-6 list-disc space-y-1.5 pl-5 text-xs text-neutral-400">
    <li>No eFuses are programmed, and hardware Secure Boot and flash encryption stay off, so every board remains reflashable through ROM download mode. After every ROM action the board is restarted into its firmware, also on boards without a reachable button.</li>
    <li>Updates are signed with an RSA-3072 key; the board refuses updates with another signature. A full install works regardless, but erases the board.</li>
  </ul>
</details>
