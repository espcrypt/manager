<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, toast, refreshStatus, selectBoardByPort, shortPort, firmwareName, transportLabel } from '../../lib/store.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Row from '../../lib/ui/Row.svelte'
  import Disclosure from '../../lib/ui/Disclosure.svelte'
  import { remember, remembered } from '../../lib/resource.svelte.js'
  import { tr } from '../../lib/i18n.js'
  let { back } = $props()
  import Toggle from '../../lib/ui/Toggle.svelte'

  let ports = $state([])
  let opt = $state({ port: '', reset: 'auto', baud: 460800 })
  let chip = $state(null)
  let busy = $state('')
  let releases = $state(remembered('releases') ?? [])
  let releasesLoaded = $state(!!remembered('releases'))
  let customFactory = $state('')
  let customOta = $state('')
  let showAdvanced = $state(false)
  let firmware = $state('espcrypt lite')
  let manualFirmware = $state(false)
  let passkeyTouch = $state(true)

  let st = $derived(app.status)
  let selected = $derived(ports.find((p) => p.name === opt.port))
  let noPort = $derived(!opt.port || !!busy)
  // How the board keeps its secrets (firmware 0.1.52 on).
  let sealed = $derived(!!st.chipKey && st.chipKey !== 'absent')
  const chipKeyText = {
    on: 'Data sealed with its chip',
    partial: 'Some data is not sealed with its chip yet',
    fault: 'Its chip key cannot be used: nothing sealed is read or replaced',
    unknown: 'Chip key state unknown',
  }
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
    Go.ListFirmwareReleases().then((b) => (releases = remember('releases', b ?? []))).catch(() => {}).finally(() => (releasesLoaded = true))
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
      toast(`Chosen: ${fileName(path)}`)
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
    const erases = registered
      ? `${shortPort(opt.port)} is an espvault (${registered.label}). Its stored data and passphrase are erased for good.`
      : selected?.passkey
        ? `${shortPort(opt.port)} runs legacy security-key firmware. Its passkeys and PIN are erased for good; sites that use them will no longer accept this key.`
        : 'Everything on the board is erased.'
    const role = firmware === 'espcrypt'
      ? 'Afterwards the board is an espvault running espcrypt: vaults, SSH keys, slots and passkeys.'
      : 'Afterwards the board is an espvault running espcrypt lite: vaults, SSH keys and slots.'
    const confirmed = await ask({ title: `Install ${firmware} on ${shortPort(opt.port)}`, danger: true, confirmText: 'Erase and install',
      message: `${what} is installed on the ESP32 on ${shortPort(opt.port)}. ${erases} ${role} No eFuses are programmed.` })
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

  // Secure boot wizard (ESP32-S3 and C3): the board does both
  // steps itself after its own checks and a BOOT press, then restarts.
  const hardenChips = ['ESP32-S3', 'ESP32-C3']
  let harden = $state(null)
  let hardenFor = ''
  async function loadHarden() {
    if (!activeDevice || !hardenChips.includes(activeDevice.chip)) { harden = null; return }
    harden = await Go.HardenState().catch((e) => ({ step: 'error', reason: String(e?.message ?? e) }))
  }
  $effect(() => {
    const key = activeDevice ? `${activeDevice.id}|${st.pin?.verified}|${st.firmwareVersion}|${st.secureBoot}|${st.chipKey}` : ''
    if (key !== hardenFor && !busy) { hardenFor = key; loadHarden() }
  })
  const hardenText = {
    chipkey: 'Step 1 of 2: the chip key. A random secret is burned into the chip; from then on its data is sealed with it and opens on this chip only.',
    secureboot: 'Step 2 of 2: secure boot. From then on the chip only starts firmware signed by espcrypt.',
    done: 'Chip key and secure boot are on.',
  }
  async function hardenStep() {
    const step = harden?.step
    const chipKey = step === 'chipkey'
    if (!(await ask({
      title: chipKey ? 'Turn on the chip key' : 'Turn on secure boot',
      danger: true,
      board: 'after',
      confirmText: 'Turn on',
      message: (chipKey
        ? 'This is permanent: the eFuses of this chip can never be changed back. Its data stays, but is sealed with the chip: a backup restores on any espvault, the raw flash only on this one. '
        : 'This is permanent: this chip will only ever start firmware signed by espcrypt. Updates and a reset from this app keep working. ')
        + 'Make sure you have a recent backup. After you confirm, press BOOT on the board, then hold BOOT for 2 seconds (within 30 seconds; older firmware wants one press). It restarts; leave it plugged in until the app sees it again.',
    }))) return
    await withBusy('harden', () => (chipKey ? Go.EnableChipKey() : Go.EnableSecureBoot()),
      chipKey ? 'Chip key on; the data is sealed with the chip' : 'Secure boot is on')
    await refreshStatus()
    await loadHarden()
  }

  // A reset for the next owner: the board erases itself, so it also works with
  // secure boot on and without the passphrase.
  async function resetBoard() {
    const { id, label } = activeDevice
    if (!(await ask({ title: `Reset ${label}?`, danger: true, confirmText: 'Erase everything',
      message: 'Everything on this espvault is erased for good: keyfiles, SSH keys, passwords, codes, passkeys, Wi-Fi and the passphrase. A vault whose keyfile is only on this espvault can never be opened again. Backups on this computer stay.\n\nAfter you confirm, press BOOT on the board, then hold BOOT for 5 seconds.',
    }))) return
    if (await withBusy('reset', () => Go.ResetEspvault(id), 'Everything is erased: this espvault is as good as new')) { chip = null; app.setupDone = false }
    await refreshStatus()
  }

  const portLabel = (p) => {
    const d = app.devices.find((x) => x.port === p.name)
    return `${shortPort(p.name)} · ${d ? `espvault ${d.chip}` : p.passkey && !p.vault ? 'security key' : p.likely ? 'ESP32 board' : p.kind}`
  }
</script>

<Screen title="Firmware" {back} busy={!!busy}>
  {#if activeDevice}
    <h2 class="head">Your espvault</h2>
    <div class="group">
      <div class="space-y-2 px-4 py-3.5">
        <div>
          <div class="title">{activeFirmware} {st.firmwareVersion || ''}</div>
          <div class="sub">
            {#if customOta}{fileName(customOta)}
            {:else if !releasesLoaded}Checking for updates…
            {:else if newer}{activeBundle.version} is available
            {:else if activeBundle?.bootable}Up to date
            {:else}No release for {activeDevice.chip}{/if}
          </div>
        </div>
        <button type="button" class="btn btn-wide {newer || customOta ? 'btn-primary' : ''}" disabled={!st.connected || !!busy || !updatable || overAir} onclick={updateFirmware}>
          {#if busy === 'ota'}<Spinner class="h-3.5 w-3.5" /> Updating…{:else}{customOta ? 'Install file' : newer ? `Update to ${activeBundle.version}` : 'Reinstall'}{/if}
        </button>
        <p class="text-[12.5px] {overAir ? 'text-warn' : 'text-mute'}">{overAir ? 'Plug it in by USB to update.' : 'Everything on it is kept.'}</p>
        {#if sealed || st.secureBoot}
          <p class="text-[12.5px] {st.chipKey === 'fault' || st.chipKey === 'partial' ? 'text-warn' : 'text-mute'}">
            {[sealed ? chipKeyText[st.chipKey] ?? st.chipKey : '', st.secureBoot ? 'secure boot on' : 'secure boot off', st.jtagDisabled ? 'JTAG off' : ''].filter(Boolean).join(' · ')}{st.chipKeyNote ? ` (${tr(st.chipKeyNote)})` : ''}
          </p>
          {#if sealed}<p class="text-[12.5px] text-mute">Backups and syncs of its vault data need it unlocked. It only takes signed updates from this app, never older firmware.</p>{/if}
        {/if}
      </div>
    </div>
  {/if}

  {#if harden && hardenChips.includes(activeDevice?.chip)}
    <h2 class="head">Secure boot</h2>
    <div class="group">
      <div class="space-y-2 px-4 py-3.5">
        <p class="text-[12px] {harden.step?.startsWith('blocked') || harden.step === 'error' ? 'text-warn' : 'text-mute'}">
          {#if harden.step?.startsWith('blocked')}{harden.step.endsWith('chipkey') ? 'The chip key' : 'Secure boot'} cannot be turned on: {tr(harden.reason)}{:else}{hardenText[harden.step] ?? tr(harden.reason) ?? ''}{/if}
        </p>
        {#if harden.step === 'chipkey' || harden.step === 'secureboot'}
          <button type="button" class="btn btn-wide btn-danger" disabled={!!busy || overAir} onclick={hardenStep}>
            {#if busy === 'harden'}<Spinner class="h-3.5 w-3.5" /> Confirm on the board…{:else}{harden.step === 'chipkey' ? 'Turn on chip key' : 'Turn on secure boot'}{/if}
          </button>
          {#if busy === 'harden'}<p class="text-[12.5px] text-mute">The board restarts after BOOT; it reconnects by itself. Do not unplug it.</p>{/if}
        {:else if harden.step === 'update'}
          <p class="text-[12.5px] text-mute">Update the firmware above, then come back here.</p>
        {/if}
      </div>
    </div>
  {/if}

  {#if activeDevice || busy === 'reset'}
    <h2 class="head">Factory reset</h2>
    <div class="group">
      <div class="space-y-2 px-4 py-3.5">
        <p class="text-[12.5px] text-mute">Erases everything on this espvault, for its next owner or when the passphrase is lost. The firmware stays.{st.secureBoot ? ' Secure boot stays on too: it is burned into the chip for good. The next owner does not notice it.' : ''}</p>
        <button type="button" class="btn btn-wide btn-danger" disabled={!st.connected || !!busy || overAir || !st.factoryReset} onclick={resetBoard}>
          {#if busy === 'reset'}<Spinner class="h-3.5 w-3.5" /> Erasing…{:else}Reset this espvault{/if}
        </button>
        {#if busy === 'reset'}<p class="text-[12.5px] text-mute">Press BOOT on the board, then hold BOOT for 5 seconds. It restarts and erases itself, which can take two minutes. Do not unplug it.</p>
        {:else if overAir}<p class="text-[12.5px] text-warn">Plug it in by USB to reset it.</p>
        {:else if st.connected && !st.factoryReset}<p class="text-[12.5px] text-mute">Update the firmware above first.</p>{/if}
      </div>
    </div>
  {/if}

  <h2 class="head">Set up a board (erases it)</h2>
  <div class="card mx-6 mt-1 space-y-3 p-4">
    <div class="flex gap-1.5">
      <select class="input" value={opt.port} onchange={pickPort} aria-label="Board">
        <option value="">{ports.length ? 'Choose a board' : 'Plug a board in by USB'}</option>
        {#each ports as p}<option value={p.name}>{portLabel(p)}</option>{/each}
      </select>
      <button type="button" class="btn" disabled={noPort} onclick={identify}>{#if busy === 'identify'}<Spinner class="h-3.5 w-3.5" />{/if}Identify</button>
    </div>
    {#if chip}<p class="hint">{chip.chip} · {chip.flashMb} MB flash</p>{/if}
    <div class="seg">
      <button type="button" aria-pressed={firmware === 'espcrypt lite'} onclick={() => chooseFirmware('espcrypt lite')}>Lite · C3, C6</button>
      <button type="button" aria-pressed={firmware === 'espcrypt'} onclick={() => chooseFirmware('espcrypt')}>Full · S3</button>
    </div>
    <p class="hint">{firmware === 'espcrypt' ? 'Everything, plus passkeys and typing codes with BOOT.' : 'Vaults, SSH and static keys; codes are copied from the app.'}</p>
    {#if firmware === 'espcrypt'}<label class="check"><input type="checkbox" bind:checked={passkeyTouch} /> BOOT press for every passkey sign-in</label>{/if}

    {#if passkeyBlocked}<p class="text-[12px] text-warn">This board is an {boardChip}: choose Lite.</p>
    {:else if boardChip && !chipBundle && !customFactory && releasesLoaded}<p class="text-[12px] text-warn">There is no build for {boardChip}.</p>
    {:else if !installable && releasesLoaded}<p class="text-[12px] text-warn">No firmware downloaded yet. Connect to the internet or choose a file below.</p>{/if}
    {#if chip?.blocked}<p class="text-[12px] text-bad">{tr(chip.blocked)}</p>
    {:else if chip?.secureBoot}<p class="text-[12px] text-mute">Secure boot is on and stays on. Everything else is erased. Afterwards, unplug the board and plug it in again.</p>{/if}
    {#if registered}<p class="text-[12px] text-warn">This board is an espvault. Everything on it is erased.</p>{/if}

    <button type="button" class="btn btn-wide {registered ? 'btn-danger' : 'btn-primary'}" disabled={noPort || !!chip?.blocked || passkeyBlocked || !installable} onclick={flashFactory}>
      {#if busy === 'factory'}<Spinner class="h-3.5 w-3.5" /> Installing…{:else}{registered ? 'Erase and install' : 'Install'}{/if}
    </button>
    <Disclosure label="Advanced options" bind:open={showAdvanced} />
  </div>
  {#if showAdvanced}
    <div class="group mt-2">
      <Row title="Factory image" sub={customFactory ? fileName(customFactory) : 'Latest release'} onclick={() => pickFile('factory')} />
      {#if customFactory}<Row title="Use the latest release again" onclick={() => (customFactory = '')} />{/if}
      <Row title="Update image" sub={customOta ? fileName(customOta) : 'Latest release'} onclick={() => pickFile('ota')} />
      {#if customOta}<Row title="Use the latest update again" onclick={() => (customOta = '')} />{/if}
      <div class="px-3 py-2"><label class="field"><span>Bootloader reset</span><select class="input" bind:value={opt.reset}><option value="auto">Automatic</option><option value="usbjtag">Native USB</option><option value="classic">USB-UART</option><option value="manual">Already in download mode</option></select></label></div>
      {#if selected && (!registered || !registered.active)}<Row title={registered ? 'Make this espvault active' : 'Connect this board'} onclick={connect} />{/if}
    </div>
  {/if}
</Screen>
