<script>
  import Empty from '../lib/ui/Empty.svelte'
  import { onMount, untrack } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, choose, boardState, askUnlock, toast, fmtBytes, fmtAgo, go } from '../lib/store.svelte.js'
  import { remote as serverVaults, listServers, within } from '../lib/serverVaults.svelte.js'
  import { openMachine, openMachineFile, otherBoards, chooseBoard } from '../lib/vaults.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Brand from '../lib/ui/Brand.svelte'
  import { BRANDS } from '../lib/brands.js'
  const osSlug = (m) => (m.os === 'windows' ? 'windows' : m.distro === 'mint' ? 'linuxmint' : m.distro === 'arch' ? 'archlinux' : m.distro === 'kali' ? 'kalilinux' : m.distro === 'alpine' ? 'alpinelinux' : BRANDS[m.distro] ? m.distro : m.os === 'linux' ? 'linux' : m.os === 'macos' ? 'apple' : '')
  import Live from '../lib/ui/Live.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Menu from '../lib/ui/Menu.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Locked from '../lib/ui/Locked.svelte'
  import SshChoice from '../lib/ui/SshChoice.svelte'
  import Password from '../lib/ui/Password.svelte'

  let phase = $derived(boardState())
  let ov = $state(null)
  let creating = $state(false)
  let busy = $state('')
  let editing = $state(null)
  let usbList = $state(null)
  let preparing = $state('')
  async function prepareUSB(d) {
    preparing = d.id
    const msg = await run(() => Go.PrepareUSBDevice(d.id))
    preparing = ''
    if (typeof msg === 'string' && msg) toast(msg)
    loadUSB()
  }
  async function loadUSB() {
    usbList = null
    usbList = (await Go.ListUSBDevices().catch(() => [])) ?? []
  }
  const blank = () => ({ name: '', os: 'linux', distro: 'ubuntu', iso: '', auto: false, win11: false, bypass: false, storage: 'any', cipher: 'fast', folder: '', place: '', user: '', password: '', ssh: 'key', desktop: false, diskGb: 40, memoryMb: 4096, cpus: 2, network: 'nat', bridge: '', gpu: 'virtio', pci: [], arch: '' })
  let form = $state(blank())

  let servers = $state([])
  let remote = $state([])
  let remoteErr = $state({})
  let remoteLoaded = $state(false)
  let shownFor = ''
  async function loadRemote() {
    const mine = shownFor
    const list = await listServers().catch(() => [])
    if (mine !== shownFor) return
    servers = list
    const got = await Promise.all(list.map((sv) => within(Go.ServerMachines(sv.id), 30000, 'the server takes too long to answer').then((l) => { delete remoteErr[sv.id]; return l ?? [] }).catch((e) => { remoteErr[sv.id] = String(e?.message ?? e).replace(/^SERVER_[A-Z_]+: /, ''); return remote.filter((m) => m.server === sv.id) })))
    if (mine !== shownFor) return
    remote = got.flat()
    remoteLoaded = true
  }
  let remoteTimer = 0
  async function load() {
    ov = await Go.VMOverview().catch(() => null)
    if (ov && !form.arch) form.arch = ov.qemu.hostArch
    if (Date.now() - remoteTimer > 12000) { remoteTimer = Date.now(); loadRemote() }
  }
  const reload = () => { remoteTimer = 0; return load() }
  let here = $derived((ov?.machines ?? []).filter((m) => m.own))
  let others = $derived(otherBoards((ov?.machines ?? []).filter((m) => !m.own), (m) => m.running))
  let all = $derived([...here, ...remote])
  onMount(() => {
    load()
    const off = EventsOn('vms:changed', reload)
    const t = setInterval(load, 4000)
    return () => { off(); clearInterval(t) }
  })

  $effect(() => {
    const path = app.machineRequest
    if (!path) return
    app.machineRequest = null
    openMachine(path).then(load)
  })
  async function openFile() { await openMachineFile(); load() }
  async function makePortable(m) {
    busy = m.id
    const ok = await run(() => Go.MakeMachinePortable(m.id))
    busy = ''
    if (ok) toast(`${m.name} now works on every computer. Its old drive stays in Vaults until you delete it.`)
    load()
  }
  const fileName = (p) => (p ?? '').split(/[\\/]/).pop()

  let distro = $derived(ov?.distros.find((d) => d.id === form.distro))
  let autoOK = $derived(form.os === 'linux' && !!distro?.auto && !form.iso)
  let archs = $derived(ov?.qemu.arches ?? [])
  let freeHere = $state(null)
  let free = $derived(freeHere ?? ov?.freeGb ?? -1)
  let place = $derived(servers.find((x) => x.id === form.place))
  let maxDisk = $derived(form.place ? (place?.free > 0 ? Math.max(8, Math.min(4096, Math.floor((place.free / 1024 ** 3 - 2) / 4) * 4)) : 512) : free >= 0 ? Math.max(8, Math.min(4096, Math.floor((free - 2) / 1.07 / 4) * 4)) : 512)
  async function pickFolder() {
    const f = await run(() => Go.ChooseDriveFolder())
    if (typeof f === 'string') { form.folder = f; freeHere = await Go.FreeSpaceGB(f) }
  }
  function defaultFolder() { form.folder = ''; freeHere = null }
  $effect(() => { if (form.diskGb > maxDisk) form.diskGb = maxDisk })
  let maxMem = $derived(ov?.memoryMb > 0 ? Math.max(2, Math.floor(ov.memoryMb / 1024)) : 64)
  let gpus = $derived((ov?.pci ?? []).filter((d) => d.class === 'GPU' || d.class === 'Audio'))
  let ready = $derived(phase === 'unlocked')
  // The machines on servers are known once the espvault is unlocked.
  let board = $derived(ready ? app.status.serial : '')
  $effect(() => {
    const now = board
    if (!now) return
    untrack(() => {
      if (now !== shownFor) {
        shownFor = now
        servers = []
        remote = []
        remoteErr = {}
        form.place = ''
      }
      remoteLoaded = false
      reload()
    })
  })
  const fill = (v, min, max) => `--fill: ${max > min ? Math.max(0, Math.min(100, ((v - min) / (max - min)) * 100)) : 0}%`
  const gb = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`

  $effect(() => { if (!autoOK) form.auto = false })
  $effect(() => { if (form.os !== 'windows') { form.win11 = false; form.bypass = false } })
  $effect(() => { if (form.os !== 'linux' && form.gpu === 'virtio') form.gpu = 'std' })
  let looks11 = $derived(form.os === 'windows' && /win(dows)?[ _.-]?11|w11/i.test(form.iso))
  $effect(() => { if (looks11 && !form.win11) { form.win11 = true; form.bypass = true } })
  const fsLocal = $derived(ov?.hostOs === 'darwin' ? 'macOS Extended (Mac)' : ov?.hostOs === 'windows' ? 'NTFS (Windows)' : 'ext4 (Linux)')
  $effect(() => { if (form.os !== 'linux') { form.distro = ''; form.auto = false } else if (!form.distro && !form.iso) form.distro = 'ubuntu' })

  // The chosen Linux must exist for the chosen processor type.
  $effect(() => {
    const list = (ov?.distros ?? []).filter((d) => d.arches.includes(form.arch || ov.qemu.hostArch))
    if (form.os === 'linux' && form.distro && list.length && !list.some((d) => d.id === form.distro)) form.distro = list[0].id
  })

  const emulated = (m) => (m.notes ?? []).some((n) => n.includes('emulated'))
  const isoArch = (p) => { const n = p.split(/[\\/]/).pop().toLowerCase(); return /arm64|aarch64/.test(n) ? 'aarch64' : /x64|amd64|x86[_-]64|64-?bit/.test(n) ? 'x86_64' : '' }
  async function pickISO() {
    const f = await run(() => Go.ChooseISO())
    if (typeof f !== 'string') return
    form.iso = f
    const a = isoArch(f)
    if (a && archs.includes(a)) form.arch = a
  }
  // The name used when none is typed: the system and processor type, made
  // unique among the machines that exist.
  let autoName = $derived.by(() => {
    const os = form.os === 'linux' ? (distro?.name ?? 'Linux') : form.os === 'windows' ? 'Windows' : form.os === 'macos' ? 'macOS' : 'Machine'
    const base = `${os} ${form.arch || ov?.qemu.hostArch || ''}`.trim()
    const taken = new Set((all ?? []).map((x) => x.name.toLowerCase()))
    let name = base
    for (let i = 2; taken.has(name.toLowerCase()); i++) name = `${base} ${i}`
    return name
  })
  async function create(e) {
    e.preventDefault()
    busy = 'create'
    const body = { ...$state.snapshot(form), pci: form.gpu === 'passthrough' ? [...form.pci] : [] }
    body.name = body.name.trim() || autoName
    const ok = body.place
      ? await run(() => Go.CreateServerMachine(body.place, body), 'Machine ready on the server')
      : await run(() => Go.CreateMachine(body), 'Machine ready')
    busy = ''
    if (ok) { creating = false; form = blank(); form.arch = ov?.qemu.hostArch ?? ''; reload() }
  }
  // Machines on a server made by an older version: the server could tamper with
  // the layout of their disk.
  async function upgrade(m) {
    if (!(await ask({ title: `${m.name} needs a safer disk first`, confirmText: 'Make it safer',
      message: `This machine was made by an older version. Its files were encrypted, but not the table of contents of its disk, so a hacked server could change that. The disk is copied to a new one that is encrypted completely, checked, and then the old one is deleted. This happens once and can take a while; it needs free space on ${m.serverName} for a second copy.` }))) return false
    busy = m.id
    const ok = await run(() => Go.UpgradeServerMachine(m.server, m.id).then(() => true), `${m.name} has its safer disk`)
    busy = ''
    reload()
    return ok
  }
  // The vaults a machine can be allowed to use, by the key it is saved with.
  let localVaults = $state([])
  let shareable = $derived.by(() => {
    const drives = new Set(all.map((m) => m.vaultId).filter(Boolean))
    return [...localVaults.filter((v) => !v.server && !drives.has(v.id)).map((v) => ({ key: v.id, name: v.name, where: 'this computer' })),
      ...serverVaults.servers.flatMap((s) => (s.items ?? []).map((c) => ({ key: `${s.id}/${c.id}`, name: c.name, where: s.name })))]
  })
  $effect(() => { if (editing) Go.ListVaults().then((l) => (localVaults = l ?? [])).catch(() => {}) })
  const sshItem = (m) => (m.os !== 'linux' || m.network !== 'nat' || m.error || (m.auto && !m.seeded) ? []
    : [{ icon: 'terminal', label: m.sshCommand ? 'Change SSH' : 'Set up SSH', run: () => (app.sheet = { type: 'machine-ssh', machine: $state.snapshot(m), done: reload }) }])
  async function start(m, take = false) {
    if (take && !(await ask({ title: `Take ${m.name} over from ${m.owner?.pc}?`, danger: true, confirmText: 'Take over',
      message: `Only do this when ${m.owner?.pc} crashed, lost its network or is off. If it still runs there, it stops at once and what it did not write to the disk yet is lost. Last heard from it ${fmtAgo(Math.floor(Date.now() / 1000) - (m.owner?.quiet ?? 0))}.` }))) return
    if (m.server && !(m.layout >= 2) && !(await upgrade(m))) return
    busy = m.id
    await run(() => (m.server ? Go.StartServerMachine(m.server, m.id, take) : Go.StartMachine(m.id)))
    busy = ''
    reload()
  }
  async function stop(m, force) {
    await run(() => (m.server ? Go.StopServerMachine(m.id, force) : Go.StopMachine(m.id, force)), force ? 'Stopped' : m.setup ? 'Turning off' : 'Shutting down')
    reload()
  }
  async function moveToServer(m) {
    if (!servers.length) { toast('Add a server first'); go('servers'); return }
    const to = servers.length === 1 ? servers[0].id : await choose(`Which server for ${m.name}?`, servers.map((x) => [x.id, x.name]), '', 'Next')
    if (!to) return
    const how = await choose(`Put ${m.name} on ${servers.find((x) => x.id === to).name}`, [['move', 'Move it: only on the server afterwards'], ['copy', 'Copy it: also stays on this computer']],
      `Its disk (${m.diskGb} GB at most) is copied to the server, encrypted. It then runs on any computer with this espvault, on one at a time. Large disks take a while.`, 'Start')
    if (!how) return
    const keep = how === 'copy'
    busy = m.id
    await run(() => Go.MoveMachineToServer(m.id, to, keep), `${m.name} is on the server now`)
    busy = ''
    reload()
  }
  async function moveHome(m) {
    const how = await choose(`Bring ${m.name} to this computer`, [['move', 'Move it: only on this computer afterwards'], ['copy', `Copy it: also stays on ${m.serverName}`]], 'Its whole disk is downloaded and checked.', 'Choose folder…')
    if (!how) return
    const folder = await run(() => Go.ChooseDriveFolder())
    if (folder === undefined) return
    const keep = how === 'copy'
    busy = m.id
    await run(() => Go.MoveMachineToComputer(m.server, m.id, typeof folder === 'string' ? folder : '', 'any', keep), `${m.name} is on this computer now`)
    busy = ''
    reload()
  }
  let removing = $state(null)
  async function remove(m, removeDrive, force = false) {
    if (m.server) {
      busy = m.id
      const ok = await run(() => Go.DeleteServerMachine(m.server, m.id, force), `${m.name} is deleted`)
      busy = ''
      if (ok) removing = null
      return reload()
    }
    busy = m.id
    const left = await run(async () => (await Go.DeleteMachine(m.id, removeDrive)) || 'none')
    busy = ''
    if (left) {
      removing = null
      toast(!removeDrive ? (m.portable ? `Removed; ${fileName(m.file)} stays` : 'Removed; the drive stays in Vaults') : left === 'none' ? 'Deleted, with its drive and keyfile' : `${m.name} is deleted; ${left}`)
    }
    load()
  }
  async function saveEdit() {
    if (busy) return
    const vm = $state.snapshot(editing)
    vm.forwards = (vm._forwards ?? '').split(/\n/).map((x) => x.trim()).filter(Boolean)
    delete vm._forwards
    vm.threads = Number(vm.threads) || 0
    if (await run(() => (vm.server ? Go.UpdateServerMachine(vm.server, vm) : Go.UpdateMachine(vm)), 'Saved')) { editing = null; reload() }
  }
  async function installQemu() {
    busy = 'qemu'
    await run(() => Go.InstallQEMU(), 'QEMU installed')
    busy = ''
    load()
  }
</script>

<PageHead title="Virtual machines" sub="Whole computers inside espcrypt, each on its own encrypted drive">
  {#if ov?.qemu.installed && !creating && (ready || all.length)}<button type="button" class="btn" disabled={!ready || app.busy.machine} onclick={openFile}>{#if app.busy.machine}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="folder" />{/if} Open file</button><button type="button" class="btn btn-primary" disabled={!ready} onclick={() => (creating = true)}><Icon name="plus" /> New machine</button>{/if}
</PageHead>

<div class="page min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-8">
  {#if !ov}
    <Busy text="Looking for your machines…" rows={3} />
  {:else if !ov.qemu.installed}
    <section class="space-y-2.5 card p-4">
      <h2 class="font-semibold">One thing first: QEMU</h2>
      <p class="text-mute text-sm">QEMU is the free, open source program that runs the machines. It works on Mac, Windows and Linux.</p>
      {#if ov.hostOs !== 'linux'}<button type="button" class="btn btn-primary" disabled={!!busy} onclick={installQemu}>{#if busy === 'qemu'}<Spinner class="h-3.5 w-3.5" />{/if}Install QEMU</button>{/if}
      <button type="button" class="btn btn-cmd" onclick={() => run(() => Go.CopyText(ov.qemu.install), 'Copied')} title="Click to copy">{ov.qemu.install}</button>
    </section>
  {:else}
    {#if !ready}
      <Locked small={!!all.length} text={all.length ? 'Unlock it to start your machines.' : 'It holds the keyfiles of your machines.'} />
    {/if}

    {#if creating}
      <form class="space-y-3 card p-4" onsubmit={create}>
        <label class="field"><span>Name</span><input class="input" bind:value={form.name} placeholder={autoName} disabled={!!busy} /></label>

        <div class="field"><span>System</span>
          <div class="grid grid-cols-3 gap-2">
            {#each [['linux', 'Linux'], ['windows', 'Windows'], ['other', 'Other']] as [id, label]}
              <button type="button" class="btn {form.os === id ? 'btn-primary' : ''}" onclick={() => (form.os = id)}>{label}</button>
            {/each}
          </div>
        </div>

        {#if form.os === 'linux'}
          <div class="field"><span>Which Linux</span>
            <div class="grid grid-cols-2 gap-2">
              {#each ov.distros.filter((d) => d.arches.includes(form.arch || ov.qemu.hostArch)) as d (d.id)}
                <button type="button" class="rounded-lg border px-2.5 py-2 text-left {form.distro === d.id && !form.iso ? 'border-accent bg-accent/10' : 'border-line hover:bg-raised'}" onclick={() => { form.distro = d.id; form.iso = '' }}>
                  <span class="block text-[13px] font-medium">{d.name}</span><span class="block text-[11.5px] text-mute">{d.note}{d.auto ? ' · automatic' : ''}</span>
                </button>
              {/each}
            </div>
          </div>
        {/if}

        <div class="field"><span>{form.os === 'linux' ? 'Or your own ISO file' : 'ISO file (the installer)'}</span>
          <div class="flex items-center gap-2"><button type="button" class="btn" onclick={pickISO}><Icon name="file" /> Select ISO…</button><span class="hint min-w-0 flex-1 truncate">{form.iso || (form.os === 'linux' ? 'Not needed when you pick a Linux above' : 'Required')}</span>{#if form.iso}<button type="button" class="btn btn-icon" onclick={() => (form.iso = '')} aria-label="Remove"><Icon name="x" /></button>{/if}</div>
        </div>

        {#if form.os === 'windows'}
          <label class="flex items-start gap-2 well px-3 py-2 text-sm"><input type="checkbox" class="mt-0.5 accent-accent" bind:checked={form.win11} /><span><b>This is Windows 11</b>{#if looks11} <span class="text-ok">(detected)</span>{/if}</span></label>
          {#if form.win11}
            <label class="flex items-start gap-2 well px-3 py-2 text-sm"><input type="checkbox" class="mt-0.5 accent-accent" bind:checked={form.bypass} /><span><b>Skip the TPM and Secure Boot checks</b><br /><span class="text-mute">Windows 11 refuses to install without them. This turns those checks off, so setup just continues.</span></span></label>
          {/if}
        {/if}

        {#if autoOK}
          <label class="flex items-start gap-2 well px-3 py-2 text-sm"><input type="checkbox" class="mt-0.5 accent-accent" bind:checked={form.auto} /><span><b>Install automatically</b><br /><span class="text-mute">No installer to click through: the system sets itself up, with the user you choose.</span></span></label>
          {#if form.auto}
            <div class="grid grid-cols-2 gap-2"><label class="field"><span>User name</span><input class="input" bind:value={form.user} autocapitalize="off" /></label>{#if form.ssh !== 'open'}<label class="field"><span>Password</span><Password class="input" bind:value={form.password} autocomplete="new-password" /></label>{/if}</div>
            <SshChoice bind:value={form.ssh} account={form.user || 'Your account'} />
            <label class="flex items-center gap-2 text-sm"><input type="checkbox" class="accent-accent" bind:checked={form.desktop} /> With a desktop (takes a few more minutes the first time)</label>
          {/if}
        {/if}

        <div class="grid grid-cols-3 gap-2">
          <label class="field"><span>Processors: {form.cpus}</span><input type="range" style={fill(form.cpus, 1, ov.cpus)} min="1" max={ov.cpus} bind:value={form.cpus} /></label>
          <label class="field"><span>Memory: {gb(form.memoryMb)}</span><input type="range" style={fill(form.memoryMb, 1024, maxMem * 1024)} min="1024" max={maxMem * 1024} step="512" bind:value={form.memoryMb} /></label>
          <label class="field"><span>Drive: {form.diskGb} GB</span><input type="range" style={fill(form.diskGb, 8, maxDisk)} min="8" max={maxDisk} step="4" bind:value={form.diskGb} /></label>
        </div>

        <div class="grid grid-cols-2 gap-2">
          <label class="field"><span>Network</span>
            <select class="input" bind:value={form.network}>
              <option value="nat">Internet only (NAT)</option>
              {#if ov.qemu.canBridge}<option value="bridged">On my network (bridged)</option>{/if}
              <option value="hostonly">Only this computer</option>
              <option value="none">No network</option>
            </select>
          </label>
          <label class="field"><span>Graphics</span>
            <select class="input" bind:value={form.gpu}>
              <option value="std">Standard</option>
              <option value="virtio">Fast (virtio)</option><option value="vga">Compatible (VGA)</option>
              {#if ov.qemu.canGl}<option value="virtio-gl">Fast with 3D</option>{/if}
              <option value="passthrough" disabled={!ov.qemu.canPci}>Real graphics card (passthrough){ov.qemu.canPci ? '' : ' · Linux with IOMMU only'}</option>
              <option value="none">None (headless)</option>
            </select>
          </label>
        </div>
        {#if form.network === 'bridged'}<label class="field"><span>{ov.hostOs === 'darwin' ? 'Network interface' : 'Bridge'}</span><input class="input" bind:value={form.bridge} placeholder={ov.hostOs === 'darwin' ? 'en0' : 'br0'} /></label>{/if}
        {#if form.gpu === 'passthrough'}
          <div class="space-y-1 well p-2.5 text-sm">
            <p class="hint">Choose the card and its audio. They must use the vfio-pci driver and sit in their own IOMMU group.</p>
            {#each gpus as d (d.address)}<label class="flex items-center gap-2"><input type="checkbox" class="accent-accent" checked={form.pci.includes(d.address)} onchange={(e) => (form.pci = e.currentTarget.checked ? [...form.pci, d.address] : form.pci.filter((x) => x !== d.address))} /> <span class="font-mono text-[12px]">{d.address}</span> {d.class} {d.name} <span class="text-mute">({d.driver || 'no driver'})</span></label>{/each}
          </div>
        {/if}
        {#if form.iso && isoArch(form.iso) && isoArch(form.iso) !== form.arch}<p class="note note-warn">This ISO is for {isoArch(form.iso) === 'aarch64' ? 'ARM' : 'Intel/AMD'}, the machine is not. Change the processor type.</p>{/if}
        {#if archs.length > 1}
          <label class="field"><span>Processor type</span><select class="input" bind:value={form.arch}>{#each archs as a}<option value={a}>{a === ov.qemu.hostArch ? `${a} (this computer, fast)` : `${a} (emulated, slow)`}</option>{/each}</select></label>
          {#if form.arch && form.arch !== ov.qemu.hostArch}<p class="note note-warn">This computer has to imitate that processor, so everything is many times slower. Choose {ov.qemu.hostArch} unless you really need {form.arch}.</p>{/if}
        {/if}

        {#if servers.length}
          <label class="field"><span>Keep the disk on</span>
            <select class="input" bind:value={form.place}><option value="">This computer</option>{#each servers as x (x.id)}<option value={x.id}>Server {x.name}{remoteErr[x.id] ? ' (not reachable)' : ''}</option>{/each}</select>
          </label>
          {#if form.place}<p class="hint">The machine runs on this computer; only its disk lives on the server, encrypted here before it leaves. It runs on one computer at a time. Use a network cable for the best speed.</p>{/if}
        {/if}
        {#if !form.place}
        <div class="grid grid-cols-2 gap-2">
          <label class="field"><span>Use this machine on</span>
            <select class="input" bind:value={form.storage}><option value="any">This and other computers (exFAT)</option><option value="local">Only this computer ({fsLocal})</option></select>
          </label>
          <label class="field"><span>Drive encryption</span>
            <select class="input" bind:value={form.cipher}><option value="fast">AES-256 · fast (recommended)</option><option value="max">AES + Twofish + Serpent · strongest, slower</option></select>
          </label>
        </div>
        <div class="field"><span>Store the drive on</span>
          <div class="flex items-center gap-2"><button type="button" class="btn" onclick={pickFolder}><Icon name="folder" /> {form.folder ? 'Change…' : 'Another disk or folder…'}</button><span class="hint min-w-0 flex-1 truncate">{form.folder || 'This computer (default)'}</span>{#if form.folder}<button type="button" class="btn btn-icon" onclick={defaultFolder} aria-label="Default"><Icon name="x" /></button>{/if}</div>
        </div>
        {/if}
        <p class="hint">{form.place ? '' : free >= 0 ? `${free} GB free there: the drive takes its full size right away, so ${maxDisk} GB is the most you can choose.` : ''}</p>
        <p class="hint">{form.storage === 'local' ? `The drive uses ${fsLocal}: faster and with full file permissions, but only this kind of computer can open it.` : 'exFAT opens on Mac, Windows and Linux, so you can take the machine along.'} {form.cipher === 'fast' ? 'AES-256 in XTS mode runs on special hardware in your processor, so the machine does not slow down.' : 'Three ciphers in a row: more protection against a future break, but noticeably slower disk access.'}</p>
        <p class="hint">Disk and settings go into one encrypted .vm32 file with its keyfile on your espvault, so the machine only starts while your espvault is unlocked. Speed: {ov.qemu.accel === 'tcg' ? 'no hardware acceleration found, it will be slow' : ov.qemu.accel.toUpperCase() + ' hardware acceleration'}.</p>
        <div class="grid grid-cols-2 gap-2">
          <button type="button" class="btn" disabled={!!busy} onclick={() => (creating = false)}>Cancel</button>
          <button class="btn btn-primary" disabled={!!busy || !ready || (form.os !== 'linux' && !form.iso) || (form.auto && (!form.user || (form.ssh !== 'open' && !form.password)))}>{#if busy === 'create'}<Spinner class="h-3.5 w-3.5" />{/if}Create machine</button>
        </div>
      </form>
    {/if}

    {#each ready ? servers.filter((x) => remoteErr[x.id]) : [] as x (x.id)}<p class="note note-warn">Machines on {x.name} cannot be shown: {remoteErr[x.id]}</p>{/each}
    {#if ready && !all.length && !creating && !remoteLoaded}<Busy text="Looking on your servers…" rows={2} />
    {:else if ready && !all.length && !creating}
      <Empty icon="vm" title="No machines yet" text="Run Linux, Windows or anything else, safely locked away on an encrypted drive."><button type="button" class="btn btn-primary" disabled={!ready} onclick={() => (creating = true)}><Icon name="plus" /> Make your first machine</button><button type="button" class="btn" disabled={!ready || app.busy.machine} onclick={openFile}><Icon name="folder" /> Open a .vm32 file</button></Empty>
    {/if}

    {#each others as b (b.board)}
      <div class="note !mx-0 flex items-center gap-2"><span class="min-w-0 flex-1 truncate">{b.count} machine{b.count === 1 ? '' : 's'} of {b.board}{b.open.length ? ` · ${b.open.length} running` : ''}{b.device ? '' : ' · not connected'}</span>{#if b.device}<button type="button" class="btn h-7" onclick={() => chooseBoard(b.device)}>Choose</button>{/if}</div>
    {/each}

    {#each all as m ((m.server || '') + m.id)}
      {@const elsewhere = !!m.server && !!m.owner && !m.owner.mine && !m.here}
      <section class="space-y-3 card p-4">
        <div class="flex items-center gap-3">
          <span class="grid h-11 w-11 shrink-0 place-items-center rounded-lg {m.running ? 'bg-accent/15 text-accent' : 'bg-raised text-mute'}">{#if osSlug(m)}<Brand slug={osSlug(m)} class="h-5 w-5" />{:else}<Icon name="chip" class="h-5 w-5" />{/if}</span>
          <div class="min-w-0 flex-1"><p class="truncate text-[15px] font-semibold text-ink">{m.name}</p><p class="hint truncate">{((n) => n.charAt(0).toUpperCase() + n.slice(1))(m.distro || m.os)} · {m.cpus} CPU · {gb(m.memoryMb)} · {m.diskGb} GB · {m.server ? `on ${m.serverName}${m.running ? ' · running here' : elsewhere ? ` · in use on ${m.owner.pc || 'another computer'}` : ''}` : m.running ? 'running' : !m.exists ? 'file not found' : m.unlocked ? 'drive open' : 'locked'}</p></div>
          <span class="flex shrink-0 items-center gap-2">
          {#if m.setup}
            {#if !m.stalled}<Spinner class="h-4 w-4" />{/if}
            <button type="button" class="btn {m.stopping ? 'btn-danger' : ''}" title={m.stopping ? 'Cut the power now' : 'Turn the machine off. The next start begins its setup again'} onclick={() => stop(m, !!m.stopping)}><Icon name="power" /> {m.stopping ? 'Force stop' : 'Turn off'}</button>
          {:else if m.running}
            {#if m.screen && !m.setup}<button type="button" class="btn btn-primary" title="Show its screen in a window of its own" onclick={() => run(() => Go.OpenMachineScreen(m.id))}><Icon name="vm" /> Connect</button>{/if}
            <button type="button" class="btn" title="Shut down the machine first to edit it" disabled={m.stopping > 0 && m.stopping < 15} onclick={() => stop(m, false)}>{#if m.stopping > 0 && m.stopping < 15}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="power" />{/if} Shut down</button>
            <button type="button" class="btn btn-danger" title="Cut the power, like pulling the plug" onclick={() => stop(m, true)}>Force stop</button>
            {#if sshItem(m).length && !m.setup}<Menu items={sshItem(m)} />{/if}
          {:else}
            {#if elsewhere}<button type="button" class="btn" disabled={!!busy || !ready} onclick={() => start(m, true)}>{#if busy === m.id}<Spinner class="h-3.5 w-3.5" />{/if}Take over</button>
            {:else if m.error}<span class="hint">{m.error}</span>
            {:else if m.exists}<button type="button" class="btn btn-primary" disabled={!!busy || !ready || app.busy.machine} onclick={() => start(m)}>{#if busy === m.id}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="play" />{/if} Start</button>
            {:else}<button type="button" class="btn btn-primary" disabled={!!busy || !ready || app.busy.machine} onclick={openFile}><Icon name="search" /> Find file</button>{/if}
            <button type="button" class="btn" onclick={() => { editing = editing?.id === m.id ? null : { ...m, pci: [...(m.pci ?? [])], usb: [...(m.usb ?? [])], _forwards: (m.forwards ?? []).join('\n') }; if (editing) loadUSB() }}><Icon name="edit" /> Edit</button>
            <Menu items={[
              ...(m.exists && !elsewhere ? sshItem(m) : []),
              ...(m.server ? [{ icon: 'download', label: 'Bring to this computer', run: () => moveHome(m) }] : m.exists ? [{ icon: 'upload', label: 'Put on a server', run: () => moveToServer(m) }, { icon: 'file', label: 'Show file', run: () => run(() => Go.RevealVault(m.vaultId)) }] : []),
              ...(!busy ? [{ icon: 'trash', label: 'Delete…', danger: true, run: () => (removing = removing === m.id ? null : m.id) }] : []),
            ]} />
          {/if}
          </span>
        </div>
        {#if m.file && !m.server}
          <div class="flex items-center gap-2"><p class="hint min-w-0 flex-1 truncate" title={m.file}>{fileName(m.file)}{m.exists ? ` · ${fmtBytes(m.size)}` : ' was moved or its disk is not connected'}</p></div>
        {/if}
        {#if m.server}
          {#if m.running}<Live kind="machine" server={m.server} id={m.id} class="border-t border-line pt-2.5 box-content" />{/if}
        {:else if m.exists && m.storage === 'local' && !m.running}
          <div class="flex items-center gap-2 well px-3 py-2 text-sm"><span class="min-w-0 flex-1">This drive only opens on {ov.hostOs === 'darwin' ? 'a Mac' : ov.hostOs === 'windows' ? 'Windows' : 'Linux'}. Making it portable copies it to a new file, which needs about {Math.ceil(m.diskGb * 1.05 + 1)} GB.</span><button type="button" class="btn h-7" disabled={!!busy || !ready} onclick={() => makePortable(m)}>{#if busy === m.id}<Spinner class="h-3.5 w-3.5" />{/if}Make portable</button></div>
        {:else if m.exists && !m.portable && !m.running}<p class="hint">Start it once: then its disk and settings are together in one .vm32 file that opens on Mac, Windows and Linux.</p>{/if}
        {#each m.notes ?? [] as note}<p class="hint">On this computer: {note.charAt(0).toLowerCase() + note.slice(1)}.</p>{/each}
        {#if m.running && !m.setup && m.stopping >= 15}<p class="note note-warn">{m.name} does not shut down yet. Its system may be asking something on its screen, or be stuck. Force stop cuts the power; what is not saved is lost.</p>{/if}
        {#if m.setup && m.stalled && !m.stopping}<p class="note note-warn">{m.stalled}</p>
        {:else if m.setup}<div class="well px-3 py-2 text-sm"><p class="font-medium">{m.stopping ? 'Turning off' : `Setting up ${m.distro || 'the system'}${m.desktop ? ' with its desktop' : ''}`}…</p>{#if !m.stopping}<p class="hint truncate">{m.setupText}</p><p class="hint">Connect shows its screen when everything is ready. {emulated(m) ? `It imitates another processor here, so this takes many times longer than the usual ${m.desktop ? '10 to 20' : '2 to 5'} minutes.` : `This takes about ${m.desktop ? '10 to 20' : '2 to 5'} minutes.`}</p>{/if}</div>{/if}
        {#if m.running && !m.setup && m.distro === 'alpine' && m.iso}<p class="hint">Alpine asks “localhost login:” when it is ready. Sign in as root, without a password, and type setup-alpine to install it.</p>{/if}
        {#if m.running && !m.setup && m.sshCommand}<div class="flex items-center gap-2"><p class="hint min-w-0 flex-1 truncate" title={m.sshCommand}>SSH: <span class="font-mono select-text">{m.sshCommand}</span></p><button type="button" class="btn btn-icon" title="Copy the SSH command" aria-label="Copy the SSH command" onclick={() => run(() => Go.CopyText(m.sshCommand), 'Copied')}><Icon name="copy" /></button></div>{/if}
        {#if m.auto && !m.running && !m.seeded}<p class="hint">First start sets the system up by itself{m.desktop ? ", then installs the desktop (about 10 to 15 minutes; its screen shows a text login until it restarts into the desktop)" : ""}; it takes a few minutes before you can log in.</p>{/if}
        {#if removing === m.id && m.server}
          <div class="space-y-2 well p-3 text-sm">
            <p><b>Delete {m.name}?</b></p>
            <p class="text-mute">{elsewhere ? `It is in use on ${m.owner.pc || 'another computer'} now, which stops it at once. ` : ''}Its disk is deleted from {m.serverName} for every computer. Everything inside is gone for good.</p>
            <div class="grid grid-cols-2 gap-2"><button type="button" class="btn" disabled={!!busy} onclick={() => (removing = null)}>Cancel</button><button type="button" class="btn btn-danger" disabled={!!busy} onclick={() => remove(m, true, elsewhere)}>{#if busy === m.id}<Spinner class="h-3.5 w-3.5" />{/if}{elsewhere ? 'Delete anyway' : 'Delete'}</button></div>
          </div>
        {:else if removing === m.id}
          <div class="space-y-2 well p-3 text-sm">
            <p><b>Delete {m.name}?</b></p>
            <p class="text-mute">Also delete its encrypted drive and the keyfile on your espvault? Then everything inside is gone for good, and copies of the file on other computers no longer open. {m.portable ? 'Keep the file and you can open it again any time.' : 'Keep the drive and it stays in Vaults, so you can still open its files.'}</p>
            {#if !m.keyReady}<p class="note note-warn">{m.board || 'The espvault of this machine'} is not connected or not unlocked. You can still delete the machine and its drive; only the keyfile stays behind on that espvault.</p>{/if}
            <div class="grid grid-cols-3 gap-2"><button type="button" class="btn" disabled={!!busy} onclick={() => (removing = null)}>Cancel</button><button type="button" class="btn" disabled={!!busy} onclick={() => remove(m, false)}>{m.portable ? 'Keep the file' : 'Keep the drive'}</button><button type="button" class="btn btn-danger" disabled={!!busy} onclick={() => remove(m, true)}>{#if busy === m.id}<Spinner class="h-3.5 w-3.5" />{/if}Delete everything</button></div>
          </div>
        {/if}
        {#if editing?.id === m.id}
          <div class="space-y-3 border-t border-line pt-4">
            <label class="field"><span>Name</span><input class="input" bind:value={editing.name} /></label>
            <div class="grid grid-cols-2 gap-2">
              <label class="field"><span>Processors: {editing.cpus}</span><input type="range" style={fill(editing.cpus, 1, ov.cpus)} min="1" max={ov.cpus} bind:value={editing.cpus} /></label>
              <label class="field"><span>Memory: {gb(editing.memoryMb)}</span><input type="range" style={fill(editing.memoryMb, 512, maxMem * 1024)} min="512" max={maxMem * 1024} step="512" bind:value={editing.memoryMb} /></label>
            </div>
            <div class="grid grid-cols-2 gap-2">
              <label class="field"><span>Network</span><select class="input" bind:value={editing.network}><option value="nat">Internet only (NAT)</option>{#if ov.qemu.canBridge}<option value="bridged">On my network (bridged)</option>{/if}<option value="hostonly">Only this computer</option><option value="none">No network</option></select></label>
              <label class="field"><span>Graphics</span><select class="input" bind:value={editing.gpu}><option value="std">Standard</option><option value="virtio">Fast (virtio)</option><option value="vga">Compatible (VGA)</option>{#if ov.qemu.canGl}<option value="virtio-gl">Fast with 3D</option>{/if}<option value="passthrough" disabled={!ov.qemu.canPci}>Real graphics card (passthrough)</option><option value="none">None (headless)</option></select></label>
            </div>
            {#if editing.network === 'bridged'}<label class="field"><span>{ov.hostOs === 'darwin' ? 'Network interface' : 'Bridge'}</span><input class="input" bind:value={editing.bridge} placeholder={ov.hostOs === 'darwin' ? 'en0' : 'br0'} /></label>{/if}
            {#if editing.gpu === 'passthrough'}
              <div class="space-y-1 well p-2.5 text-sm">
                {#each gpus as d (d.address)}<label class="flex items-center gap-2"><input type="checkbox" class="accent-accent" checked={(editing.pci ?? []).includes(d.address)} onchange={(e) => (editing.pci = e.currentTarget.checked ? [...(editing.pci ?? []), d.address] : (editing.pci ?? []).filter((x) => x !== d.address))} /> <span class="font-mono text-[12px]">{d.address}</span> {d.class} {d.name}</label>{/each}
              </div>
            {/if}
            <div class="field"><span>Installer disc (ISO)</span>
              <div class="flex items-center gap-2"><button type="button" class="btn" onclick={async () => { const f = await run(() => Go.ChooseISO()); if (typeof f === 'string') editing.iso = f }}><Icon name="file" /> {editing.iso ? 'Change…' : 'Select ISO…'}</button><span class="hint min-w-0 flex-1 truncate">{editing.iso || 'No disc inserted'}</span>{#if editing.iso}<button type="button" class="btn btn-icon" onclick={() => (editing.iso = '')} aria-label="Eject"><Icon name="x" /></button>{/if}</div>
            </div>
            {#if m.os === 'linux' && ov.hostOs !== 'windows'}
              <div class="field"><span>Vaults this machine can use</span>
                <div class="space-y-1 card p-2 text-sm">
                  {#each [...shareable, ...(editing.shares ?? []).filter((k) => !shareable.some((x) => x.key === k)).map((k) => ({ key: k, name: 'A vault that is not here now', where: '' }))] as v (v.key)}
                    <label class="flex items-center gap-2"><input type="checkbox" class="accent-accent" checked={(editing.shares ?? []).includes(v.key)} onchange={(e) => (editing.shares = e.currentTarget.checked ? [...(editing.shares ?? []), v.key] : (editing.shares ?? []).filter((x) => x !== v.key))} /> <span class="min-w-0 flex-1 truncate">{v.name}</span> <span class="hint">{v.where}</span></label>
                  {:else}<span class="hint">You have no vaults yet.</span>{/each}
                </div>
                <p class="hint">The machine can read and change everything in a vault you tick, when that vault is open before the machine starts. Nothing is shared unless you tick it.</p>
              </div>
            {/if}
            <details class="well p-2.5">
              <summary class="cursor-pointer text-sm font-medium">Expert settings</summary>
              <div class="mt-2 space-y-2">
                <div class="field"><span>USB devices passed through</span>
                  <div class="space-y-1 card p-2 text-sm">
                    {#if usbList === null}<span class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> Looking for USB devices…</span>
                    {:else if !usbList.length && !(editing.usb ?? []).length}<span class="hint">No USB devices found.</span>{/if}
                    {#each [...(usbList ?? []), ...(editing.usb ?? []).filter((id) => !(usbList ?? []).some((d) => d.id === id)).map((id) => ({ id, name: 'Not connected now' }))] as d (d.id)}
                      <label class="flex items-center gap-2"><input type="checkbox" class="accent-accent" checked={(editing.usb ?? []).includes(d.id)} onchange={(e) => (editing.usb = e.currentTarget.checked ? [...(editing.usb ?? []), d.id] : (editing.usb ?? []).filter((x) => x !== d.id))} /> <span class="font-mono text-[12px]">{d.id}</span> <span class="min-w-0 flex-1 truncate">{d.name}</span>{#if d.ready === false}<span class="text-[12px] text-warn">{ov.hostOs === 'windows' ? 'needs WinUSB driver' : 'needs access'}</span><button type="button" class="btn" disabled={preparing === d.id} onclick={(e) => { e.preventDefault(); prepareUSB(d) }}>{#if preparing === d.id}<Spinner class="h-3.5 w-3.5" />{/if}Set up</button>{/if}</label>
                    {/each}
                    <button type="button" class="btn" onclick={loadUSB}><Icon name="refresh" /> Refresh</button>
                  </div>
                  <p class="hint">The machine takes the device over while it runs; this computer cannot use it then. A device marked “Set up” still needs a WinUSB driver (Windows) or access rights (Linux): Set up does that for you.</p>
                </div>
                <div class="grid grid-cols-2 gap-2">
                  <label class="field"><span>Processor model</span><input class="input font-mono" bind:value={editing.cpuModel} placeholder="automatic (host)" /></label>
                  <label class="field"><span>Threads per core</span><select class="input" bind:value={editing.threads}><option value={0}>Automatic</option><option value={1}>1</option><option value={2}>2 (hyper-threading)</option></select></label>
                </div>
                <label class="field"><span>Network card address (MAC)</span><input class="input font-mono" bind:value={editing.mac} placeholder="automatic, e.g. 52:54:00:12:34:56" /></label>
                {#if editing.network === 'nat'}
                  <label class="field"><span>Port forwards (one per line: tcp:8080:80 = this computer's port 8080 to the machine's port 80)</span><textarea class="input h-16 font-mono text-[12px]" bind:value={editing._forwards} placeholder="tcp:8080:80"></textarea></label>
                {/if}
                <label class="field"><span>Extra QEMU arguments</span><textarea class="input h-16 font-mono text-[12px]" bind:value={editing.extra} placeholder="-device usb-audio -boot menu=on"></textarea></label>
                <p class="hint">Added at the end of the QEMU command, so you can add devices or override settings. A wrong argument can stop the machine from starting.</p>
              </div>
            </details>
            {#if m.auto && archs.length > 1}<p class="hint">Processor type: {m.arch}. It cannot change, because the system on the drive is made for it. For another type, make a new machine.</p>
            {:else if archs.length > 1}<label class="field"><span>Processor type</span><select class="input" bind:value={editing.arch}>{#each archs as a}<option value={a}>{a === ov.qemu.hostArch ? `${a} (this computer, fast)` : `${a} (emulated, slow)`}</option>{/each}</select></label>{#if editing.iso && isoArch(editing.iso) && isoArch(editing.iso) !== editing.arch}<p class="note note-warn">This disc is for {isoArch(editing.iso) === 'aarch64' ? 'ARM' : 'Intel/AMD'}: choose {isoArch(editing.iso)}.</p>{/if}{/if}
            {#if m.os === 'windows'}<label class="flex items-center gap-2 text-sm"><input type="checkbox" class="accent-accent" bind:checked={editing.bypass} /> Skip the TPM and Secure Boot checks of Windows 11</label>{/if}
            {#if !m.server}<label class="flex items-center gap-2 text-sm"><input type="checkbox" class="accent-accent" bind:checked={editing.lockAfter} /> Lock the drive again when the machine stops</label>{/if}
            {#if m.auto}<label class="flex items-center gap-2 text-sm"><input type="checkbox" class="accent-accent" bind:checked={editing.desktop} /> Install a desktop when the system is set up</label>{/if}
            {#if m.auto || m.iso}<button type="button" class="btn btn-wide" onclick={async () => { if (m.auto && !!editing.desktop !== !!m.desktop && !(await run(() => { const vm = { ...$state.snapshot(m), desktop: editing.desktop }; return m.server ? Go.UpdateServerMachine(m.server, vm) : Go.UpdateMachine(vm) }))) return; if (await run(() => (m.server ? Go.RedoServerMachineSetup(m.server, m.id) : Go.RedoMachineSetup(m.id)), m.auto ? 'The next start sets the system up again' : 'The next start begins from the disc')) { editing = null; reload() } }}>{m.auto ? `Set up again${editing.desktop ? ' (with its desktop)' : ''}` : 'Start from the installer disc next time'}</button>{/if}
            <p class="hint">When your espvault locks (or is unplugged), a running machine is shut down first, then its drive locks. The drive size is fixed once it is made.</p>
            {#if m.server}<p class="hint">These settings travel along with the machine, encrypted, so every computer starts it the same way.</p>{/if}
            <div class="grid grid-cols-2 gap-2"><button type="button" class="btn" onclick={() => (editing = null)}>Cancel</button><button type="button" class="btn btn-primary" onclick={saveEdit}>Save</button></div>
          </div>
        {/if}
      </section>
    {/each}
  {/if}
</div>
