<script>
  import { onMount } from 'svelte'
  import { app, Go, run, withVaultPIN, changed, go, toast, folderOf, fmtBytes } from '../store.svelte.js'
  import { serverTitle } from '../serverVaults.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Busy from '../ui/Busy.svelte'
  import SizeSlider from '../ui/SizeSlider.svelte'
  import KeyLength from '../ui/KeyLength.svelte'
  import Disclosure from '../ui/Disclosure.svelte'
  import Password from '../ui/Password.svelte'

  const sizes = [[100, '100 MB'], [1024, '1 GB'], [5120, '5 GB'], [20480, '20 GB'], [0, 'Custom']]
  let info = $state(null)
  let installing = $state(false)
  let creating = $state('')
  let advanced = $state(false)
  let usePassword = $state(false)
  let form = $state({ name: '', size: 1024, customGB: 50, password: '', password2: '', path: '', encryption: 'AES', hash: 'sha512', filesystem: 'exFAT', pim: 0, fullFormat: false, keyfileSize: 64 })
  let sizeMB = $derived(form.size === 0 ? form.customGB * 1024 : form.size)
  const today = new Date().toISOString().slice(0, 10)
  let name = $derived(form.name.trim() || `Vault ${today}`)
  let valid = $derived(!!info?.installed && sizeMB >= 5 && (!usePassword || !!form.password))

  let servers = $state([])
  // The slider ends where the disk is full; -1 when nobody knows how much is free.
  let free = $state(-1)
  let most = $derived(free < 0 ? 4096 : Math.max(1, free - 1))
  $effect(() => {
    const id = where
    const folder = folderOf(form.path)
    let current = true
    const ask = id ? Go.CheckServer(id).then((s) => (s?.total ? Math.floor(s.free / 1024 ** 3) : -1)) : Go.FreeSpaceGB(folder)
    ask.catch(() => -1).then((n) => { if (current) free = n })
    return () => { current = false }
  })
  let where = $state(app.sheet?.server ?? '')
  const load = async () => { info = await Go.VCInfo().catch((e) => ({ installed: false, broken: true, brokenReason: `VeraCrypt could not be checked: ${String(e?.message ?? e)}` })) }
  onMount(() => {
    load()
    Go.ListServers().then((l) => (servers = l ?? [])).catch(() => {})
  })

  function close() {
    if (creating) toast(`Still creating “${creating}”. You get a message when it is done.`)
    app.sheet = null
  }
  async function install() {
    installing = true
    await run(() => Go.VCInstall(), 'VeraCrypt installed')
    installing = false
    load()
  }
  async function pick() {
    const path = await run(() => Go.PickVaultFile(true, name))
    if (path && path !== true) form.path = path
  }
  async function create() {
    if (!valid || creating) return
    if (usePassword && form.password !== form.password2) return run(() => Promise.reject('The passwords do not match'))
    const request = { name, path: form.path, sizeMb: sizeMB, password: usePassword ? form.password : '',
      encryption: form.encryption, hash: form.hash, filesystem: form.filesystem, pim: +form.pim, fullFormat: form.fullFormat, keyfileSize: form.keyfileSize }
    creating = name
    const done = where
      ? await withVaultPIN(() => Go.CreateServerContainer(where, request), `Vault “${request.name}” is on the server. It is in your list, ready to open.`).catch(() => {})
      : await withVaultPIN(() => Go.CreateVault(request), `Vault “${request.name}” is ready and open`).catch(() => {})
    creating = ''
    if (done && app.sheet?.type === 'vault') { app.sheet = null; go('vaults') }
    changed()
  }
</script>

<Sheet title="New vault" onclose={close} onsubmit={create}>
  {#if !info}
    <Busy text="Checking VeraCrypt…" />
  {:else if !info.installed}
    <p>{info.broken ? info.brokenReason : 'Vaults need VeraCrypt once.'}</p>
    <button type="button" class="btn btn-primary btn-wide" disabled={installing} onclick={install}>{#if installing}<Spinner class="h-3.5 w-3.5" /> Installing…{:else}{info.broken ? 'Repair VeraCrypt' : 'Install VeraCrypt'}{/if}</button>
  {:else}
    <label class="field"><span>Name</span><input class="input" bind:value={form.name} placeholder={name} disabled={!!creating} /></label>
    <div class="field"><span>Size</span>
      <div class="seg">{#each sizes as [mb, label]}<button type="button" aria-pressed={form.size === mb} onclick={() => (form.size = mb)}>{label}</button>{/each}</div>
    </div>
    {#if form.size === 0}
      <SizeSlider bind:value={form.customGB} max={most} disabled={!!creating} label="Custom size" />
      {#if free >= 0}<p class="hint">{where ? `${fmtBytes(free * 1024 ** 3)} is free on this server.` : `${fmtBytes(free * 1024 ** 3)} is free here.`}</p>{/if}
    {/if}
    <label class="check"><input type="checkbox" bind:checked={usePassword} /> Also require a password</label>
    {#if usePassword}
      <Password class="input" placeholder="Password" autocomplete="new-password" bind:value={form.password} />
      <Password class="input" placeholder="Repeat password" autocomplete="new-password" bind:value={form.password2} />
    {/if}
    <KeyLength bind:value={form.keyfileSize} disabled={!!creating} />
    {#if servers.length}
      <label class="field"><span>Keep it on</span>
        <select class="input" bind:value={where} disabled={!!creating}><option value="">This computer</option>{#each servers as x (x.id)}<option value={x.id}>{serverTitle(x)}</option>{/each}</select>
      </label>
      {#if where}<p class="hint">It stays on the server and opens live as a drive, on one computer at a time; others see who has it.</p>{/if}
    {/if}
    {#if !where}<div class="flex items-center gap-2">
      <span class="hint min-w-0 flex-1 truncate">{form.path || `Documents/Vaults/${name.replace(/[\\/:*?"<>|]/g, '_')}.hc32`}</span>
      <button type="button" class="btn h-7" onclick={pick}>Change…</button>
    </div>{/if}
    <Disclosure label="Advanced options" bind:open={advanced} />
    {#if advanced}
      <div class="grid grid-cols-2 gap-2">
        <label class="field"><span>Encryption</span><select class="input" bind:value={form.encryption}>{#each info.encryptions as x}<option value={x}>{x}</option>{/each}</select></label>
        <label class="field"><span>Hash</span><select class="input" bind:value={form.hash}>{#each info.hashes as x}<option value={x}>{x}</option>{/each}</select></label>
        <label class="field"><span>File system</span><select class="input" bind:value={form.filesystem}>{#each info.filesystems as x}<option value={x}>{x}</option>{/each}</select></label>
        {#if info.canCreatePim}<label class="field"><span>PIM (0 = default)</span><input class="input" type="number" min="0" bind:value={form.pim} /></label>{/if}
      </div>
      <label class="check"><input type="checkbox" bind:checked={form.fullFormat} /> Full format (slower)</label>
    {/if}
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>{creating ? 'Run in background' : 'Cancel'}</button>
    <button type="submit" class="btn btn-primary" disabled={!valid || !!creating}>{creating ? 'Creating…' : 'Create vault'}</button>
  {/snippet}
</Sheet>
