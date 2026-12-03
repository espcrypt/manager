<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, promptText, withVaultPIN, refreshStatus, fmtBytes, toast } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'
  import Keyfiles from './Keyfiles.svelte'

  let info = $state(null)
  let vaults = $state([])
  let busyId = $state('')
  let installing = $state(false)

  let showCreate = $state(false)
  let showAdvanced = $state(false)
  let usePassword = $state(false)
  let form = $state({ name: '', size: 1024, customSize: 2048, password: '', password2: '', path: '', encryption: 'AES', hash: 'sha512', filesystem: 'exFAT', pim: 0, fullFormat: false })
  const sizes = [[100, '100 MB'], [1024, '1 GB'], [5120, '5 GB'], [20480, '20 GB'], [0, 'Custom']]

  let chooser = $state(null)

  async function load() {
    info = await Go.VCInfo()
    vaults = (await Go.ListVaults()) ?? []
  }
  onMount(() => {
    load()
    const off = EventsOn('vaults:changed', load)
    const t = setInterval(load, 10000)
    return () => { off(); clearInterval(t) }
  })
  let deviceState = $derived(app.devices.map((d) => `${d.id}:${d.unlocked}`).join(','))
  $effect(() => { app.status.connected; app.status.pin?.verified; deviceState; load() })

  let st = $derived(app.status)
  let sizeMB = $derived(form.size === 0 ? +form.customSize : form.size)
  let canCreate = $derived(!!info?.installed && st.connected && !st.pin?.notInitialized)

  async function install() {
    installing = true
    await run(() => Go.VCInstall(), 'VeraCrypt installed')
    installing = false
    load()
  }

  async function unlock(v) {
    let pw = ''
    if (v.hasPassword) {
      pw = await promptText(`Unlock ${v.name}`, '', 'This vault also has a password.', { secret: true, confirmText: 'Unlock' })
      if (pw === null) return
    }
    busyId = v.id
    await withVaultPIN(() => Go.UnlockVault(v.id, pw), `${v.name} is unlocked`, `Unlock your espvault to open ${v.name}.`).catch(() => {})
    busyId = ''
    load()
  }
  async function lock(v) {
    busyId = v.id
    await run(() => Go.LockVault(v.id), `${v.name} is locked`)
    busyId = ''
    load()
  }

  function openCreate() {
    form = { ...form, name: '', password: '', password2: '', path: '' }
    usePassword = false
    showAdvanced = false
    showCreate = true
  }
  async function pickLocation() {
    const p = await run(() => Go.PickVaultFile(true, form.name || 'Vault'))
    if (p && p !== true) form.path = p
  }
  async function create(e) {
    e.preventDefault()
    if (usePassword && form.password !== form.password2) return run(() => Promise.reject('The passwords do not match'))
    const req = { name: form.name, path: form.path, sizeMb: sizeMB, password: usePassword ? form.password : '',
      encryption: form.encryption, hash: form.hash, filesystem: form.filesystem, pim: +form.pim, fullFormat: form.fullFormat,
      keyCount: 1, secondDevice: '' }
    busyId = 'create'
    creating = form.name
    const r = await withVaultPIN(() => Go.CreateVault(req), `Vault "${form.name}" is created and unlocked`, 'Unlock your espvault to create the vault keyfile.').catch(() => {})
    busyId = ''
    creating = ''
    if (r) showCreate = false
    load()
  }
  // While a vault is being created the modal shows the progress; it can be
  // hidden and the work goes on, with a toast when it is done.
  let creating = $state('')
  let createPct = $derived(app.progress?.total > 0 ? Math.min(100, Math.round((app.progress.done / app.progress.total) * 100)) : null)
  function hideCreate() {
    showCreate = false
    if (creating) toast(`Still creating "${creating}" in the background. You'll see a message when it's done.`)
  }

  async function openFile() {
    const p = await run(() => Go.PickVaultFile(false, ''))
    if (p && p !== true) await openRequested(p)
  }
  async function openRequested(path) {
    const list = (await Go.ListVaults()) ?? []
    const v = list.find((x) => x.path === path)
    if (v?.mounted) { Go.OpenPath(v.mountPoint); return }
    if (v) { await unlock(v); return }
    await tryOpen(path, '', -1)
  }
  async function tryOpen(path, pw, keyfileId) {
    busyId = 'open'
    const r = await withVaultPIN(() => Go.OpenVaultFile(path, pw, keyfileId, !!pw), null, 'Unlock your espvault to open the vault.').catch(() => undefined)
    busyId = ''
    load()
    if (r?.choices?.length) { chooser = { path, pw, choices: r.choices, pick: r.choices[0].id }; return }
    if (r?.vault) { toast(`${r.vault.name} is unlocked`); return }
    if (!pw && app.status.pin?.verified) {
      const again = await promptText('Does this vault have a password?', '', 'It could not be opened with the keyfile on your espvault alone. Enter its password to try again.', { secret: true, confirmText: 'Unlock' })
      if (again) await tryOpen(path, again, keyfileId)
    }
  }

  async function rename(v) {
    const n = await promptText('Rename vault', v.name)
    if (n && n !== v.name) { await run(() => Go.RenameVault(v.id, n)); load() }
  }
  async function forget(v) {
    if (!(await ask({ title: `Remove ${v.name} from the list?`, confirmText: 'Remove from list',
      message: 'The vault file and its keyfile on the espvault are kept. You can add it again later with "Open vault file".' }))) return
    await run(() => Go.ForgetVault(v.id), 'Removed from list')
    load()
  }
  async function changePassword(v) {
    let old = ''
    if (v.hasPassword) {
      old = await promptText('Current password', '', `Enter the current password of ${v.name}.`, { secret: true, confirmText: 'Next' })
      if (old === null) return
    }
    const nw = await promptText(v.hasPassword ? 'New password' : 'Add a password', '', 'Leave empty to remove the password (the keyfile on your espvault still protects the vault).', { secret: true, confirmText: 'Next' })
    if (nw === null) return
    if (nw) {
      const again = await promptText('Repeat new password', '', '', { secret: true, confirmText: 'Change password' })
      if (again !== nw) return run(() => Promise.reject('The passwords do not match'))
    }
    busyId = v.id
    await withVaultPIN(() => Go.ChangeVaultPassword(v.id, old, nw), nw ? 'Password changed' : 'Password removed').catch(() => {})
    busyId = ''
    load()
  }

  let openCount = $derived(vaults.filter((v) => v.mounted).length)
  const protection = (v) => (v.twoKey ? 'Two espvaults' : 'espvault keyfile') + (v.hasPassword ? ' + password' : '')

  $effect(() => {
    const p = app.openRequest
    if (!p) return
    app.openRequest = null
    app.vaultsTab = 'vaults'
    openRequested(p)
  })
</script>

<div class="mb-6 flex flex-wrap items-center gap-3">
  <div class="segmented" role="tablist">
    <button class="tab {app.vaultsTab !== 'keyfiles' ? 'tab-active' : ''}" role="tab" aria-selected={app.vaultsTab !== 'keyfiles'} onclick={() => (app.vaultsTab = 'vaults')}>Vaults</button>
    <button class="tab {app.vaultsTab === 'keyfiles' ? 'tab-active' : ''}" role="tab" aria-selected={app.vaultsTab === 'keyfiles'} onclick={() => (app.vaultsTab = 'keyfiles')}>Keyfiles</button>
  </div>
  {#if app.vaultsTab !== 'keyfiles' && info}
    <div class="ml-auto flex flex-wrap gap-2">
      {#if openCount > 1}<button class="btn" onclick={async () => { await run(() => Go.LockAllVaults(), 'All vaults locked'); load() }}><Icon name="lock" /> Lock all</button>{/if}
      <button class="btn" disabled={!st.connected || busyId === 'open'} onclick={openFile}><Icon name="folder" /> {busyId === 'open' ? 'Opening…' : 'Open vault file'}</button>
      <button class="btn btn-primary" disabled={!canCreate} onclick={openCreate}><Icon name="plus" /> New vault</button>
    </div>
  {/if}
</div>

{#if app.vaultsTab === 'keyfiles'}
  <Keyfiles />
{:else if !info}
  <div class="card text-[13px] text-neutral-400">Loading…</div>
{:else}
  {#if !info.installed}
    <div class="card mb-6 flex flex-wrap items-center gap-5">
      <div class="icon-tile h-11 w-11"><Icon name="download" class="h-5 w-5" /></div>
      <div class="min-w-64 flex-1">
        <div class="font-medium text-neutral-50">{info.broken ? 'Repair VeraCrypt' : 'Install VeraCrypt once'}</div>
        {#if info.broken}<p class="mt-1 text-[13px] text-amber-200">{info.brokenReason}. Repairing installs the FUSE-T edition, which needs no kernel extension.</p>{/if}
        <p class="mt-1 text-[13px] text-neutral-400">Vaults are VeraCrypt containers. The app downloads the official installer, checks its signature and installs it{info.os === 'windows' ? ' (Windows asks for permission once)' : ' (FUSE-T edition; macOS asks for your password once)'}.</p>
      </div>
      <button class="btn btn-primary" disabled={installing} onclick={install}>{installing ? 'Installing…' : info.broken ? 'Repair' : 'Install'}</button>
    </div>
  {:else if info.fuse === 'macfuse'}
    <div class="callout callout-warn mb-6 flex items-center gap-4">
      <div class="flex-1">Your VeraCrypt uses macFUSE, so a wrong password makes macOS report that VeraCrypt quit (harmless). The FUSE-T edition doesn't do that.</div>
      <button class="btn btn-sm" disabled={installing} onclick={install}>{installing ? 'Installing…' : 'Switch to FUSE-T'}</button>
    </div>
  {/if}

  {#if !st.connected}
    <div class="callout callout-info mb-6">Plug in your espvault. Vaults are created and unlocked with the keyfiles stored on it.</div>
  {:else if st.pin?.notInitialized}
    <div class="callout callout-warn mb-6 flex items-center gap-4">
      <div class="flex-1">Your espvault has no passphrase yet. Set one first; it protects the vault keyfiles.</div>
      <button class="btn btn-sm btn-primary" onclick={() => (app.page = 'security')}>Set passphrase</button>
    </div>
  {/if}

  {#if vaults.length === 0}
    <div class="card empty">
      <div class="empty-icon"><Icon name="lock" class="h-6 w-6" /></div>
      <div class="empty-title">Create your first vault</div>
      <p class="empty-text">A vault is an encrypted drive. Its keyfile lives on your espvault, so the vault only opens while the espvault is connected and unlocked.</p>
      <button class="btn btn-primary mt-5" disabled={!canCreate} onclick={openCreate}><Icon name="plus" /> New vault</button>
    </div>
  {:else}
    <section class="card p-0">
      <div class="list">
        {#each vaults as v (v.id)}
          <div class="flex items-center gap-4 px-5 py-4">
            <div class="row-icon {v.mounted ? 'bg-violet-500/15 text-violet-300' : ''}"><Icon name={v.mounted ? 'unlock' : 'lock'} /></div>
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2">
                <span class="truncate text-[14px] font-medium text-neutral-50">{v.name}</span>
                {#if v.mounted}<span class="badge badge-ok">Open</span>{/if}
              </div>
              <div class="mt-0.5 truncate text-[12.5px] text-neutral-500" title={v.path}>
                {#if !v.exists}<span class="text-amber-300">File missing · </span>{:else if v.twoKey && !v.mounted && v.missing?.length}<span class="text-amber-300">Needs {v.missing.join(' + ')} · </span>{:else if !v.twoKey && st.connected && v.keyfileChecked && !v.keyfileOnDevice && st.pin?.verified}<span class="text-amber-300">Keyfile not on this espvault · </span>{/if}{protection(v)}{v.exists ? ` · ${fmtBytes(v.size)}` : ''} · <span class="font-mono">{v.mounted ? v.mountPoint : v.path}</span>
              </div>
            </div>
            <div class="flex shrink-0 items-center gap-1">
              {#if v.mounted}
                <button class="btn btn-sm" onclick={() => Go.OpenPath(v.mountPoint)}><Icon name="folder" /> Open</button>
                <button class="btn btn-sm" disabled={busyId === v.id} onclick={() => lock(v)}><Icon name="lock" /> {busyId === v.id ? 'Locking…' : 'Lock'}</button>
                {#if info.canChangePassword}<button class="btn btn-sm btn-ghost btn-icon" title={v.hasPassword ? 'Change password' : 'Add a password'} disabled={busyId === v.id} onclick={() => changePassword(v)}><Icon name="key" /></button>{/if}
              {:else}
                <button class="btn btn-sm btn-primary" disabled={busyId === v.id || !v.exists || !st.connected || !info.installed} onclick={() => unlock(v)}><Icon name="unlock" /> {busyId === v.id ? 'Unlocking…' : 'Unlock'}</button>
              {/if}
              <button class="btn btn-sm btn-ghost btn-icon" title="Show file in {info.os === 'windows' ? 'Explorer' : 'Finder'}" onclick={() => Go.RevealVault(v.id)}><Icon name="file" /></button>
              <button class="btn btn-sm btn-ghost btn-icon" title="Rename" onclick={() => rename(v)}><Icon name="edit" /></button>
              <button class="btn btn-sm btn-ghost btn-icon" title="Remove from list" onclick={() => forget(v)}><Icon name="x" /></button>
            </div>
          </div>
        {/each}
      </div>
    </section>
    <p class="hint mt-4">Open vaults lock automatically when the espvault is unplugged (you can change this in Settings).</p>
  {/if}
{/if}

{#if showCreate}
  <div class="modal-backdrop">
    <form class="modal w-[34rem]" onsubmit={create}>
      <div class="card-title mb-5"><Icon name="plus" /> New vault</div>
      <div class="space-y-5">
        <label class="field"><span class="label">Name</span><input class="input" bind:value={form.name} placeholder="e.g. Personal documents" /></label>
        <div>
          <span class="label">Size</span>
          <div class="flex flex-wrap items-center gap-2">
            <div class="segmented">
              {#each sizes as [mb, l]}<button type="button" class="tab {form.size === mb ? 'tab-active' : ''}" onclick={() => (form.size = mb)}>{l}</button>{/each}
            </div>
            {#if form.size === 0}<input class="input w-28" type="number" min="5" bind:value={form.customSize} /><span class="text-[13px] text-neutral-400">MB</span>{/if}
          </div>
        </div>
        <div class="rounded-md border border-line p-4">
          <div class="flex items-start gap-3">
            <Icon name="shield" class="mt-0.5 h-5 w-5 shrink-0 text-violet-300" />
            <p class="text-[13px] text-neutral-300">A new keyfile is made on your espvault for this vault. Without the espvault and its passphrase, the vault can't be opened.</p>
          </div>
          <label class="check mt-4"><input type="checkbox" bind:checked={usePassword} /> Also require a password</label>
          {#if usePassword}
            <div class="mt-3 grid gap-2 sm:grid-cols-2">
              <input class="input" type="password" placeholder="Password" autocomplete="new-password" bind:value={form.password} />
              <input class="input" type="password" placeholder="Repeat password" autocomplete="new-password" bind:value={form.password2} />
            </div>
          {/if}
        </div>
        <div>
          <span class="label">Location</span>
          <div class="flex items-center gap-2">
            <div class="input flex flex-1 items-center truncate font-mono text-[12px] text-neutral-400">{form.path || `Documents/Vaults/${(form.name || 'Vault').replace(/[\\/:*?"<>|]/g, '_')}.hc32`}</div>
            <button type="button" class="btn" onclick={pickLocation}>Change…</button>
          </div>
        </div>
        <button type="button" class="text-[12.5px] text-neutral-400 hover:text-neutral-100" onclick={() => (showAdvanced = !showAdvanced)}>{showAdvanced ? 'Hide' : 'Show'} advanced options</button>
        {#if showAdvanced}
          <div class="grid gap-3 sm:grid-cols-2">
            <label class="field"><span class="label">Encryption</span><select class="input" bind:value={form.encryption}>{#each info.encryptions as x}<option value={x}>{x}</option>{/each}</select></label>
            <label class="field"><span class="label">Hash</span><select class="input" bind:value={form.hash}>{#each info.hashes as x}<option value={x}>{x}</option>{/each}</select></label>
            <label class="field"><span class="label">File system</span><select class="input" bind:value={form.filesystem}>{#each info.filesystems as x}<option value={x}>{x}</option>{/each}</select></label>
            {#if info.canCreatePim}<label class="field"><span class="label">PIM (0 = default)</span><input class="input" type="number" min="0" bind:value={form.pim} /></label>{/if}
            <label class="check sm:col-span-2"><input type="checkbox" bind:checked={form.fullFormat} /> Full format (slower; hides how much of the vault is used)</label>
          </div>
        {/if}
      </div>
      {#if busyId === 'create'}
        <div class="mt-6 rounded-md border border-line p-4" role="status" aria-live="polite">
          <div class="flex items-baseline justify-between gap-3 text-[13px]">
            <span class="truncate text-neutral-200">{app.progress?.text || 'Creating the vault…'}</span>
            {#if createPct !== null}<span class="shrink-0 text-neutral-400 tabular-nums">{createPct}%</span>{/if}
          </div>
          <div class="mt-2.5 h-1.5 overflow-hidden rounded-full bg-white/[0.07]">
            {#if createPct !== null}
              <div class="h-full rounded-full bg-violet-500 transition-all duration-300" style="width:{Math.max(2, createPct)}%"></div>
            {:else}
              <div class="indeterminate h-full w-1/3 rounded-full bg-violet-500"></div>
            {/if}
          </div>
          <p class="hint mt-2.5">Large vaults can take a few minutes. You can close this window; the vault keeps being created.</p>
        </div>
      {/if}
      <div class="mt-6 flex justify-end gap-2">
        {#if busyId === 'create'}
          <button type="button" class="btn" onclick={hideCreate}>Continue in background</button>
        {:else}
          <button type="button" class="btn btn-ghost" onclick={() => (showCreate = false)}>Cancel</button>
        {/if}
        <button class="btn btn-primary" disabled={busyId === 'create' || !form.name || sizeMB < 5 || (usePassword && !form.password)}>{busyId === 'create' ? 'Creating…' : 'Create vault'}</button>
      </div>
    </form>
  </div>
{/if}

<style>
  .indeterminate { animation: slide 1.4s ease-in-out infinite; }
  @keyframes slide { from { transform: translateX(-100%); } to { transform: translateX(300%); } }
</style>

{#if chooser}
  <div class="modal-backdrop">
    <form class="modal w-[30rem]" onsubmit={(e) => { e.preventDefault(); const c = chooser; chooser = null; tryOpen(c.path, c.pw, +c.pick) }}>
      <div class="card-title mb-2">Which keyfile opens this vault?</div>
      <p class="hint mb-4">Your espvault holds several keyfiles and the app could not tell which one opens <span class="font-mono text-neutral-200">{chooser.path.split(/[\\/]/).pop()}</span>.</p>
      <div class="space-y-1.5">
        {#each chooser.choices as c}
          <label class="check rounded-md border border-line px-3 py-2.5"><input type="radio" name="kf" value={c.id} bind:group={chooser.pick} /> {c.label}</label>
        {/each}
      </div>
      <div class="mt-6 flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={() => (chooser = null)}>Cancel</button>
        <button type="submit" class="btn btn-primary">Open vault</button>
      </div>
    </form>
  </div>
{/if}
