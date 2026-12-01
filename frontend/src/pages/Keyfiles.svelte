<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, promptText } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let objs = $state([])
  let vaults = $state([])
  let label = $state('')
  let size = $state(64)
  let showNew = $state(false)

  async function load() {
    if (!app.status.connected) { objs = []; return }
    objs = (await Go.ListDataObjects().catch(() => [])) ?? []
    vaults = (await Go.ListVaults().catch(() => [])) ?? []
  }
  onMount(load)
  $effect(() => { app.status.connected; app.status.pin?.verified; load() })
  let locked = $derived(!app.status.pin?.verified)
  let initialized = $derived(app.status.vaultStorageReady && app.status.pin && !app.status.pin.notInitialized)
  // Slots are data objects too (app "TOTP"); they have their own page.
  let keyfiles = $derived(objs.filter((o) => o.app !== 'TOTP'))
  const usedBy = (o) => vaults.filter((v) => v.keyfileFid === o.fid).map((v) => v.name)

  async function create(e) {
    e.preventDefault()
    const id = await run(() => Go.CreateKeyfile(label, +size), 'Keyfile created')
    if (id) { label = ''; showNew = false; load() }
  }
  async function importFile() {
    const id = await run(() => Go.ImportKeyfile(label), 'Keyfile imported')
    if (id) { label = ''; showNew = false; load() }
  }
  async function exportObj(o) {
    if (!(await ask({ title: 'Export keyfile', confirmText: 'Export…',
      message: 'The exported copy is not protected by your espvault. Keep it as an offline backup, preferably on encrypted removable storage.' }))) return
    run(() => Go.ExportDataObject(o.id, o.label), 'Exported')
  }
  const vaultFromLabel = (l) => (l.match(/^Vault:\s*(.+?)(\s*\(key \d of 2\))?$/i) ?? [])[1]
  async function del(o) {
    const vs = usedBy(o)
    const named = vaultFromLabel(o.label)
    let message = 'Anything protected with this keyfile can never be opened again without a backup.'
    if (vs.length) message = `This keyfile opens: ${vs.join(', ')}.\nWithout it (or a backup) these vaults can NEVER be opened again.`
    else if (named) message = `This keyfile was made for the vault "${named}". That vault may be on another computer, so it is not listed here, but this keyfile can be its ONLY key.\nDelete it only if you no longer need "${named}" or have a backup of this keyfile.`
    if (!(await ask({ title: 'Delete keyfile', danger: true, confirmText: 'Delete forever', typeToConfirm: o.label, message }))) return
    await run(() => Go.DeleteDataObject(o.id), 'Deleted')
    load()
  }
  async function rename(o) {
    const n = await promptText('Rename keyfile', o.label)
    if (n && n !== o.label) { await run(() => Go.RenameDataObject(o.id, n)); load() }
  }
</script>

{#if !app.status.connected}
  <div class="card empty">
    <div class="empty-icon"><Icon name="usb" class="h-6 w-6" /></div>
    <div class="empty-title">No espvault connected</div>
    <p class="empty-text">Plug in your espvault to see its keyfiles.</p>
  </div>
{:else if !initialized}
  <div class="card empty">
    <div class="empty-icon"><Icon name="shield" class="h-6 w-6" /></div>
    <div class="empty-title">Choose a passphrase first</div>
    <p class="empty-text">Keyfiles are stored encrypted with the passphrase of your espvault.</p>
    <button class="btn btn-primary mt-5" onclick={() => (app.page = 'security')}>Set passphrase</button>
  </div>
{:else}
  <section class="card p-0">
    <div class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-4">
      <div class="mr-auto">
        <div class="card-title">Keyfiles</div>
        <p class="card-desc">Every vault gets its own keyfile automatically. Use this to import an existing VeraCrypt keyfile or make an offline backup.</p>
      </div>
      <button class="btn" disabled={locked} onclick={() => (showNew = !showNew)}><Icon name="plus" /> Add keyfile</button>
    </div>
    {#if showNew}
      <form class="grid gap-3 border-b border-line bg-white/[0.015] px-6 py-4 md:grid-cols-[1fr_180px_auto_auto]" onsubmit={create}>
        <input class="input" bind:value={label} placeholder="Name" />
        <select class="input" bind:value={size}><option value={64}>64 bytes (standard)</option><option value={256}>256 bytes</option><option value={1024}>1 KB</option></select>
        <button class="btn btn-primary" disabled={!label}>Generate</button>
        <button type="button" class="btn" onclick={importFile}><Icon name="upload" /> Import file…</button>
      </form>
    {/if}
    <div class="list px-6">
      {#each keyfiles as o (o.fid)}
        <div class="row">
          <div class="row-icon"><Icon name="file" /></div>
          <div class="min-w-0 flex-1">
            <div class="truncate text-[14px] font-medium text-neutral-50">{o.label}</div>
            <div class="truncate text-[12.5px] text-neutral-500">{o.size} bytes{usedBy(o).length ? ` · opens ${usedBy(o).join(', ')}` : ''}</div>
          </div>
          <button class="btn btn-sm btn-ghost btn-icon" title="Rename" onclick={() => rename(o)}><Icon name="edit" /></button>
          <button class="btn btn-sm btn-ghost btn-icon" title="Export" disabled={locked && o.private} onclick={() => exportObj(o)}><Icon name="download" /></button>
          <button class="btn btn-sm btn-ghost-danger btn-icon" title="Delete" onclick={() => del(o)}><Icon name="trash" /></button>
        </div>
      {:else}
        <p class="py-10 text-center text-[13px] text-neutral-500">{locked ? 'Unlock your espvault to see its keyfiles.' : 'No keyfiles yet. Creating a vault adds one automatically.'}</p>
      {/each}
    </div>
  </section>
{/if}
