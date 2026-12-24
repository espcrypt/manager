<script>
  import { onMount } from 'svelte'
  import { app, Go, withVaultPIN, changed, toast, fmtBytes, folderOf } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Busy from '../ui/Busy.svelte'
  import SizeSlider from '../ui/SizeSlider.svelte'
  import Password from '../ui/Password.svelte'

  const { id, name, path, size: now, hasPassword, mounted } = app.sheet
  const least = Math.floor(now / 1024 ** 3) + 1
  let most = $state(null)
  let gb = $state(Math.max(least, Math.ceil((now / 1024 ** 3) * 2)))
  let password = $state('')
  let busy = $state(false)
  let room = $derived(most !== null && most >= least)
  // The unknown free space of some drives is found out while making the vault.
  onMount(async () => {
    const free = await Go.FreeSpaceGB(folderOf(path)).catch(() => -1)
    most = free < 0 ? Math.max(2048, least * 4) : free - 1
  })

  function close() {
    if (busy) toast(`Still making ${name} larger. You get a message when it is done.`)
    app.sheet = null
  }
  async function save() {
    if (busy || !room || (hasPassword && !password)) return
    busy = true
    app.busy[id] = true
    await withVaultPIN(() => Go.ExpandVault(id, password, gb * 1024), `${name} is ${fmtBytes(gb * 1024 ** 3)} now`, `Unlock your espvault to make ${name} larger.`).catch(() => {})
    delete app.busy[id]
    busy = false
    changed()
    if (app.sheet?.type === 'expand' && app.sheet.id === id) app.sheet = null
  }
</script>

<Sheet title="Expand {name}" onclose={close} onsubmit={save}>
  <p>It is {fmtBytes(now)} now. Your files, keyfile and password stay the same.</p>
  {#if most === null}
    <Busy text="Looking how much space is free…" />
  {:else if !room}
    <p class="note note-warn">There is not enough free space here. A larger vault is first made next to this one, so there has to be room for both.</p>
  {:else}
    <SizeSlider bind:value={gb} min={least} max={most} disabled={busy} label="New size" />
    {#if hasPassword}<label class="field"><span>Password of this vault</span><Password class="input" autocomplete="off" bind:value={password} disabled={busy} /></label>{/if}
    <p class="hint">A larger vault is made next to this one, every file is copied and compared, and only then it replaces the old one. A large vault takes a while. The recycle bin inside the vault is not copied.</p>
    <p class="note note-warn">Did you make a hidden volume in this vault with VeraCrypt itself? Then do not expand it: a hidden volume cannot be seen, and is lost.</p>
    {#if mounted}<p class="hint">The vault is open. It locks while this runs and opens again afterwards, so save and close the files in it first.</p>{/if}
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>{busy ? 'Run in background' : 'Cancel'}</button>
    <button type="submit" class="btn btn-primary" disabled={busy || !room || (hasPassword && !password)}>{busy ? 'Expanding…' : 'Expand vault'}</button>
  {/snippet}
</Sheet>
