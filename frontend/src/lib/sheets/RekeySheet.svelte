<script>
  import { app, Go, withVaultPIN, changed, toast } from '../store.svelte.js'
  import { loadServer } from '../serverVaults.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import KeyLength from '../ui/KeyLength.svelte'

  const { id, name, server = null, hasPassword, mounted } = app.sheet
  let size = $state(64)
  let password = $state('')
  let busy = $state(false)
  const close = () => { if (!busy) app.sheet = null }

  async function save() {
    if (busy || (hasPassword && !password)) return
    busy = true
    const left = await withVaultPIN(() => (server ? Go.NewServerContainerKeyfile(server.id, id, password, size) : Go.NewVaultKeyfile(id, password, size)),
      null, `Unlock your espvault to give ${name} a new keyfile.`).catch(() => undefined)
    busy = false
    changed()
    if (server) loadServer(server.id)
    if (left === undefined) return
    toast(typeof left === 'string' && left ? `${name} has a new keyfile; ${left}` : `${name} has a new keyfile, the old one is deleted`)
    close()
  }
</script>

<Sheet title="New keyfile for {name}" onclose={close} onsubmit={save}>
  <p>Your espvault makes a new keyfile, the vault starts using it and the old one is deleted. Your files stay as they are.</p>
  <KeyLength bind:value={size} disabled={busy} />
  {#if hasPassword}<label class="field"><span>Password of this vault</span><input class="input" type="password" autocomplete="off" bind:value={password} disabled={busy} /></label>{/if}
  <p class="note note-warn">{server ? 'A copy of this vault that you or your server made earlier' : 'A copy of the vault file that you made yourself'} no longer opens afterwards: it needs the old keyfile.</p>
  {#if mounted}<p class="hint">The vault is open. It locks for a moment and opens again, so save and close the files in it first.</p>{/if}
  {#if busy}<p class="flex items-center gap-2 text-[12px]" role="status"><Spinner class="h-3 w-3" />{app.progress?.text || 'Working…'}</p>{/if}
  {#snippet footer()}
    <button type="button" class="btn" disabled={busy} onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={busy || (hasPassword && !password)}>Make new keyfile</button>
  {/snippet}
</Sheet>
