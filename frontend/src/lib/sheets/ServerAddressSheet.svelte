<script>
  import { app, Go, run } from '../store.svelte.js'
  import { tr } from '../i18n.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Addresses from '../../views/servers/Addresses.svelte'

  const { server, done } = app.sheet
  // A server with one address has it in the box where it belongs.
  let to = $state(server.inside
    ? { host: server.host, port: server.port, outside: server.outside, outsidePort: server.outsidePort || 22 }
    : { host: '', port: 22, outside: server.host, outsidePort: server.port })
  let busy = $state(false)
  let note = $state('')
  let ok = $derived(!!(to.host.trim() || to.outside.trim()))
  const close = () => { if (!busy) app.sheet = null }

  async function save() {
    if (note) return close()
    if (!ok || busy) return
    busy = true
    const said = await run(async () => ({ note: await Go.SetServerAddresses(server.id, { host: to.host, port: +to.port }, { host: to.outside, port: +to.outsidePort }) }))
    busy = false
    if (!said) return
    done?.()
    note = said.note
    if (!note) close()
  }
</script>

<Sheet title="Addresses of {server.name}" onclose={close} onsubmit={save}>
  <Addresses bind:to disabled={busy || !!note} />
  {#if note}<p class="note text-ok">Saved.</p><p class="note note-warn">{tr(note)}</p>{/if}
  {#snippet footer()}
    {#if note}<button type="submit" class="btn btn-primary">Close</button>
    {:else}
      <button type="button" class="btn" onclick={close} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={!ok || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{busy ? 'Checking…' : 'Save'}</button>
    {/if}
  {/snippet}
</Sheet>
