<script>
  import { onMount } from 'svelte'
  import { app, Go, run, changed, toast } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Busy from '../ui/Busy.svelte'
  import Icon from '../ui/Icon.svelte'
  import { tr } from '../i18n.js'

  let preview = $state(null)
  let rows = $state([])
  let passwords = $state(true)
  let codes = $state(true)
  let busy = $state(false)
  let counts = $derived({ passwords: rows.filter((r) => r.hasPassword).length, codes: rows.filter((r) => r.hasTotp).length })
  let chosen = $derived(rows.filter((r) => r.on && ((passwords && (r.hasPassword || r.username || r.email)) || (codes && r.hasTotp))))
  const close = () => { if (!busy) { Go.CancelPasswordImport(); app.sheet = null } }
  const status = { new: '', adds: 'adds to existing', same: 'already there' }

  onMount(async () => {
    const result = await run(() => Go.SelectPasswordImportFile())
    if (!result?.rows?.length) return (app.sheet = null)
    preview = result
    rows = result.rows.map((r) => ({ ...r, on: r.status !== 'same' }))
  })

  const all = (on) => rows.forEach((r) => (r.on = on))

  async function commit() {
    if (!chosen.length || busy) return
    busy = true
    const sum = await run(() => Go.CommitPasswordImport(chosen.map((r) => r.index), passwords, codes))
    busy = false
    if (!sum) return
    app.sheet = null
    changed()
    const parts = [sum.added && `${sum.added} added`, sum.merged && `${sum.merged} merged`, sum.duplicate && `${sum.duplicate} already there`].filter(Boolean)
    toast(parts.join(', ') || 'Nothing to import')
  }
</script>

<Sheet title="Import passwords and codes" onclose={close} onsubmit={commit}>
  {#if !preview}
    <Busy text="Choose the export file…" />
  {:else}
    <p class="hint">{preview.format}: {rows.length} account{rows.length === 1 ? '' : 's'} found. Choose what goes on your espvault.</p>
    <div class="flex flex-wrap gap-2">
      <label class="seg-chip {passwords ? 'on' : ''}"><input type="checkbox" class="sr-only" bind:checked={passwords} /><Icon name="password" class="h-3.5 w-3.5" /> Passwords <span class="text-faint">{counts.passwords}</span></label>
      <label class="seg-chip {codes ? 'on' : ''}"><input type="checkbox" class="sr-only" bind:checked={codes} /><Icon name="clock" class="h-3.5 w-3.5" /> 2FA codes <span class="text-faint">{counts.codes}</span></label>
      <span class="ml-auto flex gap-1"><button type="button" class="btn btn-quiet" onclick={() => all(true)}>All</button><button type="button" class="btn btn-quiet" onclick={() => all(false)}>None</button></span>
    </div>
    <div class="-mx-5 max-h-72 divide-y divide-line overflow-y-auto border-y border-line">
      {#each rows as row, i (row.index)}
        {@const usable = (passwords && (row.hasPassword || row.username || row.email)) || (codes && row.hasTotp)}
        <label class="item !px-5 {usable ? '' : 'opacity-40'}">
          <input type="checkbox" class="accent-accent" bind:checked={rows[i].on} disabled={!usable} />
          <span class="min-w-0 flex-1">
            <span class="title block">{row.title}</span>
            <span class="sub block">{[row.username || row.email, row.url, status[row.status]].filter(Boolean).join(' · ')}</span>
          </span>
          {#if row.hasPassword}<Icon name="password" class="h-3.5 w-3.5 text-mute" />{/if}
          {#if row.hasTotp}<Icon name="clock" class="h-3.5 w-3.5 text-accent" />{/if}
        </label>
      {/each}
    </div>
    {#each preview.skipped as line}<p class="hint">Skipped {tr(line)}.</p>{/each}
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" disabled={busy} onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!chosen.length || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Import {chosen.length}</button>
  {/snippet}
</Sheet>
